#!/usr/bin/env python3
"""PreToolUse hook (Read|Bash): keep secret files and the environment out of the model's context.

A file that exists to hold credentials (.env, a private key, a credentials file)
is not read into the conversation, and neither is a dump of the environment
(`printenv`, a bare `env`, an echo of a variable named like a key) or of a tool's stored token. Claude
is told to work from the names instead:

  read_guard.py names FILE      print the variable names in an env file, no values
  read_guard.py envnames        print the names of the environment variables, no values

A project that wants Claude to read these anyway sets
"allow_secret_files": true in security/profile.json.

This guards the obvious paths. A script that prints its own configuration is not
stopped here; the post-edit hook looks at what a command printed (see output_guard.py).
"""
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import common  # noqa: E402
import guard_events  # noqa: E402

TEMPLATE = re.compile(r"(?i)\.(example|sample|template|dist|defaults?)$")
SECRET_NAME = re.compile(
    r"(?i)^(\.env(\..+)?|.+\.env|.+\.pem|.+\.key|.+\.p12|.+\.pfx|.+\.jks|.+\.keystore|"
    r"id_(rsa|dsa|ecdsa|ed25519)|credentials(\.json)?|\.netrc|\.pgpass|"
    r"service[-_]?account.*\.json|secrets?\.(json|ya?ml|toml))$")
READERS = r"(?:cat|less|more|head|tail|bat|nl|strings|xxd|od|grep|rg|awk|sed|cut|sort|base64|open|type)"

# Where a command can begin: the start, or after ; & | ( $( or a backquote, with sudo or a VAR=value in front.
START = r"(?:^|[;&|(`]|\$\()\s*(?:sudo\s+)?"
END = r"\s*(?:$|[;&|)<>`])"
# A variable whose name says it holds a credential: API_KEY, DB_PASSWORD, DATABASE_URL. KEYBOARD is not one.
SECRET_VAR = (r"(?:[A-Za-z0-9]+_)*(?:KEY|TOKEN|SECRET|PASSWORD|PASSWD|PASSPHRASE|CREDENTIALS?|DATABASE_URL|DSN)"
              r"(?:_[A-Za-z0-9]+)*\b")
ENV_DUMPS = [  # (what the command prints, pattern)
    ("the environment", re.compile(START + r"printenv\b")),
    # `env` on its own lists everything; `env NAME=value command` runs a command and is fine.
    ("the environment", re.compile(START + r"env(?:\s+-[0iu]\S*)*" + END)),
    ("the environment", re.compile(START + r"(?:export\s+-p|declare\s+-[xp]+|set)" + END)),
    ("a secret environment variable", re.compile(
        START + r"(?:echo|printf)\b[^;&|]*\$\{?" + SECRET_VAR, re.I)),
    ("a stored token", re.compile(START + r"(?:gh\s+auth\s+token|gcloud\s+auth\s+print-\S*token|"
                                          r"aws\s+configure\s+(?:get|export-credentials)|heroku\s+config\b(?!:set|:unset)|"
                                          r"kubectl\s+get\s+secrets?\b[^;&|]*-o\b|docker\s+compose\s+config" + END[:-1] + r"|\s))")),
]


def env_dump_in(command):
    """What a shell command would print from the environment or a token store, or None."""
    for what, pattern in ENV_DUMPS:
        if pattern.search(command):
            return what
    return None


def is_secret_file(path):
    name = os.path.basename(path.rstrip("/"))
    return bool(SECRET_NAME.match(name)) and not TEMPLATE.search(name) and not name.endswith(".pub")


def secret_files_in(command):
    """Files a shell command would print: best effort, word by word."""
    if not re.search(r"(^|[\s;&|(])%s\s" % READERS, command):
        return []
    words = re.split(r"[\s;&|<>()\"'=]+", command)
    return [w for w in words if w and not w.startswith("-") and is_secret_file(w)]


def allowed(project):
    try:
        with open(os.path.join(project, "security", "profile.json"), encoding="utf-8") as f:
            return bool(json.load(f).get("allow_secret_files"))
    except Exception:
        return False


def deny(reason):
    print(json.dumps({"hookSpecificOutput": {
        "hookEventName": "PreToolUse",
        "permissionDecision": "deny",
        "permissionDecisionReason": reason,
    }}))


def hook():
    try:
        data = json.load(sys.stdin)
    except Exception:
        return
    tool, tool_input = data.get("tool_name"), data.get("tool_input") or {}
    dump = None
    if tool == "Read":
        targets = [tool_input.get("file_path") or ""]
        targets = [t for t in targets if is_secret_file(t)]
    elif tool == "Bash":
        targets = secret_files_in(tool_input.get("command") or "")
        dump = None if targets else env_dump_in(tool_input.get("command") or "")
    else:
        return
    if not targets and not dump:
        return
    project = common.project_root(data.get("cwd") or os.environ.get("CLAUDE_PROJECT_DIR") or os.getcwd())
    if allowed(project):
        return
    name = dump or os.path.basename(targets[0].rstrip("/"))
    if guard_events.take_allow_once(project):
        guard_events.log(project, "read-allowed-once", name)
        return
    guard_events.log(project, "read-blocked", name)
    me = os.path.abspath(__file__)
    if dump:
        deny("[sheriff-security-guardrail] This command would print %s, so it was not run: the values would "
             "land in this conversation. To see which variables exist, list the names without values: "
             "python3 \"%s\" envnames. To check one, test it without printing it, for example "
             "[ -n \"$NAME\" ] && echo set. The user can allow it from the Sheriff band above the prompt (once, "
             "or always for this project); tell them that in one sentence, and do not edit "
             "security/profile.json yourself." % (dump, me))
        return
    deny("[sheriff-security-guardrail] %s holds secrets, so its contents are kept out of this conversation. "
         "Use the example file (.env.example) for the variable names, or list the names without values: "
         "python3 \"%s\" names \"%s\". If you need a value, ask the user to set it themselves; do not ask "
         "them to paste it. The user can allow it from the Sheriff band above the prompt (once, or always for "
         "this project); tell them that in one sentence, and do not edit security/profile.json yourself."
         % (name, me, targets[0]))


def names(path):
    try:
        with open(path, encoding="utf-8", errors="ignore") as f:
            for raw in f:
                m = re.match(r"\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_.]*)\s*=", raw)
                if m:
                    print(m.group(1))
    except Exception as exc:
        sys.exit("could not read %s: %s" % (path, exc))


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "names":
        names(sys.argv[2])
    elif len(sys.argv) == 2 and sys.argv[1] == "envnames":
        print("\n".join(sorted(os.environ)))
    else:
        hook()
