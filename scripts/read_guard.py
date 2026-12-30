#!/usr/bin/env python3
"""PreToolUse hook (Read|Bash): keep secret files out of the model's context.

A file that exists to hold credentials (.env, a private key, a credentials file)
is not read into the conversation. Claude is told to use the example file, or to
list the variable names without their values:

  read_guard.py names FILE      print the variable names in an env file, no values

A project that wants Claude to read these files anyway sets
"allow_secret_files": true in security/profile.json.

This guards the obvious paths. A command that prints a secret some other way
(a script that dumps its config, `printenv`) is not caught.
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
    if tool == "Read":
        targets = [tool_input.get("file_path") or ""]
        targets = [t for t in targets if is_secret_file(t)]
    elif tool == "Bash":
        targets = secret_files_in(tool_input.get("command") or "")
    else:
        return
    if not targets:
        return
    project = common.project_root(data.get("cwd") or os.environ.get("CLAUDE_PROJECT_DIR") or os.getcwd())
    if allowed(project):
        return
    name = os.path.basename(targets[0].rstrip("/"))
    if guard_events.take_allow_once(project):
        guard_events.log(project, "read-allowed-once", name)
        return
    guard_events.log(project, "read-blocked", name)
    me = os.path.abspath(__file__)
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
    else:
        hook()
