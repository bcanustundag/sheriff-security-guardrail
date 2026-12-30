#!/usr/bin/env python3
"""Checks that do not depend on what anyone says: currently a hardcoded-secrets scan.

  checks.py secrets --project DIR      scan the project and print the findings

A finding names the file, the line and the kind of secret. The secret's value is
never printed or stored. Pattern matching finds common key formats and obvious
assignments; it is not a guarantee that no secret exists.
"""
import argparse
import os
import re
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import common  # noqa: E402

SKIP_DIRS = {"node_modules", "venv", "env", "dist", "build", "__pycache__", "vendor", "coverage",
             "target", "out"}
SKIP_EXT = {".png", ".jpg", ".jpeg", ".gif", ".ico", ".pdf", ".zip", ".gz", ".woff", ".woff2", ".ttf",
            ".mp4", ".mp3", ".lock", ".svg", ".min.js", ".map"}
MAX_FILES = 3000
MAX_BYTES = 300000

PATTERNS = [
    ("AWS access key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("private key", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY")),
    ("Stripe live key", re.compile(r"\b[sr]k_live_[0-9A-Za-z]{16,}")),
    ("GitHub token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b|\bgithub_pat_[A-Za-z0-9_]{50,}")),
    ("GitLab token", re.compile(r"\bglpat-[A-Za-z0-9_\-]{20,}")),
    ("npm token", re.compile(r"\bnpm_[A-Za-z0-9]{36}\b")),
    ("Notion token", re.compile(r"\bntn_[A-Za-z0-9]{36,}\b|\bsecret_[A-Za-z0-9]{43}\b")),
    ("SendGrid key", re.compile(r"\bSG\.[A-Za-z0-9_\-]{16,}\.[A-Za-z0-9_\-]{16,}")),
    ("Slack token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    ("Anthropic or OpenAI key", re.compile(r"\bsk-(?:ant-)?[A-Za-z0-9_\-]{32,}")),
]
# scheme://user:password@host
URL_PASSWORD = re.compile(r"\b[a-z][a-z0-9+.\-]*://[^\s:/@\"'`]*:([^\s@/\"'`]{6,})@", re.I)
# A name that ends in one of these holds a secret, whatever comes before it: KEYCLOAK_CLIENT_SECRET,
# secretAccessKey, "db_password".
NAME = (r"([\w.\-]*(?:api[_-]?key|access[_-]?key|private[_-]?key|encryption[_-]?key|signing[_-]?key|secret|token|"
        r"passwd|password|passphrase))")
QUOTED = re.compile(r"(?i)(?<![\w.\-])" + NAME + r"[\"']?\s*(?::\s*\w+\s*)?(?::|=>|=)\s*([\"'`])([^\"'`\s]{12,})\2")
# KEY=value without quotes: .env files, shell scripts, Dockerfiles, compose files
UNQUOTED = re.compile(r"^\s*(?:-\s+)?(?:(?:export|ENV|ARG)\s+)?([A-Z][A-Z0-9_]*(?:KEY|SECRET|TOKEN|PASSWD|PASSWORD|"
                      r"PASSPHRASE))\s*[=:]\s*([^\s\"'`#]{12,})\s*(?:#.*)?$")
PLACEHOLDER = re.compile(r"(?i)(example|change[_-]?me|your[_-]|placeholder|dummy|xxxx|\.\.\.|…|[<>{}()$%]|"
                         r"process\.env|os\.environ|getenv|test[_-]?(key|secret|token|pass)|fake|redacted|\*\*\*)")
WORDS_ONLY = re.compile(r"[a-z]+(?:[-_.:/][a-z]+)+|[A-Z]+(?:_[A-Z]+)+|[a-z]+(?:[A-Z][a-z]+)+")
COMMON_PASSWORDS = {"password", "postgres", "secret", "username", "passwd"}


def looks_secret(value):
    """A value that could be a credential rather than a name, a path, a URL or a placeholder."""
    if PLACEHOLDER.search(value) or WORDS_ONLY.fullmatch(value):
        return False
    if re.match(r"(?i)[a-z][a-z0-9+.\-]*://|[./@#]", value):
        return False
    return len(set(value)) >= 6


def scan_line(line):
    for kind, pattern in PATTERNS:
        if pattern.search(line):
            return kind
    m = URL_PASSWORD.search(line)
    if m and not PLACEHOLDER.search(m.group(1)) and m.group(1).lower() not in COMMON_PASSWORDS:
        return "password in a connection URL"
    for m in QUOTED.finditer(line):
        if looks_secret(m.group(3)):
            return "hardcoded %s" % m.group(1).lower()
    m = UNQUOTED.match(line)
    if m and looks_secret(m.group(2)):
        return "hardcoded %s" % m.group(1).lower()
    return None


def scan_text(text):
    """Return [(line_number, kind)] for one file's text."""
    found = []
    for number, line in enumerate(text.split("\n"), 1):
        if len(line) > 2000:
            continue
        kind = scan_line(line)
        if kind:
            found.append((number, kind))
    return found


def scan_file(path):
    try:
        if os.path.getsize(path) > MAX_BYTES:
            return []
        with open(path, encoding="utf-8", errors="ignore") as f:
            text = f.read()
    except Exception:
        return []
    if "\x00" in text[:1000]:
        return []
    return scan_text(text)


def env_not_ignored(project):
    """A .env file that git would track is a secret waiting to be committed."""
    path = os.path.join(project, ".env")
    if not os.path.exists(path):
        return False
    try:
        out = subprocess.run(["git", "-C", project, "check-ignore", "-q", ".env"], capture_output=True, timeout=5)
        if out.returncode == 0:
            return False
        if out.returncode == 1:
            return True
    except Exception:
        pass
    ignore = os.path.join(project, ".gitignore")
    if os.path.exists(ignore):
        with open(ignore, encoding="utf-8", errors="ignore") as f:
            return not any(line.strip().rstrip("/") in (".env", "*.env", ".env*") for line in f)
    return True


def list_files(project):
    """Files to scan. With git: everything tracked or not ignored, hidden files included, because
    that is what can be committed. Without git: a walk that keeps .env-style files."""
    out = common.git(project, "ls-files", "-z", "-co", "--exclude-standard", "--", ".")
    if out:
        rels = sorted(set(r for r in out.split("\0") if r))
    else:
        rels = []
        for root, dirs, names in os.walk(project):
            dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS and not d.startswith("."))
            rels += [os.path.relpath(os.path.join(root, n), project) for n in sorted(names)
                     if not n.startswith(".") or n.startswith(".env.")]
    return [r for r in rels
            if not SKIP_DIRS.intersection(r.split("/")[:-1]) and not common.is_own_file(r)
            and os.path.splitext(r)[1].lower() not in SKIP_EXT and r != ".env"
            and os.path.isfile(os.path.join(project, r))]


def scan_project(project):
    """Return {"files": n, "skipped": n, "findings": [{"file", "line", "kind"}]}."""
    rels = list_files(project)
    findings = [{"file": rel, "line": line, "kind": kind}
                for rel in rels[:MAX_FILES] for line, kind in scan_file(os.path.join(project, rel))]
    if env_not_ignored(project):
        findings.append({"file": ".env", "line": 0, "kind": ".env file is not ignored by git"})
    return {"files": min(len(rels), MAX_FILES), "skipped": max(0, len(rels) - MAX_FILES), "findings": findings}


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="cmd", required=True)
    sec = sub.add_parser("secrets")
    sec.add_argument("--project", default=None)
    args = parser.parse_args()
    result = scan_project(os.path.abspath(args.project) if args.project else common.default_project())
    for f in result["findings"]:
        print("%s:%s  %s" % (f["file"], f["line"], f["kind"]))
    print("%d files scanned, %d findings" % (result["files"], len(result["findings"])))
    if result["skipped"]:
        print("%d more files were not scanned (limit %d)" % (result["skipped"], MAX_FILES))
    sys.exit(1 if result["findings"] else 0)


if __name__ == "__main__":
    main()
