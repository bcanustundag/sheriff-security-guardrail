#!/usr/bin/env python3
"""Record and list security decisions in <project>/security/ledger.json.

  ledger.py add  --project DIR --topic T --subject S --decision D
                 [--check C] [--run "COMMAND"] [--status verified|self-attested|open]
                 [--files a.py,b.py] [--detail key=value ...]
  ledger.py resolve --project DIR --id D-0005 --decision D
                 [--check C] [--status verified|self-attested|open] [--files a.py]
                 replaces an earlier decision (closes an open one, or changes one);
                 the old entry is kept as history
  ledger.py skip --project DIR --topic T --reason R
  ledger.py list --project DIR [--topic T]

"verified" needs --run: the ledger runs the command in the project folder and records the
entry only if it exits with 0. The command runs directly, not through a shell, so a pipe or
"|| true" cannot hide a failure. The tool proves that the command passed; whether the command
really tests the decision is still for a person to judge.
"""
import argparse
import os
import shlex
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import common  # noqa: E402


def topic_ids():
    return [t["id"] for t in common.load_topics()["topics"]]


# Commands that succeed whatever the code does.
PROVES_NOTHING = {"true", ":", "echo", "printf", "ls", "cat", "pwd", "date", "sleep", "test", "[", "cd", "touch", "which"}
SHELL_SIGNS = {"|", "||", "&&", ";", "&", ">", ">>", "<"}
RUN_TIMEOUT = 540


def run_check(project, command):
    """Run the check and return what to store. Exits without recording anything if it does not pass."""
    try:
        argv = shlex.split(command)
    except ValueError as exc:
        sys.exit("error: could not read --run: %s" % exc)
    if not argv:
        sys.exit("error: --run is empty")
    if SHELL_SIGNS.intersection(argv) or any(a.endswith(";") for a in argv):
        sys.exit("error: --run takes one plain command, without pipes or && (they can hide a failure)")
    if os.path.basename(argv[0]) in PROVES_NOTHING:
        sys.exit("error: '%s' passes whatever the code does, so it proves nothing" % argv[0])
    if os.path.basename(argv[0]) in ("sh", "bash", "zsh") and "-c" in argv:
        sys.exit("error: give --run the command itself, not a shell string (it can hide a failure)")
    try:
        out = subprocess.run(argv, cwd=project, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                             stderr=subprocess.STDOUT, timeout=RUN_TIMEOUT)
    except subprocess.TimeoutExpired:
        sys.exit("error: the check did not finish in %d seconds; nothing recorded" % RUN_TIMEOUT)
    except OSError as exc:
        sys.exit("error: could not run the check: %s; nothing recorded" % exc)
    if out.returncode != 0:
        tail = out.stdout.decode("utf-8", "replace").strip().split("\n")[-15:]
        sys.exit("error: the check failed with exit code %d; nothing recorded\n%s" % (out.returncode, "\n".join(tail)))
    return {"command": command, "exit_code": 0, "date": common.now_iso()}


def proof(args):
    if args.status == "verified" and not args.run:
        sys.exit("error: --status verified needs --run \"<command>\"; the ledger runs it and records the entry if it passes")
    return run_check(args.project, args.run) if args.run else None


def new_entry(project, ledger, topic, subject, decision, status, check="", files=None, details=None):
    entry = {
        "id": "D-%04d" % (len(ledger["entries"]) + 1),
        "date": common.now_iso(),
        "topic": topic,
        "subject": subject,
        "decision": decision,
        "status": status,
        "check": check,
        "files": files or [],
        "details": details or {},
        "commit": common.git_commit(project),
    }
    ledger["entries"].append(entry)
    return entry


def cmd_add(args):
    details = {}
    for item in args.detail or []:
        if "=" not in item:
            sys.exit("error: --detail expects key=value, got %r" % item)
        key, value = item.split("=", 1)
        details[key.strip()] = value.strip()
    files = [f.strip() for f in (args.files or "").split(",") if f.strip()]
    run = proof(args)
    ledger = common.load_ledger(args.project)
    entry = new_entry(args.project, ledger, args.topic, args.subject, args.decision,
                      args.status, args.check or args.run or "", files, details)
    if run:
        entry["run"] = run
    common.save_ledger(args.project, ledger)
    print("recorded %s [%s] %s: %s" % (entry["id"], entry["status"], entry["topic"], entry["subject"]))


def cmd_resolve(args):
    ledger = common.load_ledger(args.project)
    old = next((e for e in ledger["entries"] if e["id"] == args.id), None)
    if old is None:
        sys.exit("error: no entry %s" % args.id)
    if old.get("superseded_by"):
        sys.exit("error: %s was already replaced by %s" % (args.id, old["superseded_by"]))
    files = [f.strip() for f in (args.files or "").split(",") if f.strip()]
    details = dict(old.get("details") or {})
    for item in args.detail or []:
        if "=" not in item:
            sys.exit("error: --detail expects key=value, got %r" % item)
        key, value = item.split("=", 1)
        details[key.strip()] = value.strip()
    run = proof(args)
    ledger = common.load_ledger(args.project)  # read again: the check may have taken a while
    old = next(e for e in ledger["entries"] if e["id"] == args.id)
    entry = new_entry(args.project, ledger, old["topic"], args.subject or old["subject"], args.decision,
                      args.status, args.check or args.run or "", files or old.get("files"), details)
    if run:
        entry["run"] = run
    entry["supersedes"] = old["id"]
    old["superseded_by"] = entry["id"]
    common.save_ledger(args.project, ledger)
    print("recorded %s [%s] %s: %s (replaces %s)" % (
        entry["id"], entry["status"], entry["topic"], entry["subject"], old["id"]))


def cmd_skip(args):
    ledger = common.load_ledger(args.project)
    entry = new_entry(args.project, ledger, args.topic, "not applicable", args.reason, "not-applicable")
    common.save_ledger(args.project, ledger)
    print("recorded %s [not-applicable] %s" % (entry["id"], entry["topic"]))


def cmd_list(args):
    entries = common.load_ledger(args.project)["entries"]
    if not args.all:
        entries = common.active(entries)
    if args.topic:
        entries = [e for e in entries if e["topic"] == args.topic]
    if not entries:
        print("no decisions recorded")
    for e in entries:
        print("%s %s [%s] %s | %s: %s" % (e["id"], e["date"][:10], e["status"], e["topic"], e["subject"], e["decision"]))


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="cmd", required=True)
    ids = topic_ids()

    add = sub.add_parser("add")
    add.add_argument("--project", default=None)
    add.add_argument("--topic", required=True, choices=ids)
    add.add_argument("--subject", required=True, help="what the decision is about, e.g. 'orders table'")
    add.add_argument("--decision", required=True, help="what was decided, in one or two sentences")
    add.add_argument("--check", help="what the check proves, in words")
    add.add_argument("--run", help="the command that proves it; it is run now and must pass")
    add.add_argument("--status", default="self-attested", choices=["verified", "self-attested", "open"])
    add.add_argument("--files", help="comma-separated files that implement it")
    add.add_argument("--detail", action="append", help="extra key=value, repeatable")
    add.set_defaults(func=cmd_add)

    res = sub.add_parser("resolve")
    res.add_argument("--project", default=None)
    res.add_argument("--id", required=True, help="the entry being replaced, e.g. D-0005")
    res.add_argument("--decision", required=True)
    res.add_argument("--subject", help="defaults to the old entry's subject")
    res.add_argument("--check")
    res.add_argument("--run", help="the command that proves it; it is run now and must pass")
    res.add_argument("--status", default="self-attested", choices=["verified", "self-attested", "open"])
    res.add_argument("--files")
    res.add_argument("--detail", action="append")
    res.set_defaults(func=cmd_resolve)

    skip = sub.add_parser("skip")
    skip.add_argument("--project", default=None)
    skip.add_argument("--topic", required=True, choices=ids)
    skip.add_argument("--reason", required=True)
    skip.set_defaults(func=cmd_skip)

    lst = sub.add_parser("list")
    lst.add_argument("--project", default=None)
    lst.add_argument("--topic", choices=ids)
    lst.add_argument("--all", action="store_true", help="include entries replaced by a later decision")
    lst.set_defaults(func=cmd_list)

    args = parser.parse_args()
    args.project = os.path.abspath(args.project) if args.project else common.default_project()
    args.func(args)


if __name__ == "__main__":
    main()
