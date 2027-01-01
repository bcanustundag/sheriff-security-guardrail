#!/usr/bin/env python3
"""Stop hook: before the turn ends, make sure the topics raised in full have a decision.

A topic the prompt hook only reminded of is never asked about here.

Only standard and strict topics need one; a strict topic needs a decision that is
verified by a check, or left open for the user. Blocks at most once per topic per
session, and only if files were changed (with any tool, shell commands included), so it cannot loop and does not interrupt
turns that built nothing.
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import common  # noqa: E402


def main():
    try:
        data = json.load(sys.stdin)
    except Exception:
        return
    if data.get("stop_hook_active"):
        return
    session_id = data.get("session_id") or "unknown"
    state = common.load_state(session_id)
    project = state.get("project") or common.project_root(data.get("cwd") or os.getcwd())
    if not state["topics"]:
        return
    if not state["code_edited"] and not common.changed_files(project, state):
        return

    strict = set(state.get("strict", []))
    entries = common.active(common.load_ledger(project)["entries"])
    mine = [e for e in entries if e["date"] >= state["started"]]
    decided_now = set(e["topic"] for e in mine)
    # Real decisions from an earlier session still stand, and Claude was shown them. "Not applicable"
    # was about one change, so it never answers for a later one.
    decided_before = set(e["topic"] for e in entries if e["status"] != "not-applicable") - decided_now
    waiting = [t for t in state["topics"] if t not in state["nagged"]]

    missing = [t for t in waiting if t not in decided_now and t not in decided_before]
    # Strict topics: say once whether the earlier decisions cover this change.
    review = [t for t in waiting if t in strict and t in decided_before]
    unproven = [t for t in waiting if t in strict and any(
        e["topic"] == t and (e["status"] == "self-attested" or (e["status"] == "verified" and not e.get("run")))
        for e in mine)]
    if not missing and not unproven and not review:
        return

    state["nagged"].extend(missing + unproven + review)
    common.save_state(session_id, state)
    ledger = os.path.join(common.PLUGIN_ROOT, "scripts", "ledger.py")
    why = state.get("from_code") or {}  # topics raised by the code, with the place
    parts = []
    if missing:
        parts.append(
            "Files were changed but no decision is recorded for: %s. For each topic, either record what was "
            "decided with `python3 \"%s\" add --project \"%s\" --topic <id> --subject ... --decision ...` "
            "(add --run \"<test command>\" --status verified to have a check prove it; use --status open for anything "
            "the user must still answer), or record that it does not apply with "
            "`python3 \"%s\" skip --project \"%s\" --topic <id> --reason ...`."
            % (", ".join("%s (%s)" % (t, why[t]) if t in why else t for t in missing), ledger, project, ledger, project))
    if review:
        ids = ["%s (%s)" % (t, ", ".join(e["id"] for e in entries if e["topic"] == t and e["status"] != "not-applicable"))
               for t in review]
        parts.append(
            "These topics are strict and have only decisions from before this session: %s. If the change adds "
            "something they do not cover (a new endpoint, table, field or recipient), record it. If they do cover "
            "it, record nothing and say so in one line." % "; ".join(ids))
    if unproven:
        parts.append(
            "These topics are strict for this project and their decisions are only stated, not proven: %s. "
            "Add a test that proves each one and replace the entry with 'ledger.py resolve --id <D-xxxx> --decision ... "
            "--run \"<test command>\" --status verified', or resolve it to --status open and tell the user what is unproven."
            % ", ".join(unproven))
    parts.append("Then tell the user only what is newly open, in one line; if nothing is, do not report on this.")
    print(json.dumps({"decision": "block", "reason": "[sheriff-security-guardrail] " + " ".join(parts)}))


if __name__ == "__main__":
    main()
