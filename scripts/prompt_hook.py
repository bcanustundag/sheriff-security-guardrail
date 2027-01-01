#!/usr/bin/env python3
"""UserPromptSubmit hook: remind Claude of the security topics a request mentions.

On the first prompt of a session the project folder is scanned and its profile is
written to security/profile.json; nobody is asked. The profile sets a level per
topic, and the level decides what is asked once the code touches that topic
(post_edit_hook.py):

  strict    practices, questions, and each decision must be proven by a check
  standard  practices and questions; a decision must be recorded
  light     practices only; nothing to record
  off       nothing

A prompt only gets a short reminder, once per topic per session and at most three per
prompt. Questions and cosmetic requests get none. A request that changes who may see or do
something, or deletes or exports people's data, raises the topic in full. Anything printed
here is added to Claude's context next to the user's prompt; the prompt is unchanged.
"""
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import common  # noqa: E402
import dep_audit  # noqa: E402
import guard_events  # noqa: E402
import project_profile  # noqa: E402
import sensitive  # noqa: E402
import topic_context  # noqa: E402


ALLOW = re.compile(r"(?i)\bguardrail:\s*allow\b")


def join_kinds(kinds):
    return kinds[0] if len(kinds) == 1 else ", ".join(kinds[:-1]) + " and " + kinds[-1]


def main():
    try:
        data = json.load(sys.stdin)
    except Exception:
        return
    prompt = data.get("prompt") or ""
    session_id = data.get("session_id") or "unknown"
    project = common.project_root(data.get("cwd") or os.environ.get("CLAUDE_PROJECT_DIR") or os.getcwd())
    state = common.load_state(session_id)
    if state.get("project") != project:
        # First prompt, or the session moved to another project or worktree.
        state["project"] = project
        state["baseline"] = common.baseline(project)
        state["profiled"] = False
        common.save_state(session_id, state)
    if not prompt.strip() or prompt.lstrip().startswith("/"):
        return

    # Before anything else: a prompt carrying a secret or an identity number is stopped here, so it
    # never reaches the model. The user decides; "guardrail: allow" in the prompt sends it anyway.
    found = sensitive.evaluate(prompt)
    override = ALLOW.search(prompt) is not None
    if found["block"] and not override:
        guard_events.log(project, "prompt-blocked", join_kinds(found["block"]))
        print(json.dumps({"decision": "block", "reason": (
            "[sheriff-security-guardrail] Prompt not sent: it looks like it contains %s. Nothing was passed to the "
            "model. Remove the value and refer to it by name instead (for example the environment variable "
            "it lives in). If it is a fake or test value, send the prompt again with the words "
            "\"guardrail: allow\" in it." % join_kinds(found["block"]))}))
        return

    scripts = os.path.join(common.PLUGIN_ROOT, "scripts")
    lines = []

    # Bind the profile to the project folder: scan once per session, silently.
    profile = None
    try:
        if not state.get("profiled"):
            profile = project_profile.refresh(project)
            state["profiled"] = True
            lines += [
                "[sheriff-security-guardrail] Project profile (scanned from this folder, saved in security/profile.json):",
                "  " + project_profile.summary(profile),
                "  If the user's own words in this conversation show a fact is different (for example \"this is only a",
                "  demo\", \"this is for a hospital\", \"everything is behind the login\", \"internal tool\"), record it without asking them:",
                "  python3 \"%s\" set --project \"%s\" --fact <domain|stage|exposure>=<value> --reason \"<their words>\""
                % (os.path.join(scripts, "project_profile.py"), project),
                "  Do not set a fact to reduce your own work; only the user's statements count.",
                "",
            ]
            # An existing project with an empty ledger: every prompt would ask for decisions the
            # code made long ago. Point to the baseline once per session instead.
            facts = profile.get("facts") or {}
            if facts.get("source_files", 0) >= 15 and not common.load_ledger(project)["entries"]:
                lines += [
                    "[sheriff-security-guardrail] This is an existing project with no decision ledger yet. At the end of your",
                    "  reply, tell the user in one sentence that /sheriff-security-guardrail:baseline records the decisions the",
                    "  code already makes, so later requests only ask about what is new. Do not run it unless asked.",
                    "",
                ]
        else:
            profile = project_profile.load_profile(project)
    except Exception:
        profile = None
    levels = (profile or {}).get("levels") or {}

    # The daily dependency audit: started in the background on a session's first prompt, and whatever
    # the last one found is passed on once, on this prompt or a later one.
    try:
        if (levels.get("dependencies") or {}).get("level") != "off":
            if not state.get("audit_started"):
                state["audit_started"] = True
                dep_audit.start_if_due(project)
            told = dep_audit.news(project)
            if told["advisories"]:
                advisories = told["advisories"]
                guard_events.log(project, "audit-found", "%d serious advisor%s in the dependencies" % (
                    len(advisories), "y" if len(advisories) == 1 else "ies"))
                lines += ["[sheriff-security-guardrail] The daily dependency audit (%s, %s) found %d serious "
                          "advisor%s not reported before:" % (told["tool"], told["checked"][:10], len(advisories),
                                                              "y" if len(advisories) == 1 else "ies")]
                lines += ["  - %s: %s %s%s" % (a["package"], a["severity"], a["id"],
                                               ", fixed in %s" % a["fixed_in"] if a.get("fixed_in") else "")
                          for a in advisories[:8]]
                if len(advisories) > 8:
                    lines.append("  and %d more: python3 \"%s\" --project \"%s\"" % (
                        len(advisories) - 8, os.path.join(scripts, "dep_audit.py"), project))
                lines += ["  Tell the user about these in one or two sentences at the end of your reply. Do not upgrade "
                          "anything unless they ask; an upgrade is a change like any other.", ""]
    except Exception:
        pass  # the audit must never get in the way of the prompt

    config = common.load_topics()
    vocabulary = config.get("vocabulary", {})
    if not common.is_small(prompt, vocabulary):
        matched = common.match_topics(prompt, config["topics"], vocabulary)
        firm = topic_context.choose([t for t in matched if common.is_firm(prompt, t, vocabulary)], levels, state)
        if firm:
            lines += ["[sheriff-security-guardrail] This request changes who can see or do something, or deletes or "
                      "exports people's data. Give the points below the same weight as the functional requirements.", ""]
            lines += topic_context.render(project, firm)
            topic_context.mark(state, firm)
        lines += topic_context.remind(project, matched, levels, state)

    notice = None
    if found["warn"] and not override:
        # Personal data that is often sent on purpose: let it through, tell the user, and tell the
        # model to keep it out of code, logs and commits.
        notice = ("[sheriff-security-guardrail] This prompt contains %s. It was sent to the model. If that was not "
                  "intended, avoid pasting personal data; a placeholder usually works as well."
                  % join_kinds(found["warn"]))
        lines += ["", "[sheriff-security-guardrail] The user's prompt contains %s. Treat it as personal data: use it for "
                  "this task only, and do not copy it into source files, tests, logs, commit messages or the "
                  "decision ledger; use a placeholder there." % join_kinds(found["warn"])]

    text = "\n".join(lines).strip()
    if notice:
        print(json.dumps({"systemMessage": notice, "hookSpecificOutput": {
            "hookEventName": "UserPromptSubmit", "additionalContext": text}}))
    elif text:
        print(text)
    common.save_state(session_id, state)


if __name__ == "__main__":
    main()
