#!/usr/bin/env python3
"""PostToolUse hook (Edit, Write, NotebookEdit, Bash): note the change, scan it for hardcoded secrets, and
raise the topics the new code touches.

The stop hook only asks for decisions when something was actually built. A shell command
does not say which files it changed, so after Bash the project is compared with its state
at the start of the session. A secret found in a changed file is sent straight back to
Claude to remove, once per finding. A topic the code touches and the request did not mention
(a new endpoint, a personal field in the schema) is raised here, while the code is being written.
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import checks  # noqa: E402
import code_triggers  # noqa: E402
import common  # noqa: E402
import guard_events  # noqa: E402
import output_guard  # noqa: E402
import project_profile  # noqa: E402
import read_guard  # noqa: E402
import topic_context  # noqa: E402

MAX_SCAN = 100


def inside(project, path):
    """The path relative to the project, or None for a file elsewhere."""
    rel = os.path.relpath(os.path.realpath(path), project)
    return None if rel == os.pardir or rel.startswith(os.pardir + os.sep) or os.path.isabs(rel) else rel


def topics_from_code(project, state, data, rels):
    """Text about the topics the changed files touch and nobody raised yet, or ""."""
    topics = common.load_topics()["topics"]
    if (state.get("baseline") or {}).get("dirty") is None:
        # No git to compare with: use what the edit itself says.
        given = data.get("tool_input") or {}
        new = given.get("new_string") or given.get("content") or ""
        changes = {rel: (new.split("\n"), (given.get("old_string") or "").split("\n")) for rel in rels}
        found = code_triggers.detect(topics, changes, lambda rel: common.read_text(os.path.join(project, rel)))
    else:
        found = code_triggers.in_session(project, state, rels, topics)
    levels = (project_profile.load_profile(project) or {}).get("levels") or {}
    fresh = topic_context.choose([topic for topic, _ in found], levels, state)
    if not fresh:
        return ""
    hits = {topic["id"]: where for topic, where in found}
    lines = ["[sheriff-security-guardrail] The code you just changed touches security or privacy in a way the request did "
             "not mention:"]
    for topic, _, _ in fresh:
        where = "; ".join("%s in %s" % (what, rel) for rel, what in hits[topic["id"]][:3])
        state.setdefault("from_code", {})[topic["id"]] = where
        lines.append("- %s: %s" % (topic["title"], where))
    lines += ["Give the points below the same weight as the functional requirements.", ""]
    lines += topic_context.render(project, fresh)
    topic_context.mark(state, fresh)
    return "\n".join(lines).rstrip()


def printed_secrets(project, data):
    """For a shell command whose output held a credential: the answer that swaps in the cleaned output."""
    if data.get("tool_name") != "Bash" or read_guard.allowed(project):
        return {}
    cleaned, kinds = output_guard.redact(data.get("tool_response"))
    if not kinds:
        return {}
    what = ", ".join(kinds)
    guard_events.log(project, "output-redacted", what)
    return {"hookSpecificOutput": {"hookEventName": "PostToolUse", "updatedToolOutput": cleaned, "additionalContext": (
        "[sheriff-security-guardrail] The command's output held %s. Those lines were removed before you saw "
        "them; the rest is unchanged. Work from the variable or file name. Tell the user in one sentence that "
        "the command prints a secret, and do not run it again to see the value." % what)}}


def merged(first, second):
    """Two hook answers as one: contexts joined, every other key kept."""
    out = dict(second)
    out.update({k: v for k, v in first.items() if k != "hookSpecificOutput"})
    a, b = first.get("hookSpecificOutput") or {}, second.get("hookSpecificOutput") or {}
    if a or b:
        both = dict(b)
        both.update(a)
        context = "\n\n".join(x for x in (a.get("additionalContext"), b.get("additionalContext")) if x)
        if context:
            both["additionalContext"] = context
        out["hookSpecificOutput"] = both
    return out


def main():
    try:
        data = json.load(sys.stdin)
    except Exception:
        return
    project = common.load_state(data.get("session_id") or "unknown").get("project") \
        or common.project_root(data.get("cwd") or os.getcwd())
    try:
        first = printed_secrets(project, data)
    except Exception:
        first = {}  # the output check must not get in the way of the rest
    answer = merged(first, edits(data) or {})
    if answer:
        print(json.dumps(answer))


def edits(data):
    """Note the changed files, scan them, raise the topics they touch. Returns the hook answer."""
    session_id = data.get("session_id") or "unknown"
    state = common.load_state(session_id)
    project = state.get("project") or common.project_root(data.get("cwd") or os.getcwd())

    if data.get("tool_name") == "Bash":
        paths = [os.path.join(project, rel) for rel in common.changed_files(project, state)]
    else:
        given = data.get("tool_input") or {}
        path = given.get("file_path") or given.get("notebook_path") or ""
        paths = [path] if path else []
    paths = [p for p in paths if not common.is_own_file(os.path.relpath(os.path.realpath(p), project))]

    # Scan a file again only when it changed since the last scan.
    scanned = state.setdefault("scanned", {})
    fresh_paths = []
    for path in paths:
        now = common.stamp(path)
        if scanned.get(path) != now or path not in scanned:
            scanned[path] = now
            fresh_paths.append(path)
        # Work in another folder is scanned for secrets but needs no decision in this project.
        if inside(project, path) and path not in state["code_edited"]:
            state["code_edited"].append(path)
    if not fresh_paths:
        return {}

    told = state.setdefault("secrets_told", [])
    fresh = []
    for path in fresh_paths[:MAX_SCAN]:
        if os.path.basename(path) == ".env" or not os.path.isfile(path):
            continue
        for line, kind in checks.scan_file(path):
            key = "%s:%s:%s" % (path, line, kind)
            if key not in told:
                told.append(key)
                fresh.append("%s line %s: %s" % (path, line, kind))
    try:
        rels = [rel for rel in (inside(project, p) for p in fresh_paths[:MAX_SCAN]) if rel]
        context = topics_from_code(project, state, data, rels)
    except Exception:
        context = ""  # a rule that fails must not get in the way of the edit
    common.save_state(session_id, state)
    answer = {}
    if context:
        answer["hookSpecificOutput"] = {"hookEventName": "PostToolUse", "additionalContext": context}
    if fresh:
        answer.update({"decision": "block", "reason": (
            "[sheriff-security-guardrail] Possible hardcoded secret: %s. Move it to an environment variable or "
            "secret store, leave only a placeholder in an example file, and tell the user to rotate the key if "
            "it was real. If it is a placeholder or test value, say so and carry on."
            % "; ".join(fresh[:5]))})
    return answer


if __name__ == "__main__":
    main()
