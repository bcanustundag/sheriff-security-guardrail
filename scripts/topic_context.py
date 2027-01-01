"""What Claude is told about a topic. Shared by the prompt hook and the code triggers."""
import os

import common

MAX_TOPICS = 3


def level_for(levels, topic_id):
    """The level for a topic this prompt touches. A feature the scan never found is
    being introduced now, so it is treated as standard rather than light."""
    item = levels.get(topic_id) or {"level": "standard", "reason": "default"}
    if item["level"] == "light" and item.get("absent"):
        return "standard", "new to this project"
    return item["level"], item["reason"]


def choose(candidates, levels, state):
    """[(topic, level, reason)] for the topics the code touches that were not raised yet in this session.
    A topic the prompt hook only reminded of still counts as new here."""
    seen = set(state["topics"]) | set(state.get("light", []))
    fresh = []
    for topic in candidates:
        if topic["id"] in seen:
            continue
        level, reason = level_for(levels, topic["id"])
        if level != "off":
            fresh.append((topic, level, reason))
    return fresh


def remind(project, candidates, levels, state):
    """A short reminder for topics a prompt mentions, three at most, each once per session. Words alone
    do not show that anything will change, so no decision is required until the code touches the topic."""
    seen = set(state["topics"]) | set(state.get("light", [])) | set(state.get("hinted", []))
    fresh = [t for t in candidates if t["id"] not in seen and level_for(levels, t["id"])[0] != "off"][:MAX_TOPICS]
    if not fresh:
        return []
    state.setdefault("hinted", []).extend(t["id"] for t in fresh)
    lines = ["[sheriff-security-guardrail] This request may touch security or privacy. Keep in mind:"]
    lines += ["- %s (%s): %s" % (t["title"], t["id"], t["questions"][0]) for t in fresh]
    lines.append("If your change settles one of these, record it: python3 \"%s\" add --project \"%s\" --topic <id> "
                 "--subject ... --decision ... (--status open if the user must decide). Otherwise carry on "
                 "without mentioning this."
                 % (os.path.join(common.PLUGIN_ROOT, "scripts", "ledger.py"), project))
    return lines


def render(project, fresh):
    """The practices, questions and recording instructions for the chosen topics."""
    lines = []
    existing = common.active(common.load_ledger(project)["entries"])
    for topic, level, reason in fresh:
        lines.append("## %s  [%s: %s]" % (topic["title"], level, reason))
        known = [e for e in existing if e["topic"] == topic["id"] and e["status"] != "not-applicable"]
        waived = [e for e in existing if e["topic"] == topic["id"] and e["status"] == "not-applicable"]
        for e in waived[-1:]:
            lines.append("Marked not applicable on %s (%s: %s). That was about an earlier change; decide again "
                         "for this one." % (e["date"][:10], e["id"], e["decision"][:140]))
        if known:
            lines.append("Already recorded for this project (do not record these again):")
            for e in known[-6:]:
                text = e["decision"] if len(e["decision"]) <= 140 else e["decision"][:139] + "…"
                lines.append("- %s [%s] %s: %s" % (e["id"], e["status"], e["subject"], text))
            lines.append("Record a decision only if this change makes a new one. If it closes or changes one of "
                         "these, replace it: use 'resolve --id <D-xxxx> --decision ...' instead of 'add'. "
                         "Mention a still-open one to the user instead of recording it a second time.")
        lines.append("Practices:")
        lines.extend("- " + p for p in topic["practices"])
        if level == "light":
            lines.append("Apply these; no decision needs to be recorded for this topic.")
        else:
            lines.append("Decide and record:")
            lines.extend("- " + q for q in topic["questions"])
            if level == "strict":
                lines.append("- " + topic.get("strict_question", "Which check proves this?"))
                lines.append("  Strict: each decision here must be proven by a test or command that ran and passed.")
            if topic.get("detail_fields"):
                lines.append("  (record these as --detail fields: %s)" % ", ".join(topic["detail_fields"]))
        lines.append("")

    to_record = [t["id"] for t, level, _ in fresh if level in ("standard", "strict")]
    if to_record:
        ledger_cmd = 'python3 "%s" add --project "%s"' % (os.path.join(common.PLUGIN_ROOT, "scripts", "ledger.py"), project)
        lines += [
            "How to work with this:",
            "1. Answer each question from the code and the request. Ask the user only what you cannot determine.",
            "2. Implement so that the answer is true, and where you can, add a test or check that proves it.",
            "3. Record each decision before you finish, one command per decision:",
            "   %s --topic <%s> --subject \"<what>\" --decision \"<what was decided>\" [--check \"<what it proves>\" --run \"<test command>\" --status verified] [--files a,b] [--detail key=value]"
            % (ledger_cmd, "|".join(to_record)),
            "   For verified, --run is required: the ledger runs that command itself and records nothing if it fails.",
            "   Give a command that would fail if the decision were broken. Otherwise leave the default (self-attested),",
            "   or --status open for a question the user still has to answer.",
            "   If a topic does not apply, record that instead: replace 'add' with 'skip --topic <id> --reason \"<why>\"'.",
            "4. In your final message, name only what is newly open, in one line. If nothing is, do not report on this.",
        ]

    return lines


def mark(state, fresh):
    """Remember what was raised, so it is said once and the stop hook knows what to ask for."""
    state["topics"].extend(t["id"] for t, level, _ in fresh if level in ("standard", "strict"))
    state.setdefault("light", []).extend(t["id"] for t, level, _ in fresh if level == "light")
    state.setdefault("strict", []).extend(t["id"] for t, level, _ in fresh if level == "strict")
