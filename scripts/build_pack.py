#!/usr/bin/env python3
"""Generate the evidence pack from the decision ledger.

  build_pack.py [--project DIR]

Writes Markdown files to <project>/security/evidence-pack/:
  README.md             overview, counts, open items
  data-map.md           personal data: what, why, where, shared with, retention
  decision-register.md  every recorded decision, by topic
  questionnaire.md      draft answers to common customer security questions, then the same answers
                        under the questions GDPR, KVKK, the CRA and NIS2 each ask
  components.md         declared third-party components
  checks.md             results of the automated secrets scan and the dependency audit
  regulation-map.md     which decisions support which clause of GDPR, KVKK, the CRA and NIS2
"""
import argparse
import json
import os
import re
import sys
from collections import OrderedDict

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import checks
import dep_audit  # noqa: E402
import common  # noqa: E402
import project_profile  # noqa: E402
import regulation_map  # noqa: E402
import pack_html  # noqa: E402

SKIP_DIRS = {".git", "node_modules", "venv", ".venv", "env", "dist", "build", "__pycache__", "vendor"}
STATUS_LABEL = {
    "verified": "Verified by a check",
    "self-attested": "Stated by the developer, not independently checked",
    "open": "Open: not yet decided",
    "not-applicable": "Not applicable",
}


def cell(text):
    return str(text or "").replace("|", "\\|").replace("\n", " ").strip() or "—"


def write(folder, name, lines):
    with open(os.path.join(folder, name), "w", encoding="utf-8") as f:
        f.write("\n".join(lines).rstrip() + "\n")


def unproven(e):
    """A verified entry from before the ledger ran checks itself: someone's word, not evidence."""
    return e["status"] == "verified" and not e.get("run")


def entry_line(e):
    line = "- **%s** — %s _(%s, %s" % (cell(e["subject"]), e["decision"].strip(), e["id"], e["date"][:10])
    if e.get("commit"):
        line += ", commit %s" % e["commit"]
    if e.get("supersedes"):
        line += ", replaces %s" % e["supersedes"]
    label = STATUS_LABEL.get(e["status"], e["status"])
    if unproven(e):
        label = "Reported as verified; the tool did not run the check itself"
    line += ")_  \n  Status: %s." % label
    if e.get("check"):
        line += " Check: %s." % e["check"].rstrip(".")
    if e.get("run"):
        line += " Ran `%s` on %s: passed." % (e["run"]["command"], e["run"]["date"][:10])
    if e.get("files"):
        line += "  \n  Files: %s" % ", ".join("`%s`" % f for f in e["files"])
    return line


def find_components(project):
    """Declared dependencies from common manifest files. Not a full SBOM."""
    found = OrderedDict()
    for root, dirs, files in os.walk(project):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS and not d.startswith(".")]
        if root[len(project):].count(os.sep) > 3:
            dirs[:] = []
        for name in sorted(files):
            path = os.path.join(root, name)
            rel = os.path.relpath(path, project)
            items = []
            try:
                if name == "package.json":
                    with open(path, encoding="utf-8") as f:
                        pkg = json.load(f)
                    for key in ("dependencies", "devDependencies"):
                        for dep, ver in sorted((pkg.get(key) or {}).items()):
                            items.append((dep, str(ver), "dev" if key == "devDependencies" else "runtime"))
                elif re.match(r"requirements.*\.txt$", name):
                    with open(path, encoding="utf-8") as f:
                        for raw in f:
                            line = raw.split("#")[0].strip()
                            if not line or line.startswith("-"):
                                continue
                            m = re.match(r"([A-Za-z0-9_.\-\[\]]+)\s*(.*)", line)
                            if m:
                                items.append((m.group(1), m.group(2) or "unpinned", "runtime"))
                elif name == "go.mod":
                    with open(path, encoding="utf-8") as f:
                        for raw in f:
                            m = re.match(r"\s*(?:require\s+)?([\w.\-/]+\.[\w.\-/]+)\s+(v[\w.\-+]+)", raw)
                            if m:
                                items.append((m.group(1), m.group(2), "runtime"))
            except Exception as exc:
                items.append(("(could not read: %s)" % exc, "", ""))
            if items:
                found[rel] = items
    return found


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--project", default=None)
    args = parser.parse_args()
    project = os.path.abspath(args.project) if args.project else common.default_project()

    config = common.load_topics()
    topics = config["topics"]
    titles = {t["id"]: t["title"] for t in topics}
    history = common.load_ledger(project)["entries"]
    entries = common.active(history)
    out = os.path.join(project, "security", "evidence-pack")
    os.makedirs(out, exist_ok=True)

    generated = common.now_iso()[:10]
    commit = common.git_commit(project)
    stamp = "Generated %s%s from `security/ledger.json`." % (generated, " at commit %s" % commit if commit else "")
    real = [e for e in entries if e["status"] != "not-applicable"]
    counts = OrderedDict((s, sum(1 for e in entries if e["status"] == s)) for s in common.STATUSES)
    reported = sum(1 for e in entries if unproven(e))
    counts["verified"] -= reported
    open_items = [e for e in entries if e["status"] == "open"]
    covered = set(e["topic"] for e in entries)
    missing = [t for t in topics if t["id"] not in covered]
    relaxed = set()  # filled once the profile is loaded: light or off topics are not gaps

    # --- decision register ---
    reg = ["# Security decision register", "", stamp, ""]
    if not entries:
        reg.append("No decisions have been recorded yet.")
    for t in topics:
        mine = [e for e in entries if e["topic"] == t["id"]]
        if not mine:
            continue
        reg += ["## %s" % t["title"], ""]
        reg += [entry_line(e) for e in mine]
        past = [e for e in history if e["topic"] == t["id"] and e.get("superseded_by")]
        if past:
            reg += ["", "Earlier decisions, since replaced:"]
            reg += ["- %s (%s): %s _Replaced by %s._" % (e["id"], e["date"][:10], e["decision"].strip(), e["superseded_by"])
                    for e in past]
        reg.append("")
    write(out, "decision-register.md", reg)

    # --- data map ---
    pd = [e for e in real if e["topic"] == "personal-data"]
    dm = ["# Personal data map", "", stamp, ""]
    if pd:
        dm += ["| Subject | Data | Purpose | Storage | Shared with | Retention | Status | Ref |",
               "|---|---|---|---|---|---|---|---|"]
        for e in pd:
            d = e.get("details") or {}
            dm.append("| %s | %s | %s | %s | %s | %s | %s | %s |" % (
                cell(e["subject"]), cell(d.get("data")), cell(d.get("purpose")), cell(d.get("storage")),
                cell(d.get("shared_with")), cell(d.get("retention")),
                "reported as verified" if unproven(e) else cell(e["status"]), e["id"]))
        gaps = [e["id"] for e in pd if any(not (e.get("details") or {}).get(k)
                                           for k in ("data", "purpose", "storage", "shared_with", "retention"))]
        if gaps:
            dm += ["", "Incomplete rows (a — cell means the field was not recorded): %s." % ", ".join(gaps)]
    elif any(e["topic"] == "personal-data" for e in entries):
        dm.append("Recorded as not applicable: this project does not hold personal data. See the decision register.")
    else:
        dm.append("No personal-data decisions have been recorded. If the application holds personal data, this is a gap.")
    tp = [e for e in real if e["topic"] == "third-party"]
    if tp:
        dm += ["", "## Third parties receiving data", ""] + [entry_line(e) for e in tp]
    write(out, "data-map.md", dm)

    # --- questionnaire ---
    qs = ["# Customer security questionnaire: draft answers", "", stamp, "",
          "Each answer is assembled from recorded decisions. Review the wording before sending it to a customer.",
          "", "Lines under **Not decided yet** are our own open questions. They are not part of the answer: "
          "settle them or remove them before this goes to a customer.", ""]
    def answer_lines(decided, undecided):
        lines = []
        for e in decided:
            tag = " _(reported as verified)_" if unproven(e) else " _(verified)_" if e["status"] == "verified" else " _(stated, not checked)_"
            lines.append("- %s: %s%s [%s]" % (cell(e["subject"]), e["decision"].strip(), tag, e["id"]))
        if undecided:
            lines += ["", "**Not decided yet** (internal, not part of the answer):", ""]
            lines += ["- %s: %s [%s]" % (cell(e["subject"]), e["decision"].strip(), e["id"]) for e in undecided]
        return lines

    answered = 0
    with_gaps = 0
    for i, item in enumerate(config["questionnaire"], 1):
        wanted = item["topics"]
        mine = [e for e in real if "*" in wanted or e["topic"] in wanted]
        qs += ["## %d. %s" % (i, item["q"]), ""]
        if "*" in wanted:
            if real:
                answered += 1
                qs.append("Security and privacy decisions are recorded during development in a ledger kept in the "
                          "repository (`security/ledger.json`), versioned with the code. It currently holds %d "
                          "decisions across %d topics, of which %d are verified by a check."
                          % (len(real), len(set(e["topic"] for e in real)), counts["verified"]))
            else:
                qs.append("**Gap:** no decisions recorded yet.")
        elif mine:
            decided = [e for e in mine if e["status"] != "open"]
            undecided = [e for e in mine if e["status"] == "open"]
            if decided:
                answered += 1
                with_gaps += 1 if undecided else 0
            else:
                qs.append("**Gap:** nothing is decided for this yet.")
            qs += answer_lines(decided, undecided)
        elif any(e["topic"] in wanted for e in entries):
            answered += 1
            na = [e for e in entries if e["topic"] in wanted]
            qs.append("Not applicable: %s [%s]" % (na[0]["decision"].strip(), na[0]["id"]))
        else:
            qs.append("**Gap:** no recorded decision covers this question.")
        qs.append("")
    total_q = len(config["questionnaire"])

    # The same decisions under the questions each regulation asks, in that regulation's own terms.
    qs += ["# The same answers, worded per regulation", "",
           "Each question below is one clause of the regulation, asked the way a customer or auditor would ask "
           "it. The answers come from the same decisions as above. Whether a regulation applies to you at all "
           "is a legal question this tool does not answer.", ""]
    for reg in regulation_map.rows(entries):
        qs += ["## %s" % reg["name"], "", "Applies %s." % reg["applies"], ""]
        for c in reg["clauses"]:
            qs += ["### %s: %s" % (c["ref"], c["q"]), ""]
            decided = [e for e in c["entries"] if e["status"] != "open"]
            undecided = [e for e in c["entries"] if e["status"] == "open"]
            if c["state"] == "outside":
                qs.append("**Answer by hand:** this tool has no topic for this clause.")
            elif c["entries"]:
                if not decided:
                    qs.append("**Gap:** nothing is decided for this yet.")
                qs += answer_lines(decided, undecided)
            else:
                na = [e for e in entries if e["topic"] in c["topics"]]
                qs.append("Not applicable: %s [%s]" % (na[0]["decision"].strip(), na[0]["id"]) if na
                          else "**Gap:** no recorded decision covers this question.")
            qs.append("")
    write(out, "questionnaire.md", qs)

    # --- components ---
    comps = find_components(project)
    cm = ["# Third-party components", "", stamp, "",
          "Declared dependencies read from manifest files. This is not a full software bill of materials: "
          "transitive dependencies are not listed, and no vulnerability scan has been run by this tool.", ""]
    total_c = 0
    if not comps:
        cm.append("No supported manifest found (package.json, requirements*.txt, go.mod).")
    for rel, items in comps.items():
        total_c += len(items)
        cm += ["## `%s`" % rel, "", "| Component | Version constraint | Use |", "|---|---|---|"]
        cm += ["| %s | %s | %s |" % (cell(n), cell(v), cell(u)) for n, v, u in items]
        cm.append("")
    dep = [e for e in real if e["topic"] == "dependencies"]
    if dep:
        cm += ["## Recorded dependency decisions", ""] + [entry_line(e) for e in dep]
    write(out, "components.md", cm)

    # --- automated checks ---
    scan = checks.scan_project(project)
    ck = ["# Automated checks", "", stamp, "",
          "These results come from the tool itself, not from anyone's statement.", "",
          "## Hardcoded secrets scan", "",
          "%d files scanned on %s for common key formats and hardcoded credentials. Pattern matching can miss "
          "a secret; a clean result is evidence, not proof." % (scan["files"], generated), ""]
    if scan["findings"]:
        ck += ["| File | Line | Finding |", "|---|---|---|"]
        ck += ["| `%s` | %s | %s |" % (f["file"], f["line"] or "—", cell(f["kind"])) for f in scan["findings"]]
    else:
        ck.append("No findings.")
    if scan["skipped"]:
        ck += ["", "%d more files were not scanned: the limit is %d." % (scan["skipped"], checks.MAX_FILES)]
    deps = dep_audit.audit(project)
    ck += ["", "## Dependencies against known advisories", ""]
    if not deps["ran"]:
        ck.append("**Not checked:** %s. This is a gap, not a clean result." % deps["reason"])
    else:
        ck += ["The %s audit was run on %s. It compares the locked dependency versions with published "
               "advisories; it says nothing about vulnerabilities nobody has reported yet." % (deps["tool"], generated), ""]
        if deps["advisories"]:
            ck += ["| Severity | Package | Advisory | Fixed in | What |", "|---|---|---|---|---|"]
            ck += ["| %s | `%s` | %s | %s | %s |" % (a["severity"], a["package"], cell(a["id"]), cell(a["fixed_in"]),
                                                  cell(a["title"])) for a in deps["advisories"]]
        else:
            ck.append("No known advisories.")
    ck += ["", "## Not checked by this tool", "",
           "- Flaws in the application's own code (no static analysis)", "- The running application (no dynamic testing)",
           "- Cloud and hosting configuration"]
    write(out, "checks.md", ck)

    # --- regulation map ---
    regs = regulation_map.rows(entries)
    rm = ["# Regulation map", "", stamp, "", regulation_map.load()["note"], ""]
    for reg in regs:
        rm += ["## %s" % reg["name"], "", "Applies %s." % reg["applies"], "",
               "| Clause | What it asks | State | Decisions |", "|---|---|---|---|"]
        rm += ["| %s | %s | %s | %s |" % (cell(c["ref"]), cell(c["text"]), regulation_map.STATE_LABEL[c["state"]],
                                        cell(", ".join(e["id"] for e in c["entries"])))
               for c in reg["clauses"]]
        rm += ["", "_Clause list: %s._" % reg["source"], ""]
    write(out, "regulation-map.md", rm)

    # --- overview ---
    ov = ["# Security evidence pack", "", stamp, "",
          "This pack is produced from decisions recorded during development. It is a self-assessment: entries "
          "marked verified were confirmed by a test or command the tool ran at the time; the rest are the developer's statement. "
          "It is not an audit report or a certification.", "",
          "## Summary", "",
          "| | Count |", "|---|---|",
          "| Decisions verified by a check | %d |" % counts["verified"],
          "| Decisions reported as verified, check not run by the tool | %d |" % reported,
          "| Decisions stated, not checked | %d |" % counts["self-attested"],
          "| Open questions | %d |" % counts["open"],
          "| Topics recorded as not applicable | %d |" % counts["not-applicable"],
          "| Questionnaire questions with an answer | %d of %d |" % (answered, total_q),
          "| ...of which the answer still has open questions behind it | %d |" % with_gaps,
          "| Declared third-party components | %d |" % total_c,
          "| Dependencies against known advisories | %s |" % dep_audit.summary(deps),
          "| Automated secrets scan | %s |" % (
              "%d findings" % len(scan["findings"]) if scan["findings"] else "clean, %d files" % scan["files"]), ""]
    profile = project_profile.load_profile(project) or project_profile.refresh(project)
    facts = project_profile.effective_facts(profile)
    evidence = profile.get("evidence") or {}
    chat = profile.get("chat_facts") or {}

    def source(key):
        if key in chat:
            return "stated in conversation: %s" % chat[key]["reason"]
        return evidence.get(key, "")

    ov += ["## System profile", "",
           "Detected automatically from the project folder on %s; not reviewed by a person unless noted." % profile["scanned"][:10], "",
           "| | Value | Basis |", "|---|---|---|",
           "| Domain | %s | %s |" % (cell(facts["domain"]), cell(source("domain"))),
           "| Data held | %s | %s |" % (cell(", ".join(facts["data"]) or "none found"), cell(evidence.get("personal") or evidence.get("accounts") or evidence.get("special"))),
           "| Features | %s | from dependencies and source |" % cell(", ".join(facts["features"]) or "none found"),
           "| Stage | %s | %s |" % (cell(facts["stage"]), cell(source("stage"))),
           "| Exposure | %s | %s |" % (cell(facts["exposure"]), cell(source("exposure"))), "",
           "### How strictly each topic is treated", "",
           "| Topic | Level | Why |", "|---|---|---|"]
    ov += ["| %s | %s | %s |" % (cell(t["title"]), cell(profile["levels"][t["id"]]["level"]), cell(profile["levels"][t["id"]]["reason"]))
           for t in topics if t["id"] in profile["levels"]]
    ov.append("")
    ov += ["## Open questions", ""]
    ov += [entry_line(e) for e in open_items] if open_items else ["None recorded."]
    relaxed = set(k for k, v in profile["levels"].items() if v["level"] in ("light", "off"))
    required = [t for t in missing if t["id"] not in relaxed]
    ov += ["", "## Topics with no recorded decision", ""]
    ov += ["- %s" % t["title"] for t in required] if required else ["None among the topics this project requires a decision for."]
    skipped = [t for t in missing if t["id"] in relaxed]
    if skipped:
        ov += ["", "Not required at this project's level: %s." % ", ".join(t["title"] for t in skipped)]
    ov += ["", "## Contents", "",
           "- [Personal data map](data-map.md)",
           "- [Security decision register](decision-register.md)",
           "- [Customer security questionnaire: draft answers](questionnaire.md)",
           "- [Third-party components](components.md)",
           "- [Automated checks](checks.md)",
           "- [Regulation map](regulation-map.md)"]
    ov += ["", "The same pack as one page, to read, send or print to PDF: `evidence-pack.html` (internal, with "
           "open questions) and `evidence-pack-customer.html` (open questions left out)."]
    write(out, "README.md", ov)

    ctx = {"project": project, "generated": generated, "commit": commit, "topics": topics, "entries": entries,
           "facts": facts, "levels": profile["levels"], "scan": scan, "deps": deps,
           "questionnaire": config["questionnaire"], "components": total_c}
    for name, customer in (("evidence-pack.html", False), ("evidence-pack-customer.html", True)):
        with open(os.path.join(out, name), "w", encoding="utf-8") as f:
            f.write(pack_html.render(ctx, customer))

    print("evidence pack written to %s" % out)
    print("decisions: %d verified, %d reported as verified, %d self-attested, %d open, %d not applicable"
          % (counts["verified"], reported, counts["self-attested"], counts["open"], counts["not-applicable"]))
    print("questionnaire: %d of %d answered (%d with open questions behind them); topics with no decision: %s"
          % (answered, total_q, with_gaps, ", ".join(titles[t["id"]] for t in required) or "none"))


if __name__ == "__main__":
    main()
