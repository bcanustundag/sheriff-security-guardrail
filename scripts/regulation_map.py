#!/usr/bin/env python3
"""Which recorded decisions support which clause of a regulation.

  rows(entries) -> [{"id", "name", "applies", "source",
                     "clauses": [{"ref", "text", "q", "topics", "state", "entries"}]}]

The clause list and its link to the tool's topics live in regulations.json. A clause's state is
one of: verified (at least one supporting decision was checked, none is open), stated (decided,
nothing checked), open (an open question stands behind it), none (no decision on its topics),
outside (the tool has no topic for it). "q" is the clause as a customer or auditor would ask it; the
questionnaire uses it. This is an index of evidence, never a claim of compliance.
"""
import json
import os

import common

STATE_LABEL = {
    "verified": "Evidence, partly verified",
    "stated": "Stated, not checked",
    "open": "Open questions",
    "none": "No decision recorded",
    "outside": "Not covered by this tool",
}


def load():
    with open(os.path.join(common.PLUGIN_ROOT, "regulations.json"), encoding="utf-8") as f:
        return json.load(f)


def rows(entries, include_open=True):
    """entries: active ledger entries. include_open False leaves open questions out, as a customer copy does."""
    real = [e for e in entries if e["status"] != "not-applicable"]
    out = []
    for reg in load()["regulations"]:
        clauses = []
        for clause in reg["clauses"]:
            mine = [e for e in real if e["topic"] in clause["topics"]]
            if not include_open:
                mine = [e for e in mine if e["status"] != "open"]
            if not clause["topics"]:
                state = "outside"
            elif not mine:
                state = "none"
            elif any(e["status"] == "open" for e in mine):
                state = "open"
            elif any(e["status"] == "verified" and e.get("run") for e in mine):
                state = "verified"
            else:
                state = "stated"
            clauses.append({"ref": clause["ref"], "text": clause["text"], "q": clause.get("q") or clause["text"],
                            "topics": clause["topics"], "state": state, "entries": mine})
        out.append({"id": reg["id"], "name": reg["name"], "applies": reg["applies"], "source": reg["source"],
                    "clauses": clauses})
    return out
