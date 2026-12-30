---
description: Generate the security evidence pack (data map, decision register, questionnaire answers, components) from the decision ledger
allowed-tools: Bash(python3:*), Read
---

Generate the evidence pack for this project.

1. Run: `python3 "${CLAUDE_PLUGIN_ROOT}/scripts/build_pack.py" --project "<the project root>"`
2. Read `security/evidence-pack/README.md`.
3. Tell the user, briefly: where the pack is, how many decisions are verified versus only stated, which
   questions are open, and which topics or questionnaire questions have no recorded decision.

Do not invent or add ledger entries to fill gaps. If the user wants a gap closed, work through it with them
using the security-practices skill, record the decision, and run the generator again.
