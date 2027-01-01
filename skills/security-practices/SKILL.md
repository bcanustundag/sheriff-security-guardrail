---
name: security-practices
description: Security and privacy practices to apply while building or changing a web application, and how to record the decisions. Use when implementing anything that touches personal data, login or sessions, endpoints or tables, secrets, user input, file uploads, third-party services, logging or new dependencies.
---

# Security practices while building

Security and privacy decisions carry the same weight as functional requirements. A scanner finds bugs in code
that exists; it cannot find a decision nobody made. Your job here is to make those decisions explicit, make
them true in the code, and record them.

## Method

1. **Find the decisions.** For the change at hand, list what is new: endpoints, tables, personal fields, secrets,
   inputs, uploads, external services, dependencies. Each one carries a question (see the topic list below).
2. **Answer from the code first.** Ask the user only what the code and the request cannot tell you, and ask it
   as one short concrete question, not a checklist.
3. **Make the answer true.** Implement the rule in the backend or database, not only in the UI. Default to deny.
4. **Prove it where you can.** Add a test or run a command that would fail if the rule were broken, for example
   a test that user A cannot read user B's record.
5. **Record it.** One ledger entry per decision (command below). For `verified`, give the check with `--run`:
   the ledger runs it and records the entry only if it passes. Mark it `open` if the user still has to decide.
6. **Report.** In your final message, name only what is newly open, in one line. If nothing is, say nothing about it.

Keep it proportionate: two or three decisions per feature is normal. Do not record trivia.

A request that mentions a topic gets a short reminder; record something only if the change settles it. A request that
changes who may see or do something, or deletes or exports people's data, raises its topic in full. When the code
you change touches a topic, it is raised in full with the file and what was found: deal with it then, while the code
is open.

## Topics and the question each one carries

The full practices and keywords are in `${CLAUDE_PLUGIN_ROOT}/topics.json`. Read the topic you need.

| Topic id | The question |
|---|---|
| `personal-data` | Which personal data, for what purpose, stored where, shared with whom, deleted when? |
| `authentication` | How do users prove who they are, and what stops guessing? |
| `access-control` | Who may read and write each new endpoint or table? What separates customers? |
| `secrets` | Which secrets are needed, where do they live, how are they rotated? |
| `input-handling` | What user input reaches a query, a shell, a template or a redirect? |
| `file-upload` | Who can upload what, and who can download it? |
| `third-party` | Which external service receives which fields? |
| `logging` | Which events are logged, and who can read the logs? |
| `dependencies` | Why is this dependency needed, and who maintains it? |

## How strict to be: the project profile

The plugin scans the project folder on the first prompt of a session and writes `security/profile.json`:
the domain, the data held, the features found, the stage and the exposure. Fixed rules turn that into a
level per topic, and the level is shown beside each topic when the code raises it.

| Level | What it asks of you |
|---|---|
| strict | Record the decision and prove it with a test or command that ran and passed |
| standard | Record the decision; prove it where you can |
| light | Apply the practices; nothing to record |
| off | Nothing |

Nobody is asked to confirm the profile. If the user's own words show a fact is different ("this is only a
demo", "it's for a hospital", "internal tool"), record it:

```bash
python3 "${CLAUDE_PLUGIN_ROOT}/scripts/project_profile.py" set --project "<project root>" \
  --fact stage=prototype --reason "user: this is only a demo"
```

Facts are `domain` (health, finance, education, ecommerce, general), `stage` (prototype, production) and
`exposure` (public, behind-login, internal). Only the user's statements count: never set a fact to lower a level for your
own convenience, and never edit the `levels` or `overrides` in the file yourself.

## Recording a decision

```bash
python3 "${CLAUDE_PLUGIN_ROOT}/scripts/ledger.py" add --project "<project root>" \
  --topic access-control \
  --subject "orders table" \
  --decision "Only the owning customer can read or write their orders; enforced by a row-level policy on customer_id." \
  --check "another customer gets 404" \
  --run "pytest tests/test_orders_access.py::test_other_customer_gets_404" --status verified \
  --files "db/policies.sql,tests/test_orders_access.py"
```

For `personal-data`, add the fields the data map needs:

```bash
  --detail data="email, full name" --detail purpose="account login and order notifications" \
  --detail storage="Postgres, users table (EU region)" --detail shared_with="SendGrid (email only)" \
  --detail retention="deleted 30 days after account closure"
```

To close an open decision or change an earlier one, replace it instead of adding a second entry:

```bash
python3 "${CLAUDE_PLUGIN_ROOT}/scripts/ledger.py" resolve --project "<project root>" --id D-0005 \
  --decision "POST /signup is limited to 5 requests per minute per IP." \
  --run "node --test test/ratelimit.test.js" --status verified
```

`--run` takes one plain command, run in the project folder without a shell, so no pipes or `&&`. Choose one that
would fail if the decision were broken.

The old entry is kept as history and no longer counts as open.

If a topic does not apply: `ledger.py skip --project "<project root>" --topic <id> --reason "<why>"`.

The ledger is `security/ledger.json` in the project. It is meant to be committed with the code.

## Honesty rules

- `verified` means the ledger ran the check. Never point `--run` at a command that does not test the decision.
- "Not applicable" covers only the change it was recorded for. Decide again when a later change touches the topic.
- Never record a decision the code does not implement. If it is planned but not built, use `--status open`.
- The evidence pack is generated from this ledger and may be shown to customers, so every entry must be true.
