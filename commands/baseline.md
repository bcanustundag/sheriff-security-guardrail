---
description: Record the security decisions an existing project has already made, so the guardrail only asks about what is new
allowed-tools: Bash(python3:*), Read, Grep, Glob
---

Take a baseline of this project: read the code as it is and record the security and privacy decisions it
already makes. This is an inventory. **Do not change any application code, do not fix anything, and do not
install or run the app.**

## Steps

1. Find out how strict each topic is for this project:
   `python3 "${CLAUDE_PLUGIN_ROOT}/scripts/project_profile.py" scan --project "<the project root>"`
2. See what is already recorded, so nothing is recorded twice:
   `python3 "${CLAUDE_PLUGIN_ROOT}/scripts/ledger.py" list --project "<the project root>"`
3. For each topic at **standard** or **strict** (skip light and off), read the code that answers the topic's
   question. The questions are in the security-practices skill; the usual places to look are:

   | Topic | Where the answer usually is |
   |---|---|
   | personal-data | database schema and migrations, models, forms, exports |
   | authentication | auth configuration, login and session code, password reset |
   | access-control | middleware, route guards, database policies, queries that fetch by id |
   | secrets | environment handling, config files, example env files, CI configuration |
   | input-handling | request validation, query building, HTML rendering, redirects |
   | file-upload | upload handlers, storage configuration, download routes |
   | third-party | SDK clients, webhooks, outgoing HTTP calls |
   | logging | logger setup, error handlers, audit tables |
   | dependencies | manifests and lockfiles |
   | abuse | rate limiters, body size limits, lockout logic |

4. Record what you find, one entry per decision, at most three per topic. Add `--detail origin=baseline`
   to every entry so the pack can tell them from decisions made during development.

   - **The code clearly does it** → record it as stated (the default status), naming the files:
     `python3 "${CLAUDE_PLUGIN_ROOT}/scripts/ledger.py" add --project "<root>" --topic <id> --subject "<what>" --decision "<what the code does>" --files "<a,b>" --detail origin=baseline`
   - **An existing test already proves it** → add `--check "<what it proves>" --run "<the test command>" --status verified`.
     The ledger runs the command and records the entry only if it passes. Use only a test that already
     exists; do not write tests during a baseline.
   - **You looked and the code does not do it, or you cannot tell** → record it as open, saying exactly what
     is missing: `--status open`. This is the most useful output of a baseline.
   - **The topic does not apply** → `ledger.py skip --project "<root>" --topic <id> --reason "<why>"`.

   For `personal-data`, fill the data map fields: `--detail data=... --detail purpose=... --detail storage=...
   --detail shared_with=... --detail retention=...`. Leave out a field you cannot determine from the code;
   do not guess a purpose or a retention period.

5. Report to the user, briefly: how many decisions were recorded as stated, verified and open; the open
   ones as a short list, most serious first; and that stated entries are your reading of the code, not a
   test result.

## Rules

- Record only what the code shows. If you did not read the file, do not record the decision.
- Do not record trivia. A decision belongs in the baseline if a customer or an auditor would ask about it.
- Never mark an entry verified without `--run`.
- An open entry is a finding, not a failure. Do not soften it and do not fix it now; the user decides what
  to fix and when.
