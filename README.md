# sheriff-security-guardrail

A Claude Code plugin that raises the weight of security and privacy while you build, and turns the
decisions made along the way into an evidence pack.

## How it works

| Step | What happens | File |
|---|---|---|
| Guard | A prompt that carries a secret or an identity number is stopped before the model sees it; reads of secret files are refused. See "Keeping secrets out of the conversation". | `scripts/sensitive.py`, `scripts/prompt_hook.py`, `scripts/read_guard.py` |
| Baseline | For an existing project, `/sheriff-security-guardrail:baseline` records once what the code already does, and the gaps, so later requests only ask about what is new. | `commands/baseline.md` |
| Ask | When a prompt touches a security topic, the matching practices and questions are added to Claude's context. Each topic is injected once per session, three at most per prompt. | `scripts/prompt_hook.py`, `topics.json` |
| Notice | When changed code touches a topic the request did not mention (a new endpoint, a personal field in the schema, a new package), the topic is raised right after the edit, with the file that caused it. | `scripts/code_triggers.py`, `scripts/post_edit_hook.py` |
| Build | Claude follows the method in the skill: answer from the code, make the answer true, prove it with a check where possible. | `skills/security-practices/SKILL.md` |
| Record | Each decision goes into `security/ledger.json` in the project. If files changed (by any tool, shell commands and commits included) and a triggered topic has no decision, Claude is stopped once and asked to record it or mark it not applicable. "Not applicable" counts only in the session it was recorded in. | `scripts/ledger.py`, `scripts/stop_hook.py` |
| Check | Every changed file is scanned for hardcoded secrets, shell edits included; a finding goes straight back to Claude to remove. | `scripts/checks.py`, `scripts/post_edit_hook.py` |
| Show | A band above the prompt and a panel beside the chat, under the name Sheriff. See "The band and the panel". | `hooks/register.tsx` |
| Prove | `/sheriff-security-guardrail:evidence-pack` generates the pack from the ledger. | `scripts/build_pack.py` |

## The project profile

On the first prompt of a session the project folder is scanned (manifests and source files, no network, no
model) and `security/profile.json` is written. Nobody is asked to confirm it. Fixed rules in
`scripts/project_profile.py` turn the facts into a level per topic:

| Level | Effect |
|---|---|
| strict | Decision required and it must be proven by a check |
| standard | Decision required |
| light | Practices injected, nothing to record |
| off | Topic skipped (only by hand) |

- Claude can record a fact the user states in the conversation (`domain`, `stage`, `exposure`), with the
  user's words as the reason. Those survive rescans.
- A feature the scan never found counts as standard when a prompt introduces it.
- Floor: when the app holds personal data and is not internal, personal data, access control and secrets
  never drop below standard.
- To set a level by hand, add it under `"overrides"` in the file, for example `{"dependencies": "off"}`.

```bash
python3 scripts/project_profile.py show --project /path/to/project
```

## Keeping secrets out of the conversation

| What | Reaction |
|---|---|
| A password written in a sentence, an API key or token, a private key, a database URL with a password, a payment card number, a Turkish national ID number, an IBAN | The prompt is stopped. The message names the kind of value, never the value. Sending it again with the words `guardrail: allow` lets it through, for fake and test values. |
| An email address or a phone number | The prompt is sent. The user is told, and Claude is told to keep the value out of code, logs, commits and the ledger. |
| Reading `.env`, a private key, a credentials file, also through `cat`, `head`, `grep` and the like | Refused. Claude is pointed to the example file, or to `read_guard.py names FILE`, which lists the variable names without their values. |

The band offers **Allow once** and **Always allow** after a refused read; "always" is stored as
`"allow_secret_files": true` in `security/profile.json`.

Limits: this is pattern matching. A username or a person's name has no shape to match, a secret printed by a
script or `printenv` is not caught, and a stopped prompt still sits in the local prompt history.

## The band and the panel

The band above the prompt shows the open, verified and stated counts and opens the panel. It also carries what
needs an answer right now: a refused read with its Allow buttons, a stopped prompt, and **Run baseline** for a
project with no decisions yet.

The panel (`/security-ledger`) shows the profile as tags, one bar and three counts for all decisions, a bar per
topic, and the latest decisions. Open questions are cards, strict topics first, three at a time. Each card has
two answers:

- **Ask Claude** starts a turn on that question; Claude proposes what would close it and asks before changing code.
- **Accept risk** replaces the question with a decision that says the risk was accepted. It writes on one click;
  the question stays in the ledger's history.

## The evidence pack

Written to `security/evidence-pack/` in the project:

- `README.md`: summary counts, the system profile and level per topic, open questions, topics with no decision
- `data-map.md`: personal data (what, why, where, shared with, retention)
- `decision-register.md`: every decision with date, commit, status and check
- `questionnaire.md`: draft answers to 12 common customer security questions. Decided answers and the project's own
  open questions are listed apart, so an open question is never sent as an answer
- `components.md`: declared dependencies (not a full SBOM)
- `checks.md`: the secrets scan, the dependency audit, and what the tool does not check
- `regulation-map.md`: which decisions support which clause of GDPR, KVKK, the Cyber Resilience Act (Annex I) and
  NIS2 (Art. 21(2)), and which clauses the tool has no topic for
- `evidence-pack.html`: the whole pack as one page to read or print to PDF; internal, with open questions
- `evidence-pack-customer.html`: the same page with the open questions left out, and a line saying so

The dependency audit runs the package manager's own audit (`pnpm audit`, `npm audit`, or `pip-audit`) when the
pack is built. It needs the network and sends dependency names and versions to the registry, as the package
manager does. A project without a lockfile or without the tool installed is reported as not checked. Yarn is
not supported yet.

The regulation map is an index of evidence, not a statement of compliance. The clause lists are in
`regulations.json`; the CRA and NIS2 lists were checked against the adopted texts, the GDPR and KVKK article
numbers were not re-read against the official texts, and the link from each clause to a topic is a judgement
that someone who knows the regulation should review.

Every entry is labelled verified (the ledger ran the check given with `--run` and it passed), self-attested, open,
or not applicable. Verified entries recorded before 0.3.0 have no stored run and are shown as "reported as verified".
The pack is a self-assessment, not an audit or certification.

## Install

In Claude Code:

```
/plugin install sheriff-security-guardrail --marketplace bcanustundag/sheriff-security-guardrail
```

Or run it from a clone without installing:

```bash
git clone https://github.com/bcanustundag/sheriff-security-guardrail
claude --plugin-dir ./sheriff-security-guardrail
```

Then ask for something like "add a signup form that stores email and phone", and afterwards run
`/sheriff-security-guardrail:evidence-pack`.

The scripts also run on their own (Python 3.9+, no dependencies):

```bash
python3 scripts/ledger.py list --project /path/to/project
python3 scripts/ledger.py resolve --project /path/to/project --id D-0005 --decision "Rate limit of 5 per minute per IP added."
python3 scripts/checks.py secrets --project /path/to/project
python3 scripts/dep_audit.py --project /path/to/project
python3 scripts/build_pack.py --project /path/to/project
```

## Tuning

Everything that decides what is asked lives in `topics.json`: what triggers a topic, its practices,
its questions, and the questionnaire mapping. Edit that file to change the weight or add a topic.
Which clause each topic supports is in `regulations.json`.

- `keywords`: enough on their own; a plural also counts
- `patterns`: regular expressions, with `{person}`, `{contact}`, `{see}` and `{cosmetic}` filled in from `vocabulary`
- `weak`: ambiguous words such as "comment", ignored when the request only changes how something looks
- `code`: rules for changed code. `path`, `added` (one added line) and `file` (the whole file) are regular
  expressions that must all match; `fresh` skips a name that was also on a removed line, such as a version bump

Only lines added since the session started count, and tests, documentation and lockfiles are ignored. To see what a
past commit would have raised:

```bash
python3 scripts/code_triggers.py --project /path/to/project --commit <rev>
```

## Which folder is the project

A session can start in any subfolder. The project is the nearest folder with a ledger, else the repository root,
else (for a folder its repository does not track) the nearest one with a manifest such as `package.json`.

## Tests

```bash
python3 -m unittest discover -s tests   # hooks, scanner, ledger, triggers
claude plugin test .                    # the band and the panel
```

## Not built yet

- "Verified" proves that the command passed, not that it tests the decision. A person still has to judge that.
- `--run` executes the command it is given, so do not add a permission rule that always allows `ledger.py`.
- Shell edits are found by comparing with git, so they are missed in a folder without git, and files you change
  yourself during a session count as changed too.
- No analysis of the application's own code for flaws, and no testing of the running app. The dependency audit
  runs only when the pack is built; nothing schedules it.
- Topic detection is pattern matching on the prompt and on added lines. The code rules know common JavaScript,
  TypeScript, Python, Go and SQL forms; a rule removed or loosened inside an existing function is not noticed.
- The profile calls any web app "public"; it has no level for an app that sits entirely behind a login.
- The questionnaire is generic; it is not yet worded per regulation.

## License

MIT. See [LICENSE](LICENSE).
