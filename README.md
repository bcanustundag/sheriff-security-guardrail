<img src=".claude-plugin/icon.png" alt="Sheriff badge" width="96">

# sheriff-security-guardrail

Sheriff is a Claude Code plugin that keeps watch over security and privacy while you build with an LLM.
It also writes down the decisions you make along the way and turns them into an evidence pack you can
hand to a customer.

## Install

In Claude Code:

```
/plugin install sheriff-security-guardrail --marketplace bcanustundag/sheriff-security-guardrail
```

Sheriff needs Python 3.9 or later, available as `python3`. Then ask for something like "add a signup form
that stores email and phone", and afterwards run `/sheriff-security-guardrail:evidence-pack`.

Sheriff runs scripts on your machine and may contact your package registry to check your
dependencies. Read [what it runs, sends and stores](#what-sheriff-runs-sends-and-stores) before you install it.

## Why this exists

An LLM writes code faster than anyone can review it. In one afternoon it can add an endpoint, a table
with people's phone numbers in it and a handful of new packages, and all of it works well enough that you
move on. Nobody asked who may call the endpoint or how long the phone numbers are kept, because the
request was "add a signup form" and the form works.

That is a very big gun to carry around a codebase. It is fast and powerful, and it fires in whatever
direction you happen to be pointing. The safeguards most teams have were made for a slower pace: a
security review before release, a checklist someone fills in once a quarter. By the time those arrive,
the code is weeks old and the decision was made by default.

I think software built this way needs a guardrail that is there the whole time you are developing: when
you type the prompt, when the code changes, and when the turn ends. Sheriff is my attempt at one. It
stands next to you while you work. It stops a password before the model sees it, raises the question your
request skipped, and keeps a record of what was decided and how it was checked.

It does this with pattern matching, a list of practices and a ledger. It does not analyse your code for
flaws. The limits are spelled out in "Not built yet" at the end.

## How it works

| Step | What happens | File |
|---|---|---|
| Guard | A prompt that carries a secret or an identity number is stopped before the model sees it, reads of secret files and dumps of the environment are refused, and a secret a command prints is cut from its output. See "Keeping secrets out of the conversation". | `scripts/sensitive.py`, `scripts/prompt_hook.py`, `scripts/read_guard.py`, `scripts/output_guard.py` |
| Baseline | For an existing project, `/sheriff-security-guardrail:baseline` records once what the code already does, and where the gaps are, so later requests only ask about what is new. | `commands/baseline.md` |
| Ask | When your prompt mentions a security topic, Sheriff gives Claude a short reminder with the question it carries. Each topic is mentioned once per session, three at most per prompt. Questions and requests that only change how something looks get no reminder. A request that changes who may see or do something, or deletes or exports people's data, gets the full practices and questions at once, because the code change behind it can be too small to recognise. | `scripts/prompt_hook.py`, `topics.json` |
| Notice | When changed code touches a topic (a new endpoint, a personal field in the schema, a new package), Sheriff raises it in full right after the edit, with its practices and questions, and names the file that caused it. | `scripts/code_triggers.py`, `scripts/post_edit_hook.py` |
| Build | Claude follows the method in the skill: answer from the code, make the answer true, prove it with a check where possible. | `skills/security-practices/SKILL.md` |
| Record | Each decision goes into `security/ledger.json` in your project. If files changed (by any tool, shell commands and commits included) and a topic raised in full has no decision, Claude is stopped once and asked to record one or mark the topic not applicable. "Not applicable" counts only in the session it was recorded in. | `scripts/ledger.py`, `scripts/stop_hook.py` |
| Check | Every changed file is scanned for hardcoded secrets, shell edits included. A finding goes straight back to Claude to remove. | `scripts/checks.py`, `scripts/post_edit_hook.py` |
| Show | A band above the prompt and a panel beside the chat. See "The band and the panel". | `hooks/register.tsx` |
| Prove | `/sheriff-security-guardrail:evidence-pack` builds the pack from the ledger. | `scripts/build_pack.py` |

## The project profile

On the first prompt of a session Sheriff scans the project folder and writes `security/profile.json`. The
scan reads manifests and source files. It uses no network and no model, and it does not ask you to
confirm anything. Fixed rules in `scripts/project_profile.py` turn what it found into a level per topic:

| Level | Effect |
|---|---|
| strict | Decision required and it must be proven by a check |
| standard | Decision required |
| light | Practices injected, nothing to record |
| off | Topic skipped (only by hand) |

The level applies once the topic is raised in full. A prompt that only mentions it gets the same short
reminder at every level except off.

- In a finance app, personal data, sign-in, access control and secrets are strict. Input handling, uploads
  and logging are standard. In health and education apps those are strict too. Payments make secrets,
  third parties and abuse strict in any app.

- If you state a fact in the conversation (`domain`, `stage`, `exposure`), Claude can record it with your
  words as the reason. Those facts survive rescans.
- Exposure is `public`, `behind-login` or `internal`. A web app counts as behind a login when the scan
  finds a sign-in check that covers the whole app, such as a Next.js `middleware.ts` that uses the auth
  library, `app.use(requireAuth)` in Express, or Django's `LoginRequiredMiddleware`. It lowers the abuse
  topic one step, because strangers reach only the sign-in page, and it leaves every other topic alone.
  With payments in the app, abuse stays where it was.
- The scan also reads what that sign-in check leaves out: the exceptions in a Next.js `matcher`, and
  Express routes registered above the check. Sign-in pages and static files don't count. If anything
  else answers without a sign-in (a webhook, a cron endpoint, a share link), the profile names it and
  abuse is not lowered. The same holds when the exceptions are decided in code the scan can't follow.
- Data held is `personal`, `accounts`, `special`, `payment` or nothing. `accounts` means the only
  personal fields are the email or phone of the people who sign in, found in the sign-in code itself.
  Those are still personal data in law, but the app does not process anyone else's, so the personal-data
  topic stays light. A customer table with an email, or an account that also holds a birth date or an
  address, counts as `personal`.
- A feature the scan never found counts as standard when a prompt introduces it.
- There is a floor: when the app holds personal data and is not internal, personal data, access control
  and secrets never drop below standard.
- To set a level by hand, add it under `"overrides"` in the file, for example `{"dependencies": "off"}`.

```bash
python3 scripts/project_profile.py show --project /path/to/project
```

## Keeping secrets out of the conversation

| What | Reaction |
|---|---|
| A password written in a sentence, an API key or token, a private key, a database URL with a password, a payment card number, a Turkish national ID number, an IBAN | The prompt is stopped. The message names the kind of value, never the value. Sending it again with the words `guardrail: allow` lets it through, for fake and test values. |
| An email address or a phone number | The prompt is sent. You are told, and Claude is told to keep the value out of code, logs, commits and the ledger. |
| Reading `.env`, a private key, a credentials file, also through `cat`, `head`, `grep` and the like | Refused. Claude is pointed to the example file, or to `read_guard.py names FILE`, which lists the variable names without their values. |
| A command that dumps the environment or a stored token: `printenv`, a bare `env`, `export -p`, an `echo` of a variable named like a key or token, `gh auth token`, `docker compose config` | Refused before it runs. Claude is pointed to `read_guard.py envnames`, which lists the variable names without their values. `env NAME=value command` and `set -e` run as usual. |
| Any other command whose output holds a key, a token, a password or a connection string with a password | The command runs, and each such line is replaced by a note naming the kind of value before Claude reads the output. The other lines are untouched. |

After a refused read the band offers **Allow once** and **Always allow**. "Always" is stored as
`"allow_secret_files": true` in `security/profile.json`.

This is pattern matching, so it has blind spots. A username or a person's name has no shape to match. A
secret with no recognisable shape gets through in a command's output, and so does one that a command
prints across several lines. A stopped prompt still sits in your local
prompt history.

## The band and the panel

![Claude Code with the Sheriff ledger panel open on a demo shop: profile tags, one verified, four stated and three open decisions, an open question with Accept risk and Ask Claude buttons, and the band above the prompt](docs/panel.png)

The screen above is Claude Code running in an invented shop project, with the panel open and the band
above the prompt. It was captured from a real session and drawn from the terminal's output.

The band sits above the prompt. It shows how many decisions are open, verified and stated, and it opens
the panel. It also carries whatever needs an answer right now: a refused read with its Allow buttons, a
stopped prompt, and **Run baseline** for a project with no decisions yet.

The panel (`/security-ledger`) shows the profile as tags, one bar and three counts for all decisions, a
bar per topic, and the latest decisions. Open questions appear as cards, strict topics first, three at a
time. Each card has two answers:

- **Ask Claude** starts a turn on that question. Claude proposes what would close it and asks before
  changing code.
- **Accept risk** replaces the question with a decision that says the risk was accepted. It writes on one
  click, and the question stays in the ledger's history.

## The evidence pack

![The evidence pack for a demo shop: counts of verified, stated and open decisions, the system profile, coverage per topic and the open questions](docs/evidence-pack.png)

The picture shows the pack for an invented shop, built by the plugin from a demo ledger.

The pack is written to `security/evidence-pack/` in your project:

- `README.md`: summary counts, the system profile and level per topic, open questions, topics with no decision
- `data-map.md`: personal data (what, why, where, shared with, retention)
- `decision-register.md`: every decision with date, commit, status and check
- `questionnaire.md`: draft answers to 12 common customer security questions, then the same answers under
  the questions GDPR, KVKK, the CRA and NIS2 each ask, one per clause. Decided answers and the project's
  own open questions are listed apart, so an open question is never sent as an answer. A clause the tool
  has no topic for is marked "answer by hand"
- `components.md`: declared dependencies (not a full SBOM)
- `checks.md`: the secrets scan, the dependency audit, and what the tool does not check
- `regulation-map.md`: which decisions support which clause of GDPR, KVKK, the Cyber Resilience Act
  (Annex I) and NIS2 (Art. 21(2)), and which clauses the tool has no topic for
- `evidence-pack.html`: the whole pack as one page to read or print to PDF. This one is internal and
  includes the open questions
- `evidence-pack-customer.html`: the same page with the open questions left out, and a line saying so

Building the pack also runs the package manager's own audit (`pnpm audit`, `npm audit`, or `pip-audit`).
That step needs the network and sends dependency names and versions to the registry, as the package
manager always does. A project without a lockfile, or without the tool installed, is reported as not
checked. Yarn is not supported yet.

The same audit also runs once a day without being asked. On the first prompt of a session Sheriff starts
it in the background if the last one is more than a day old, or sooner if a lockfile changed. Each high
or critical advisory is then reported to Claude once, at the next prompt, and the band shows a line.
Claude is told to mention it and to upgrade nothing unless you ask. Like the audit in the pack, this
sends dependency names and versions to the registry. To turn it off, add `"dependency_audit": false` to
`security/profile.json`. The last result is kept in the temporary folder and is not part of the pack.

The regulation map is an index of evidence. It does not say you comply. The clause lists are in
`regulations.json`. I checked the CRA and NIS2 lists against the adopted texts. I did not re-read the GDPR
and KVKK article numbers against the official texts, and the link from each clause to a topic is a
judgement that someone who knows the regulation should review.

Every entry carries one of four labels: verified (the ledger ran the check given with `--run` and it
passed), self-attested, open, or not applicable. Verified entries recorded before 0.3.0 have no stored run
and are shown as "reported as verified". The pack is a self-assessment. Nobody has audited or certified it.

## What Sheriff runs, sends and stores

Sheriff has no server, account or telemetry. Nothing goes to the author.

### What it runs

Everything Sheriff starts is a script in this repository, run with `python3`, or one of the programs below.

| When | What runs |
|---|---|
| You send a prompt | `prompt_hook.py` checks it for secrets, scans the project once per session and picks the topics to remind Claude of |
| Claude is about to use Read or Bash | `read_guard.py` decides whether the call would show a secret |
| Claude has used Edit, Write, NotebookEdit or Bash | `post_edit_hook.py` scans the changed files and cleans the command's output |
| Claude is about to end its turn | `stop_hook.py` looks for topics that have no decision |
| A session starts, and after each prompt, Read or Bash call | The panel's code (`hooks/register.tsx`) reads the ledger and profile again. It runs `guard_events.py list`, and at the start of a session `common.py root` |
| You press a button | Allow once, Always allow, Cancel, Block again and Dismiss run `guard_events.py`. Accept risk runs `ledger.py resolve`. Build evidence pack runs `build_pack.py` |

Those scripts start these other programs:

- `git`, to find the project root and see what changed. Sheriff never commits, pushes or fetches.
- `pnpm audit`, `npm audit` or `pip-audit`, for the dependency audit described below.
- The test command given to `ledger.py --run`, when Claude or you ask for a decision to be verified. It runs
  in your project with your permissions.

The two slash commands, `baseline` and `evidence-pack`, let Claude run `python3` commands without asking you
each time while they are in use. The baseline may use that to run a test your project already has.

### What it sends

- **To the package registry:** the dependency audit sends the names and versions of your dependencies to the
  registry your package manager is set up to use. It runs in the background at most once a day, sooner if a
  lockfile changed, and each time you build the evidence pack. For a `requirements.txt` project, `pip-audit`
  also works out the full dependency list, which can download packages and run their build steps. Setting
  `"dependency_audit": false` in `security/profile.json` turns off the background audit. Building the pack
  still runs it.
- **To Claude, as part of your conversation:** the project profile, the practices and questions for a topic,
  decisions already in the ledger for that topic, file names and line numbers of findings, new dependency advisories, and notes about what was stopped. A
  secret that Sheriff recognises is named by its kind and its value is left out.

Sheriff makes no other network calls of its own. A test command you have it run may make some.

### Prompts it submits for you

Only when you press a button:

- **Ask Claude** submits the open question's number, subject and text from the ledger. It asks Claude to
  propose what would close it, to ask you before changing code, and to record the answer with `ledger.py`.
- **Run baseline** runs `/sheriff-security-guardrail:baseline`, as if you had typed it.

If a prompt can't be submitted, its text is put in the prompt box for you to send.

### What it reads and stores

Sheriff reads your project's source files, manifests and git changes. It reads environment variable names, or
the names in a `.env` file, only when `read_guard.py envnames` or `read_guard.py names` is run, and it prints
no values. It doesn't collect or use your credentials.

| Where | What | Kept until |
|---|---|---|
| `security/ledger.json` | Decisions, questions, file names and the test commands that were run | You delete it |
| `security/profile.json` | The project profile and your settings | You delete it |
| `security/evidence-pack/` | The generated pack | You delete it or build it again |
| `sheriff-security-guardrail/` in the system's temporary folder | Session state (topics, file paths, hashes of lines you had already changed), the last audit result, and the kinds of value or file names that were stopped | The system clears its temporary folder, or you delete it |

The files in `security/` are part of your project, so they are committed if you commit them. Sheriff does not
remove any of these files when you uninstall it.

## Running from a clone

To try Sheriff without installing it:

```bash
git clone https://github.com/bcanustundag/sheriff-security-guardrail
claude --plugin-dir ./sheriff-security-guardrail
```

The scripts also run on their own (Python 3.9+, no dependencies):

```bash
python3 scripts/ledger.py list --project /path/to/project
python3 scripts/ledger.py resolve --project /path/to/project --id D-0005 --decision "Rate limit of 5 per minute per IP added."
python3 scripts/checks.py secrets --project /path/to/project
python3 scripts/dep_audit.py --project /path/to/project
python3 scripts/build_pack.py --project /path/to/project
```

## Tuning

Everything that decides what Sheriff asks lives in `topics.json`: what triggers a topic, its practices,
its questions, and the questionnaire mapping. Edit that file to change the weight or add a topic. Which
clause each topic supports is in `regulations.json`.

- `keywords`: enough on their own; a plural also counts
- `patterns`: regular expressions, with `{person}`, `{contact}`, `{see}` and `{cosmetic}` filled in from `vocabulary`
- `weak`: ambiguous words such as "comment", ignored when the request only changes how something looks
- `firm`: patterns that raise the topic in full from the prompt alone
- `question`, `build` and `change` in `vocabulary`: a prompt that asks a question, or has a `cosmetic` word,
  gets no reminder unless it also has a `build` word (or, for a question, a `change` word)
- `code`: rules for changed code. `path`, `added` (one added line) and `file` (the whole file) are regular
  expressions that must all match; `fresh` skips a name that was also on a removed line, such as a version bump

Only lines added since the session started count, and tests, documentation and lockfiles are ignored. To
see what a past commit would have raised:

```bash
python3 scripts/code_triggers.py --project /path/to/project --commit <rev>
```

## Which folder is the project

You can start a session in any subfolder. Sheriff takes the project to be the nearest folder with a
ledger. Failing that it uses the repository root, and for a folder its repository does not track, the
nearest one with a manifest such as `package.json`.

## Tests

```bash
python3 -m unittest discover -s tests   # hooks, scanner, ledger, triggers
claude plugin test .                    # the band and the panel
```

## Not built yet

- "Verified" proves that the command passed. Whether the command really tests the decision is still for
  a person to judge.
- `--run` executes the command it is given, so do not add a permission rule that always allows `ledger.py`.
- Shell edits are found by comparing with git. In a folder without git they are missed, and files you
  change yourself during a session count as changed too.
- Sheriff does not analyse the application's own code for flaws and does not test the running app. The
  dependency audit runs only when you open a session or build the pack, so a project nobody touches is
  not checked.
- Topic detection is pattern matching on the prompt and on added lines. The code rules know common
  JavaScript, TypeScript, Python, Go and SQL forms. A rule removed or loosened inside an existing function
  goes unnoticed. Unless the prompt itself said so ("hide prices from partners"), no decision is
  required for it at the end of the turn.
- "Behind a login" is found by pattern. The scan reads exceptions in a Next.js `matcher` and Express
  route order. For Django, FastAPI and exceptions written as code it reads nothing, and it cannot tell
  whether a route it names protects itself some other way.
- Output is cleaned only for shell commands. What Claude reads through another tool, such as an MCP
  server or a web page, is not checked.
- The per-regulation questions are my wording of each clause. They are not quoted from the regulations
  and have not been reviewed by a lawyer.
- It only works in Claude Code. The scripts are plain Python and would run under another coding agent
  that offers hooks before a prompt and after an edit, but nobody has wired that up.

## License

MIT. See [LICENSE](LICENSE).
