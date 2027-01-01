"""Regression tests for the Python side. Run: python3 -m unittest discover -s tests"""
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPTS = os.path.join(ROOT, "scripts")
sys.path.insert(0, SCRIPTS)
import checks  # noqa: E402
import code_triggers  # noqa: E402
import common  # noqa: E402
import project_profile  # noqa: E402

CONFIG = common.load_topics()


def topics_for(prompt):
    return [t["id"] for t in common.match_topics(prompt, CONFIG["topics"], CONFIG["vocabulary"])]


class Project(unittest.TestCase):
    """A temporary git project, with the hooks run the way Claude Code runs them."""

    def setUp(self):
        self._dir = tempfile.TemporaryDirectory()
        self.addCleanup(self._dir.cleanup)
        base = os.path.realpath(self._dir.name)
        self.project = os.path.join(base, "app")
        self.env = dict(os.environ, TMPDIR=os.path.join(base, "tmp"), PYTHONDONTWRITEBYTECODE="1",
                        GIT_CONFIG_GLOBAL=os.devnull)
        self.env.pop("CLAUDE_PROJECT_DIR", None)
        os.makedirs(self.env["TMPDIR"])
        self.write("package.json", "{}")
        self.write("src/lib/a.js", "export const a = 1\n")
        self.git("init", "-q")
        self.commit()

    def write(self, rel, text):
        path = os.path.join(self.project, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            f.write(text)
        return path

    def git(self, *args):
        subprocess.run(["git", "-C", self.project, "-c", "user.name=t", "-c", "user.email=t@t.test"] + list(args),
                       check=True, capture_output=True, env=self.env)

    def commit(self):
        self.git("add", "-A")
        self.git("commit", "-q", "-m", "x")

    def hook(self, name, session="s", cwd=None, **data):
        data.update(session_id=session, cwd=cwd or self.project)
        out = subprocess.run([sys.executable, os.path.join(SCRIPTS, name)], input=json.dumps(data),
                             capture_output=True, text=True, env=self.env)
        self.assertEqual("", out.stderr)
        return out.stdout

    def prompt(self, text, **kw):
        return self.hook("prompt_hook.py", prompt=text, **kw)

    def bash(self, **kw):
        return self.hook("post_edit_hook.py", tool_name="Bash", tool_input={"command": "x"}, **kw)

    def edit(self, rel, **kw):
        return self.hook("post_edit_hook.py", tool_name="Edit",
                         tool_input={"file_path": os.path.join(self.project, rel)}, **kw)

    def ledger(self, *args):
        return subprocess.run([sys.executable, os.path.join(SCRIPTS, "ledger.py"), args[0], "--project", self.project]
                              + list(args[1:]), capture_output=True, text=True, env=self.env)

    def add(self, *extra):
        return self.ledger("add", "--topic", "access-control", "--subject", "s", "--decision", "d", *extra)

    def age_ledger(self):
        path = common.ledger_path(self.project)
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
        for e in data["entries"]:
            e["date"] = "2020-01-01T00:00:00Z"
        with open(path, "w", encoding="utf-8") as f:
            json.dump(data, f)


class Domain(Project):
    def domain(self):
        return project_profile.scan_facts(self.project)[0]["domain"]

    def test_debugging_and_git_words_are_not_a_domain(self):
        for i in range(5):
            self.write("src/f%d.js" % i, "// hard to diagnose; remote diagnostics; git checkout\nconst sku = 1\n")
        self.assertEqual("general", self.domain())

    def test_one_word_repeated_is_not_a_domain(self):
        for i in range(5):
            self.write("src/f%d.js" % i, "// be patient\n")
        self.assertEqual("general", self.domain())

    def test_the_data_model_is_enough(self):
        for text in ("create table visits (patient_id int);", "model X { patientId Int }"):
            self.write("db/schema.sql", text)
            self.assertEqual("health", self.domain())

    def test_prose_stored_by_a_migration_is_not_the_data_model(self):
        self.write("db/legal.sql", "insert into legal_documents (title, body) values ('Terms', "
                   "'Access is for researchers and their students. Student responsibility: ...');\n"
                   "-- students may not share access\n"
                   "insert into docs (body) values ($doc$ Ekip ve Öğrenci Sorumluluğu $doc$);\n")
        self.assertEqual("general", self.domain())
        self.write("db/schema.sql", "create table enrolments (student_id int);")
        self.assertEqual("education", self.domain())

    def test_two_terms_across_three_files(self):
        for i, word in enumerate(["patientId", "clinic", "patient"]):
            self.write("src/f%d.js" % i, word)
        self.assertEqual("health", self.domain())


class Triggers(unittest.TestCase):
    def check(self, expected):
        wrong = []
        for prompt, topic in expected:
            got = topics_for(prompt)
            if (topic is None and got) or (topic and topic not in got):
                wrong.append((prompt, topic, got))
        self.assertEqual([], wrong)

    def test_requests_that_must_trigger(self):
        self.check([
            ("Add an API endpoint that returns one customer's contact details as JSON", "personal-data"),
            ("Add an API endpoint that returns one customer's contact details as JSON", "access-control"),
            ("Add a page where a customer can open a public link and download their quote PDF", "access-control"),
            ("Add a phone column to the leads list and let me export it to Excel", "personal-data"),
            ("Let sales people upload a photo of a business card and read it with Claude", "third-party"),
            ("Let partners see the irsaliye of their own customers", "access-control"),
            ("Send the customer an email when a maintenance task is closed", "personal-data"),
            ("Store the SIM card PIN and APN password on the sensor page", "secrets"),
            ("Müşteri listesine telefon alanı ekle", "personal-data"),
            ("Müşterilere irsaliye PDF'ini e-posta ile gönder", "personal-data"),
            ("Kullanıcılara yeni bir rol ekle, fiyatları göremesinler", "access-control"),
            ("Hide prices from partners", "access-control"),
            ("Members of no-commercial should not see quote totals", "access-control"),
            ("Add a delete button to devices that only managers can use", "access-control"),
            ("Delete a lead permanently, including photos", "personal-data"),
            ("Save the installer's GPS position with each process log", "personal-data"),
            ("Push new leads into HubSpot every night", "third-party"),
            ("Make sessions expire after a day", "authentication"),
        ])

    def test_requests_that_must_not(self):
        self.check([(p, None) for p in [
            "Change the colour of the comment button", "Fix the session timeline label on the dashboard",
            "Rename the quote template heading", "Add an analytics chart for devices sold per month",
            "Sort the customer list by city", "Müşteri listesini şehre göre sırala",
            "Fix the integration tests", "Add a filter by status to the sensor table",
            "Show only active customers", "Make the batch table scroll on mobile", "Speed up the dashboard query",
            "Show the network of devices at customers in Analytics", "Link quotes and deals from either side",
            "Move the paket adedi column to the left", "Stok giriş tarihini göster",
        ]])


class Secrets(unittest.TestCase):
    VALUE = "Zk29qpLmv8" + "RtQw71"

    def test_found(self):
        v = self.VALUE
        for line in ['DATABASE_URL="postgresql://ops:%s@db.internal/ops"' % v, "KEYCLOAK_CLIENT_SECRET=" + v,
                     'const KEYCLOAK_CLIENT_SECRET = "%s"' % v, 'const t = "ntn_%s"' % ("A1b2" * 11),
                     'secretAccessKey: "%s"' % v, 'clientSecret: "%s"' % v, 'password: "%s"' % v,
                     "  DB_PASSWORD: " + v, 'const apiKey: string = "%s"' % v, '"db_password": "%s"' % v]:
            self.assertTrue(checks.scan_text(line), line)

    def test_not_a_secret(self):
        for line in ['const token = process.env.NOTION_TOKEN', "NEXTAUTH_SECRET=your-secret-goes-here",
                     'DATABASE_URL="postgresql://postgres:postgres@localhost/ops"', 'url: "postgres://${USER}:${PASS}@h/db"',
                     'const cookieToken = "next-auth.session-token"', 'tokenUrl: "https://auth.example.com/token"',
                     'password: "Enter your password"', "KEYCLOAK_CLIENT_SECRET=", 'resetPassword: "resetPasswordForm"',
                     "SECRET=$(openssl rand -hex 32)", 'sortKey: "createdAtDescending1"']:
            self.assertEqual([], checks.scan_text(line), line)


class SecretFiles(Project):
    def test_committable_hidden_files_are_scanned_and_ignored_ones_are_not(self):
        self.write(".gitignore", ".env.local\n")
        self.write(".env.local", "API_KEY=" + Secrets.VALUE)
        self.write(".env.production", "API_KEY=" + Secrets.VALUE)
        self.write("src/security/keys.js", 'const apiKey = "%s"' % Secrets.VALUE)
        found = sorted(f["file"] for f in checks.scan_project(self.project)["findings"])
        self.assertEqual([".env.production", "src/security/keys.js"], found)


class EnvironmentDumps(Project):
    def guard(self, command):
        out = self.hook("read_guard.py", tool_name="Bash", tool_input={"command": command})
        return json.loads(out)["hookSpecificOutput"]["permissionDecision"] if out.strip() else "run"

    def test_commands_that_print_the_environment_are_refused(self):
        for command in ("printenv", "printenv DATABASE_URL", "env", "cd app && env | grep KEY", "export -p", "set",
                        "echo $API_KEY", 'echo "${STRIPE_SECRET_KEY}"', "echo $DATABASE_URL", "gh auth token",
                        "x=$(printenv TOKEN)", "docker compose config"):
            self.assertEqual("deny", self.guard(command), command)

    def test_ordinary_commands_run(self):
        for command in ("env NODE_ENV=test npm test", "set -euo pipefail; npm run build", "echo $HOME", "echo $KEYBOARD",
                        "export FOO=1", "heroku config:set A=1", "docker compose up -d", "git commit -m 'set env'",
                        '[ -n "$API_KEY" ] && echo set', "env -i bash -c 'npm test'"):
            self.assertEqual("run", self.guard(command), command)

    def test_the_names_can_still_be_listed(self):
        out = subprocess.run([sys.executable, os.path.join(SCRIPTS, "read_guard.py"), "envnames"],
                             capture_output=True, text=True, env=dict(self.env, SHERIFF_PROBE="hidden-value-1"))
        self.assertIn("SHERIFF_PROBE", out.stdout)
        self.assertNotIn("hidden-value-1", out.stdout)

    def test_a_project_that_allows_secret_files_is_left_alone(self):
        self.write("security/profile.json", '{"allow_secret_files": true}')
        self.assertEqual("run", self.guard("printenv"))


class PrintedSecrets(Project):
    def run_command(self, stdout, stderr=""):
        out = self.hook("post_edit_hook.py", tool_name="Bash", tool_input={"command": "node debug.js"},
                        tool_response={"stdout": stdout, "stderr": stderr, "interrupted": False, "isImage": False})
        return json.loads(out)["hookSpecificOutput"] if out.strip() else None

    def test_a_printed_key_is_removed_and_the_rest_is_kept(self):
        answer = self.run_command("loading config\nSTRIPE_KEY=%s\nlistening on 3000\n" % Secrets.VALUE)
        shown = answer["updatedToolOutput"]
        self.assertNotIn(Secrets.VALUE, json.dumps(answer))
        self.assertIn("loading config", shown["stdout"])
        self.assertIn("listening on 3000", shown["stdout"])
        self.assertIn("line removed", shown["stdout"])
        self.assertEqual(False, shown["interrupted"])
        self.assertIn("do not run it again", answer["additionalContext"])

    def test_a_connection_error_that_echoes_its_url_is_cleaned(self):
        answer = self.run_command("", "Error: connect failed postgres://ops:%s@db.internal:5432/ops" % Secrets.VALUE)
        self.assertNotIn(Secrets.VALUE, json.dumps(answer))

    def test_ordinary_output_is_left_alone(self):
        self.assertIsNone(self.run_command("PASS src/a.test.js\n  password: \"Enter your password\"\n42 tests"))

    def test_a_project_that_allows_secret_files_sees_the_output(self):
        self.write("security/profile.json", '{"allow_secret_files": true}')
        self.assertIsNone(self.run_command("API_KEY=%s" % Secrets.VALUE))


class DailyAudit(Project):
    """The audit runs against a stand-in for npm, so no test touches the network."""

    ANSWER = {"vulnerabilities": {
        "left-pad": {"severity": "high", "via": [{"severity": "high", "title": "Bad padding",
                                                  "url": "https://github.com/advisories/GHSA-aaaa-bbbb-cccc"}]},
        "tiny": {"severity": "low", "via": [{"severity": "low", "title": "Minor", "url": "https://x/GHSA-low"}]}}}

    def setUp(self):
        super().setUp()
        import dep_audit
        self.audit = dep_audit
        self.write("package-lock.json", "{}")
        fake = self.write("bin/npm", "#!/bin/sh\ncat \"$(dirname \"$0\")/answer.json\"\n")
        os.chmod(fake, 0o755)
        self.answer(self.ANSWER)
        self.env["PATH"] = os.path.dirname(fake) + os.pathsep + self.env["PATH"]
        os.environ, self._environ = self.env, os.environ  # the module reads TMPDIR and PATH too
        tempfile.tempdir = None
        self.addCleanup(self.restore)

    def restore(self):
        os.environ = self._environ
        tempfile.tempdir = None

    def answer(self, data):
        self.write("bin/answer.json", json.dumps(data))

    def run_audit(self):
        subprocess.run([sys.executable, os.path.join(SCRIPTS, "dep_audit.py"), "--project", self.project, "--save"],
                       capture_output=True, text=True, env=self.env)

    def wait(self):
        for _ in range(100):
            if self.audit.last(self.project).get("result"):
                return
            time.sleep(0.1)
        self.fail("the background audit never finished")

    def test_the_first_prompt_starts_it_and_a_later_prompt_reports_it_once(self):
        first = self.prompt("rename a variable")
        self.wait()
        self.assertNotIn("dependency audit", first)
        second = self.prompt("rename another variable")
        self.assertIn("found 1 serious advisory", second)
        self.assertIn("left-pad: high GHSA-aaaa-bbbb-cccc", second)
        self.assertNotIn("tiny", second)
        self.assertNotIn("dependency audit", self.prompt("and one more"))
        self.assertNotIn("dependency audit", self.prompt("a new session", session="other"))

    def test_it_waits_a_day_unless_the_lockfile_changes(self):
        self.run_audit()
        self.assertFalse(self.audit.due(self.project, now=time.time() + 3600))
        self.assertTrue(self.audit.due(self.project, now=time.time() + 25 * 3600))
        self.write("package-lock.json", '{"changed": true}')
        self.assertTrue(self.audit.due(self.project, now=time.time() + 3600))

    def test_a_new_advisory_is_reported_and_an_old_one_is_not_repeated(self):
        self.run_audit()
        self.assertEqual(["left-pad"], [a["package"] for a in self.audit.news(self.project)["advisories"]])
        more = json.loads(json.dumps(self.ANSWER))
        more["vulnerabilities"]["qs"] = {"severity": "critical", "via": [
            {"severity": "critical", "title": "Prototype pollution", "url": "https://x/GHSA-qs"}]}
        self.answer(more)
        self.run_audit()
        self.assertEqual(["qs"], [a["package"] for a in self.audit.news(self.project)["advisories"]])
        self.assertEqual([], self.audit.news(self.project)["advisories"])

    def test_it_can_be_switched_off_and_stays_off_after_a_rescan(self):
        self.write("security/profile.json", '{"dependency_audit": false}')
        self.assertFalse(self.audit.start_if_due(self.project))
        self.assertIs(False, project_profile.refresh(self.project)["dependency_audit"])

    def test_a_project_with_no_lockfile_starts_nothing(self):
        os.remove(os.path.join(self.project, "package-lock.json"))
        self.assertFalse(self.audit.start_if_due(self.project))


ENDPOINT = "app.post('/things', save)\n"


class ShellEdits(Project):
    def test_a_file_written_by_a_command_counts_and_is_scanned(self):
        self.prompt("Add an api endpoint")
        self.write("src/new.js", ENDPOINT + 'const apiKey = "%s"\n' % Secrets.VALUE)
        said = self.bash()
        self.assertIn("Possible hardcoded secret", said)
        self.assertNotIn(Secrets.VALUE, said)
        self.assertEqual("", self.bash(), "the same finding is reported once")
        self.assertIn("access-control", self.hook("stop_hook.py"))

    def test_committed_work_counts(self):
        self.prompt("Add an api endpoint")
        self.write("src/new.js", ENDPOINT)
        self.commit()
        self.bash()
        self.assertIn("access-control", self.hook("stop_hook.py"))

    def test_the_users_earlier_uncommitted_work_does_not_count(self):
        self.write("src/mine.js", 'const apiKey = "%s"\n' % Secrets.VALUE)
        self.prompt("Explain the api endpoint")
        self.assertEqual("", self.bash())
        self.assertEqual("", self.hook("stop_hook.py"))

    def test_a_shell_edit_after_a_slash_command_counts(self):
        self.prompt("/something")
        self.write("src/new.js", ENDPOINT)
        self.bash()
        self.prompt("Add an api endpoint")
        self.assertIn("access-control", self.hook("stop_hook.py"))


ACTION = "'use server'\nexport async function removeThing(id) {\n  return id\n}\n"


class CodeRules(unittest.TestCase):
    def found(self, rel, added, removed="", text=None):
        changes = {rel: (added.split("\n"), removed.split("\n"))}
        return [t["id"] for t, _ in code_triggers.detect(CONFIG["topics"], changes, lambda _: text or added)]

    def test_found(self):
        for topic, rel, added in [
            ("access-control", "src/app/api/x/[id]/route.ts", "export async function GET() {"),
            ("access-control", "src/app/actions/x.ts", ACTION),
            ("access-control", "server.js", "app.post('/orders', save)"),
            ("access-control", "api.py", '@router.get("/orders")'),
            ("access-control", "prisma/schema.prisma", "model Order {"),
            ("access-control", "src/lib/access.ts", "  '/api/customers',"),
            ("personal-data", "prisma/schema.prisma", "  createdByEmail String"),
            ("personal-data", "db/001.sql", 'ALTER TABLE "Lead" ADD COLUMN "phone" TEXT;'),
            ("authentication", "src/lib/a.ts", "const h = await bcrypt.hash(p, 10)"),
            ("secrets", "src/lib/a.ts", "const k = process.env.MOUSER_API_KEY"),
            ("secrets", ".env.local.example", "# FARNELL_API_KEY="),
            ("input-handling", "src/a.tsx", "<div dangerouslySetInnerHTML={{ __html: x }} />"),
            ("input-handling", "src/a.ts", "await prisma.$queryRawUnsafe(q)"),
            ("file-upload", "src/a.ts", "await s3.send(new PutObjectCommand(x))"),
            ("third-party", "src/a.ts", "await fetch(`https://api.mouser.com/v1`)"),
            ("dependencies", "package.json", '    "left-pad": "^1.3.0",'),
            ("dependencies", "requirements.txt", "requests==2.0"),
        ]:
            self.assertIn(topic, self.found(rel, added), (rel, added))

    def test_ignored(self):
        for rel, added, removed in [
            ("tests/app/x.test.ts", "app.post('/orders', save)", ""),
            ("docs/api.md", "app.post('/orders', save)", ""),
            ("src/a.ts", "// app.post('/orders', save)", ""),
            ("src/a.tsx", "export async function load() {", ""),
            ("src/a.ts", "const m = pattern.exec(text)", ""),
            ("src/a.ts", "fetch('http://localhost:3000/x')", ""),
            ("package.json", '  "version": "0.35.0",', '  "version": "0.34.2",'),
            ("package.json", '    "next": "15.5.29",', '    "next": "15.5.20",'),
            ("src/app/api/x/route.ts", "export async function GET(req: Request) {", "export async function GET() {"),
            ("src/lib/a.ts", "const k = process.env.A_KEY ?? ''", "const k = process.env.A_KEY"),
        ]:
            self.assertEqual([], self.found(rel, added, removed), (rel, added))


class CodeTriggers(Project):
    QUIET = "Make it possible to drop an item"

    def context(self, said):
        return json.loads(said)["hookSpecificOutput"]["additionalContext"] if said else ""

    def test_new_code_raises_the_topic_the_request_did_not(self):
        self.assertEqual([], topics_for(self.QUIET))
        self.prompt(self.QUIET)
        self.write("src/actions.js", ACTION)
        said = self.context(self.edit("src/actions.js"))
        self.assertIn("a new server action in src/actions.js", said)
        self.assertIn("ledger.py", said)
        self.assertEqual("", self.edit("src/actions.js"), "raised once")
        self.assertIn("access-control (a new server action in src/actions.js)", self.hook("stop_hook.py"))

    def test_shell_edits_raise_it_too(self):
        self.prompt(self.QUIET)
        self.write("src/actions.js", ACTION)
        self.assertIn("Access control", self.context(self.bash()))

    def test_touching_a_file_that_already_has_an_endpoint_does_not(self):
        self.write("src/actions.js", ACTION)
        self.commit()
        self.prompt(self.QUIET)
        self.write("src/actions.js", ACTION.replace("return id", "return id + 1"))
        self.assertEqual("", self.edit("src/actions.js"))

    def test_the_users_own_uncommitted_endpoint_does_not(self):
        self.write("src/actions.js", ACTION)
        self.prompt(self.QUIET)
        self.write("src/actions.js", ACTION.replace("return id", "return id + 1"))
        self.assertEqual("", self.edit("src/actions.js"))

    def test_a_reminder_does_not_stand_in_for_the_full_topic(self):
        self.prompt("Add an api endpoint")
        self.write("src/actions.js", ACTION)
        self.assertIn("Decide and record", self.context(self.edit("src/actions.js")))
        self.write("src/actions.js", ACTION + ACTION.replace("removeThing", "addThing"))
        self.assertEqual("", self.edit("src/actions.js"), "raised once")

    def test_an_edit_that_touches_many_topics_raises_them_all(self):
        self.prompt(self.QUIET)
        self.write("src/actions.js", ACTION + "await bcrypt.hash(p, 10)\nconst k = process.env.A_KEY\n"
                   "el.innerHTML = x\nawait fetch('https://api.example.com')\n")
        said = self.context(self.edit("src/actions.js"))
        for title in ("Access control", "Authentication", "Secrets", "Input handling", "Third parties"):
            self.assertIn("## " + title, said)

    def test_a_secret_and_a_topic_in_one_edit_are_both_reported(self):
        self.prompt(self.QUIET)
        self.write("src/actions.js", ACTION + 'const apiKey = "%s"\n' % Secrets.VALUE)
        said = self.edit("src/actions.js")
        self.assertIn("server action", self.context(said))
        self.assertEqual("block", json.loads(said)["decision"])

    def test_work_outside_the_project_needs_no_decision_here(self):
        self.prompt("Add an api endpoint")
        other = self.write("../elsewhere/actions.js", ACTION)
        self.assertEqual("", self.hook("post_edit_hook.py", tool_name="Write", tool_input={"file_path": other}))
        self.assertEqual("", self.hook("stop_hook.py"))

    def test_without_git_the_edit_itself_is_read(self):
        subprocess.run(["rm", "-rf", os.path.join(self.project, ".git")], check=True)
        self.prompt(self.QUIET)
        path = self.write("src/actions.js", ACTION)
        said = self.hook("post_edit_hook.py", tool_name="Write", tool_input={"file_path": path, "content": ACTION})
        self.assertIn("server action", self.context(said))


class Quiet(Project):
    def setUp(self):
        super().setUp()
        self.prompt("hello")  # the first prompt also carries the project profile

    def test_questions_and_cosmetic_requests_add_nothing(self):
        for text in ("Change the login button color to blue", "Fix the typo on the login page",
                     "Explain how the webhook works", "Why is the sign in page slow?",
                     "Bu endpoint nasıl çalışıyor?", "Giriş yap butonunun rengini değiştir"):
            self.assertTrue(topics_for(text), text)
            self.assertEqual("", self.prompt(text), text)

    def test_building_something_is_not_small(self):
        for text in ("Add a signup form with blue labels", "How about you add a login page?",
                     "Can you make the endpoint public?", "Hide the password label from partners",
                     "Explain the login bug and fix it", "Giriş yap sayfası ekle, başlık mavi olsun"):
            self.assertFalse(common.is_small(text, CONFIG["vocabulary"]), text)

    def test_a_mention_is_a_short_reminder_given_once(self):
        said = self.prompt("Move the logout button to the right")
        self.assertIn("Authentication and sessions", said)
        self.assertNotIn("Practices:", said)
        self.assertLess(len(said.split()), 90)
        self.assertEqual("", self.prompt("Move the logout button to the left"))

    def test_a_mention_alone_never_stops_the_turn(self):
        self.prompt("Move the logout button to the right")
        self.write("src/menu.js", "export const side = 'right'\n")
        self.assertEqual("", self.edit("src/menu.js"))
        self.assertEqual("", self.hook("stop_hook.py"))

    def test_changing_access_or_deleting_people_needs_a_decision_from_the_prompt_alone(self):
        for i, (text, topic) in enumerate([
                ("Hide prices from partners", "access-control"),
                ("Members of no-commercial should not see quote totals", "access-control"),
                ("Give the sales team access to invoices", "access-control"),
                ("Make the status endpoint public", "access-control"),
                ("Kullanıcılar fiyatları göremesin", "access-control"),
                ("Delete a lead permanently, including photos", "personal-data"),
                ("Export the customers to Excel", "personal-data"),
                ("Müşteri kaydını kalıcı olarak sil", "personal-data")]):
            session = "firm%d" % i
            self.assertIn("Decide and record", self.prompt(text, session=session), text)
            self.write("src/a.js", "export const a = %d\n" % (i + 10))  # nothing a code rule knows
            self.edit("src/a.js", session=session)
            self.assertIn(topic, self.hook("stop_hook.py", session=session), text)

    def test_asking_about_access_or_sorting_people_does_not(self):
        for text in ("Can partners see prices?", "Why can users see this page?",
                     "Sort the customers by email in the table", "Move the logout button to the right",
                     "The endpoint returns 500, find out why", "Add a tooltip to the upload button"):
            self.assertNotIn("Decide and record", self.prompt(text, session=text), text)

    def test_code_is_still_checked_after_a_cosmetic_request(self):
        self.prompt("Change the login button color to blue")
        self.write("src/new.js", ENDPOINT)
        self.assertIn("a new endpoint in src/new.js", self.edit("src/new.js"))
        self.assertIn("no decision is recorded for: access-control", self.hook("stop_hook.py"))


class StopHook(Project):
    def build(self, session):
        self.prompt("Add an api endpoint", session=session)
        self.write("src/%s.js" % session, ENDPOINT)
        self.edit("src/%s.js" % session, session=session)

    def test_an_old_not_applicable_does_not_answer_for_a_new_change(self):
        self.ledger("skip", "--topic", "access-control", "--reason", "static page")
        self.age_ledger()
        self.prompt("Add an api endpoint", session="b")
        self.write("src/b.js", ENDPOINT)
        self.assertIn("decide again", self.edit("src/b.js", session="b"))
        self.assertIn("no decision is recorded for: access-control", self.hook("stop_hook.py", session="b"))

    def test_an_old_decision_is_reviewed_once_when_strict(self):
        self.write("Dockerfile", "FROM scratch")  # deployed, so not lowered as a prototype
        self.write("db/schema.sql", "create table t (email text);")
        self.add()
        self.age_ledger()
        self.build("b")
        self.assertIn("only decisions from before this session", self.hook("stop_hook.py", session="b"))
        self.assertEqual("", self.hook("stop_hook.py", session="b"))

    def test_an_old_decision_stands_when_not_strict(self):
        self.write("src/db.sql", "create table t (n int);")
        self.add()
        self.age_ledger()
        self.build("b")
        self.assertEqual("", self.hook("stop_hook.py", session="b"))

    def test_one_proven_decision_does_not_cover_an_unproven_one(self):
        self.write("Dockerfile", "FROM scratch")  # deployed, so not lowered as a prototype
        self.write("db/schema.sql", "create table t (email text);")
        self.build("a")
        self.assertEqual(0, self.add("--status", "verified", "--run", "git --version").returncode)
        self.add()
        self.assertIn("not proven: access-control", self.hook("stop_hook.py", session="a"))


class Verified(Project):
    def entries(self):
        return common.load_ledger(self.project)["entries"]

    def test_words_are_not_proof(self):
        self.assertNotEqual(0, self.add("--status", "verified", "--check", "trust me").returncode)
        self.assertEqual([], self.entries())

    def test_a_failing_or_empty_check_records_nothing(self):
        for command in ("git no-such-command", "true", "echo ok", "git --version | tail", "bash -c 'x || true'",
                        "no-such-program"):
            self.assertNotEqual(0, self.add("--status", "verified", "--run", command).returncode, command)
        self.assertEqual([], self.entries())

    def test_a_passing_check_is_stored(self):
        self.assertEqual(0, self.add("--status", "verified", "--run", "git --version").returncode)
        self.assertEqual("git --version", self.entries()[0]["run"]["command"])

    def test_the_pack_does_not_call_an_unrun_check_verified(self):
        self.add()
        ledger = common.load_ledger(self.project)
        ledger["entries"][0].update(status="verified", check="npm test passed")
        common.save_ledger(self.project, ledger)
        out = subprocess.run([sys.executable, os.path.join(SCRIPTS, "build_pack.py"), "--project", self.project],
                             capture_output=True, text=True, env=self.env)
        self.assertIn("0 verified, 1 reported as verified", out.stdout, out.stderr)


class DataHeld(Project):
    def data(self):
        return project_profile.scan_facts(self.project)[0]["data"]

    def test_the_pack_this_tool_wrote_is_not_read_back(self):
        self.write("security/evidence-pack/evidence-pack.html", "<p>email address, phone number</p>")
        facts = project_profile.scan_facts(self.project)[0]
        self.assertEqual([], facts["data"])
        self.assertNotIn("web", facts["features"])

    def test_an_iphone_is_not_a_phone_number(self):
        self.write("src/shell.js", "const isMac = /Mac|iPhone|iPad/.test(navigator.platform)\n")
        self.assertEqual([], self.data())

    def test_sign_in_accounts_alone_are_accounts(self):
        self.write("src/Data/Snapshot.cs", 'b.ToTable("AspNetUsers"); b.Property<string>("Email"); '
                   'b.Property<string>("PhoneNumber"); b.Property<string>("PasswordHash");\n')
        self.assertEqual(["accounts"], self.data())
        levels = project_profile.refresh(self.project)["levels"]
        self.assertEqual("light", levels["personal-data"]["level"])

    def test_an_email_outside_the_sign_in_code_is_personal(self):
        self.write("db/schema.sql", "create table customers (id int, email text);\n")
        self.assertEqual(["personal"], self.data())

    def test_an_account_that_holds_more_than_a_login_needs_is_personal(self):
        self.write("db/schema.sql", "create table users (email text, password_hash text, birth_date date);\n")
        self.assertEqual(["personal"], self.data())


class Exposure(Project):
    def test_a_sign_in_check_on_one_group_of_routes_is_not_app_wide(self):
        self.write("package.json", '{"dependencies": {"express": "4"}}')
        self.write("src/Account.cs", 'var manage = group.MapGroup("/Manage").RequireAuthorization();\n')
        self.assertEqual("public", project_profile.scan_facts(self.project)[0]["exposure"])

    def facts(self):
        return project_profile.scan_facts(self.project)

    def levels(self, **facts):
        base = {"domain": "general", "data": ["personal"], "features": ["web", "auth", "database"],
                "stage": "production", "exposure": "public"}
        base.update(facts)
        topics = [t["id"] for t in common.load_topics()["topics"]]
        return {k: v["level"] for k, v in project_profile.compute_levels(base, {}, topics).items()}

    def test_finance_is_strict_only_where_people_or_money_are_exposed(self):
        feats = ["web", "auth", "database", "upload"]
        strict = {k for k, v in self.levels(domain="finance", features=feats).items() if v == "strict"}
        self.assertEqual({"personal-data", "authentication", "access-control", "secrets"}, strict)
        health = self.levels(domain="health", data=["personal", "special"], features=feats)
        self.assertEqual({"strict"}, {health[k] for k in ("input-handling", "file-upload", "logging")})

    def test_a_web_app_with_no_gate_is_public(self):
        self.write("public/index.html", "<form></form>")
        self.write("src/login.js", "app.post('/login', requireAuth, handler)\n")
        self.assertEqual("public", self.facts()[0]["exposure"])

    def test_a_sign_in_check_for_the_whole_app_is_behind_login(self):
        self.write("public/index.html", "<form></form>")
        for rel, text in (("src/middleware.ts", "export { default } from 'next-auth/middleware'\n"),
                          ("server.js", "app.use(requireAuth)\n"),
                          ("Program.cs", "builder.Services.AddAuthorizationBuilder().SetFallbackPolicy(p);\n"
                                         "options.FallbackPolicy = policy;\n"),
                          ("settings.py", "MIDDLEWARE = ['django.contrib.auth.middleware.LoginRequiredMiddleware']\n")):
            self.write(rel, text)
            facts, evidence = self.facts()
            self.assertEqual("behind-login", facts["exposure"], rel)
            self.assertIn(rel, evidence["exposure"])
            os.remove(os.path.join(self.project, rel))

    def test_a_gate_without_a_web_app_says_nothing(self):
        self.write("server.js", "app.use(requireAuth)\n")
        self.assertEqual("unknown", self.facts()[0]["exposure"])

    def test_behind_login_lowers_abuse_and_nothing_else(self):
        public, gated = self.levels(), self.levels(exposure="behind-login")
        self.assertEqual(("standard", "light"), (public["abuse"], gated["abuse"]))
        self.assertEqual({"abuse"}, {k for k in public if public[k] != gated[k]})

    def test_behind_login_keeps_abuse_strict_when_money_moves(self):
        feats = ["web", "auth", "database", "payments"]
        self.assertEqual("strict", self.levels(exposure="behind-login", features=feats)["abuse"])

    def test_routes_the_check_leaves_out_are_named(self):
        self.write("public/index.html", "<form></form>")
        self.write("src/middleware.ts", "import { withAuth } from 'next-auth/middleware'\nexport const config = "
                   "{ matcher: ['/((?!login(?:/|$)|api/auth|api/cron/|_next/static|favicon\\.ico|"
                   ".*\\.(?:svg|png)$).*)'] }\n")
        facts, evidence = self.facts()
        self.assertEqual(["api/cron"], facts["open_routes"])
        self.assertIn("it leaves out: api/cron", evidence["exposure"])

    def test_sign_in_pages_and_static_files_are_not_open_routes(self):
        self.assertEqual(([], False), project_profile.left_out(
            "matcher: ['/((?!api/auth|_next/static|_next/image|favicon.ico|login).*)']"))

    def test_a_route_above_the_express_check_is_open(self):
        text = "app.get('/health', h)\napp.post('/webhooks/pay', w)\napp.use(requireAuth)\napp.get('/orders', o)\n"
        self.assertEqual((["webhooks/pay"], False), project_profile.left_out(text))

    def test_abuse_is_not_lowered_when_something_answers_without_a_sign_in(self):
        named = self.levels(exposure="behind-login", open_routes=["api/cron"])
        unread = self.levels(exposure="behind-login", open_routes=[], exceptions_in_code=True)
        self.assertEqual(("standard", "standard"), (named["abuse"], unread["abuse"]))
        self.assertEqual("light", self.levels(exposure="behind-login", open_routes=[])["abuse"])

    def test_the_user_can_state_it(self):
        self.write("public/index.html", "<form></form>")
        project_profile.refresh(self.project)
        out = subprocess.run([sys.executable, os.path.join(SCRIPTS, "project_profile.py"), "set", "--project",
                              self.project, "--fact", "exposure=behind-login", "--reason", "user: all behind login"],
                             capture_output=True, text=True, env=self.env)
        self.assertEqual(0, out.returncode, out.stderr)
        rescanned = project_profile.refresh(self.project)  # a stated fact outlives the scan that says "public"
        self.assertEqual("public", rescanned["facts"]["exposure"])
        self.assertEqual("behind-login", project_profile.effective_facts(rescanned)["exposure"])


class RegulationQuestions(Project):
    def pack(self):
        out = subprocess.run([sys.executable, os.path.join(SCRIPTS, "build_pack.py"), "--project", self.project],
                             capture_output=True, text=True, env=self.env)
        self.assertEqual(0, out.returncode, out.stderr)
        folder = os.path.join(self.project, "security", "evidence-pack")
        return {name: common.read_text(os.path.join(folder, name))
                for name in ("questionnaire.md", "evidence-pack.html", "evidence-pack-customer.html")}

    def test_every_clause_has_its_own_question(self):
        import regulation_map
        for reg in regulation_map.load()["regulations"]:
            for clause in reg["clauses"]:
                self.assertTrue(clause.get("q", "").endswith("?"), "%s %s" % (reg["id"], clause["ref"]))

    def test_a_decision_answers_the_question_each_regulation_asks(self):
        self.add("--decision", "Each tenant sees only its own rows.")
        text = self.pack()["questionnaire.md"]
        part = text.split("# The same answers, worded per regulation")[1]
        for heading in ("## GDPR", "## KVKK", "## Cyber Resilience Act", "## NIS2"):
            self.assertIn(heading, part)
        nis2 = part.split("## NIS2")[1]
        access = nis2.split("### (i): What are your access control policies")[1].split("###")[0]
        self.assertIn("Each tenant sees only its own rows.", access)
        self.assertIn("**Gap:** no recorded decision covers this question.", nis2.split("### (h)")[1].split("###")[0])
        self.assertIn("**Answer by hand:**", nis2.split("### (c)")[1].split("###")[0])

    def test_an_open_question_is_never_part_of_a_customer_answer(self):
        self.add("--decision", "Who may read the audit log?", "--status", "open")
        files = self.pack()
        self.assertIn("Not decided yet", files["questionnaire.md"].split("worded per regulation")[1])
        self.assertIn("Who may read the audit log?", files["questionnaire.md"])
        self.assertNotIn("Not decided yet", files["evidence-pack-customer.html"])
        self.assertIn("What are your access control policies", files["evidence-pack-customer.html"])


class Root(Project):
    def test_a_subfolder_uses_the_repository_root(self):
        sub = os.path.join(self.project, "src", "lib")
        self.prompt("hello", cwd=sub)
        self.assertTrue(os.path.exists(os.path.join(self.project, "security", "profile.json")))
        self.assertFalse(os.path.exists(os.path.join(sub, "security")))

    def test_an_untracked_project_inside_another_repository_is_its_own(self):
        self.write("tools/other/package.json", "{}")
        self.write("tools/other/src/a.js", "x")
        inner = os.path.join(self.project, "tools", "other")
        self.assertEqual(inner, common.project_root(os.path.join(inner, "src")))

    def test_a_new_folder_belongs_to_the_project(self):
        self.write("src/new/b.js", "x")
        self.assertEqual(self.project, common.project_root(os.path.join(self.project, "src", "new")))


if __name__ == "__main__":
    unittest.main()
