#!/usr/bin/env python3
"""Project profile: what the app is, and how strict each topic should be.

  project_profile.py scan --project DIR         scan the folder, write security/profile.json
  project_profile.py show --project DIR         print the profile and the level of each topic
  project_profile.py set  --project DIR --fact key=value --reason "..."
                                        record a fact learned from the conversation

The scan is deterministic: it reads manifests and source files, never asks anyone,
and writes down the evidence for each fact. Fixed rules turn the facts into a level
per topic (strict, standard, light, off). A person can set a level by hand under
"overrides" in security/profile.json: {"dependencies": "off"}.
"""
import argparse
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import common  # noqa: E402

LEVELS = ["off", "light", "standard", "strict"]
PROFILE_REL = os.path.join("security", "profile.json")
SKIP_DIRS = {"node_modules", "venv", "env", "dist", "build", "__pycache__", "vendor",
             "coverage", "target", "out"}
CODE_EXT = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".py", ".go", ".rb", ".php", ".java", ".cs",
            ".sql", ".prisma", ".vue", ".svelte", ".html"}
MAX_FILES = 600
MAX_BYTES = 100000

# Facts a conversation may set, and the values each accepts.
CHAT_FACTS = {
    "domain": ["health", "finance", "education", "ecommerce", "general"],
    "stage": ["prototype", "production"],
    "exposure": ["public", "behind-login", "internal"],
}

FEATURE_DEPS = {
    "auth": ["passport", "next-auth", "jsonwebtoken", "bcrypt", "bcryptjs", "argon2", "flask-login",
             "django-allauth", "authlib", "pyjwt", "@clerk/nextjs", "@auth0/auth0-react", "lucia",
             "@supabase/supabase-js", "firebase", "devise", "express-session"],
    "payments": ["stripe", "@stripe/stripe-js", "iyzipay", "braintree", "paypal-rest-sdk",
                 "@paypal/checkout-server-sdk", "adyen"],
    "upload": ["multer", "formidable", "busboy", "boto3", "@aws-sdk/client-s3", "aws-sdk",
               "@google-cloud/storage", "python-multipart", "cloudinary"],
    "database": ["pg", "mysql", "mysql2", "mongoose", "mongodb", "prisma", "@prisma/client", "sequelize",
                 "typeorm", "knex", "sqlalchemy", "psycopg2", "psycopg2-binary", "psycopg", "pymongo",
                 "django", "@supabase/supabase-js", "firebase", "drizzle-orm", "sqlite3", "better-sqlite3"],
    "web": ["express", "fastify", "koa", "hono", "next", "nuxt", "react", "vue", "svelte", "flask",
            "fastapi", "django", "rails", "gin", "@nestjs/core", "starlette", "aiohttp"],
    "third-party": ["@sendgrid/mail", "sendgrid", "twilio", "mailgun-js", "mailgun.js", "nodemailer",
                    "openai", "@anthropic-ai/sdk", "anthropic", "@sentry/node", "sentry-sdk",
                    "posthog-js", "posthog-node", "analytics-node", "@segment/analytics-node", "resend",
                    "mixpanel", "stripe", "iyzipay"],
}

SOURCE_HINTS = {
    "web": re.compile(r"WebApplication\.CreateBuilder|MapRazorComponents|MapControllers|\[ApiController\]"),
    "auth": re.compile(r"\b(login|log_in|signin|sign_in|password_hash|bcrypt|jwt|session_id)\b", re.I),
    "database": re.compile(r"\b(create table|insert into|select .{1,60} from)\b", re.I),
    "upload": re.compile(r"\b(multipart/form-data|upload_file|file_upload|uploadfile)\b", re.I),
}
# A sign-in check that covers the whole app, as opposed to one on a single route: the web app then
# counts as "behind-login" instead of "public". Each pattern is (which files, what the file must hold).
LOGIN_GATES = [
    (re.compile(r"(^|/)middleware\.(ts|js|mjs)$"),
     re.compile(r"next-auth|getToken\(|withAuth\b|getServerSession|clerkMiddleware|authMiddleware|\bauth\(")),
    (re.compile(r"\.(js|ts|mjs)$"),
     re.compile(r"\b(?:app|router)\.use\(\s*(?:requireAuth|requireLogin|ensureAuthenticated|isAuthenticated|"
                r"authenticate|authMiddleware|passport\.authenticate\()")),
    (re.compile(r"\.cs$"),  # ASP.NET: every endpoint without its own rule needs a signed-in user
     re.compile(r"FallbackPolicy\s*=|SetFallbackPolicy\(")),
    (re.compile(r"\.py$"),
     re.compile(r"LoginRequiredMiddleware|FastAPI\([^)]*dependencies\s*=\s*\[\s*Depends\(")),
]
# Paths a sign-in check may leave out without opening anything: the sign-in pages themselves and static files.
HARMLESS_ROUTE = re.compile(r"(?i)^/?(?:api/)?(?:login|log-in|signin|sign-in|logout|sign-out|signout|auth|sso|"
                            r"callback|_next|static|assets|public|images?|img|fonts?|css|js|favicon|robots|sitemap|"
                            r"manifest|health|healthz)(?:[/.\-]|$)")
IN_CODE = re.compile(r"\b(?:isPublic\w*|publicPaths?|publicRoutes?|PUBLIC_(?:PATHS|ROUTES)\w*|createRouteMatcher|"
                     r"login_not_required|allowlist|whitelist)\b")
EXPRESS_GATE = re.compile(r"\b(?:app|router)\.use\(\s*(?:requireAuth|requireLogin|ensureAuthenticated|isAuthenticated|"
                          r"authenticate|authMiddleware|passport\.authenticate\()")
EXPRESS_ROUTE = re.compile(r"\b(?:app|router)\.(?:get|post|put|patch|delete|all|use)\(\s*['\"`]([^'\"`]+)['\"`]")


def split_top(text):
    """Split a regular expression on the | that are not inside brackets."""
    parts, depth, start = [], 0, 0
    for i, ch in enumerate(text):
        if ch in "([":
            depth += 1
        elif ch in ")]":
            depth -= 1
        elif ch == "|" and depth == 0:
            parts.append(text[start:i])
            start = i + 1
    return parts + [text[start:]]


def left_out(text):
    """What a sign-in check for the whole app leaves open, as far as the file says.

    Returns (routes, in_code): the paths it names as exceptions, minus sign-in pages and static files,
    and whether the exceptions are decided by code this scan does not follow.
    """
    routes = []
    # Next.js: matcher: ['/((?!login|api/cron/|_next/static).*)'] runs the check on everything but those.
    for inner in re.findall(r"\(\?!((?:[^()]|\((?:[^()]|\([^()]*\))*\))*)\)", text):
        for part in split_top(inner):
            if re.search(r"\\+\.\(|^\.\*", part):
                continue  # "anything ending in .png": static files by extension
            name = re.sub(r"\(\?:[^()]*\)|\\+|[$^*+?]", "", part).strip("/. ")
            if name and re.fullmatch(r"[\w\-./\[\]]+", name):
                routes.append(name)
    # Express: a route registered above app.use(requireAuth) is answered before the check runs.
    gate = EXPRESS_GATE.search(text)
    if gate:
        routes += [m.group(1).strip("/") for m in EXPRESS_ROUTE.finditer(text[:gate.start()])]
    seen = []
    for route in routes:
        if route and not HARMLESS_ROUTE.match(route) and route not in seen:
            seen.append(route)
    return seen, bool(IN_CODE.search(text))


# Both are matched against text whose identifiers were split into words (see words()), so
# patient_id, patientId and "patient" all count.
# "iPhone" splits into "i Phone": a device name, not a phone number.
PERSONAL = re.compile(
    r"\b(e ?mail|(?<!\bi )phone|telefon|first ?name|last ?name|full ?name|birth ?date|date of birth|dob|"
    r"home ?address|adres|passport|national ?id|tc ?kimlik|ssn)\b", re.I)
# The email or phone of a sign-in account is the least a login needs. When those are the only personal
# fields, and they sit in the sign-in code itself, the app holds accounts and no other personal data.
ACCOUNT_FIELD = re.compile(r"(?i)^(e ?mail|phone|telefon)$")
SIGN_IN_CODE = re.compile(r"(?i)password ?hash|hashed ?password|identity ?user|asp ?net ?users|normalized ?email|"
                          r"security ?stamp|next ?auth|passport|abstract ?user|django\.contrib\.auth|passkey|"
                          r"email ?sender|sign ?in ?manager|user ?manager")
# Only words that say what the app is about. Words with an everyday technical meaning stay out:
# "diagnose" (debugging), "checkout" (git), "sku" (any parts list), "grade", "loan" (of a device).
DOMAINS = [  # checked in this order; the first that is well supported wins
    ("health", re.compile(r"\b(patients?|prescriptions?|medical ?records?|health ?records?|clinics?|hospitals?|"
                          r"hasta|hastane)\b", re.I)),
    ("finance", re.compile(r"\b(iban|bank ?accounts?|loan ?applications?|credit ?scores?|kyc|brokerage|"
                           r"wire ?transfers?)\b", re.I)),
    ("education", re.compile(r"\b(students?|pupils?|ogrenci|öğrenci|classrooms?|enrol+ments?)\b", re.I)),
    ("ecommerce", re.compile(r"\b(shopping ?carts?|cart ?items?|add ?to ?cart|checkout ?sessions?|order ?items?|"
                             r"storefront)\b", re.I)),
]
SCHEMA_EXT = {".prisma", ".sql"}  # the data model is the strongest evidence of a domain
DEPLOY_FILES = ["Dockerfile", "docker-compose.yml", "docker-compose.yaml", "vercel.json", "netlify.toml",
                "fly.toml", "Procfile", "render.yaml", "app.yaml", "serverless.yml"]


def model_only(text):
    """A schema file without its quoted text and comments: what is left is the data model.

    A migration that inserts a contract or a help page carries prose, and a word in that prose
    ("the researcher's students") says nothing about what the tables hold.
    """
    text = re.sub(r"\$(\w*)\$.*?\$\1\$", " ", text, flags=re.S)  # $$ ... $$ and $tag$ ... $tag$
    text = re.sub(r"'(?:[^']|'')*'", " ", text)
    text = re.sub(r"/\*.*?\*/", " ", text, flags=re.S)
    return re.sub(r"(?m)(--|//).*$", " ", text)


def words(text):
    """Split identifiers: patientId and patient_id become "patient Id" and "patient id"."""
    return re.sub(r"(?<=[a-z0-9])(?=[A-Z])", " ", re.sub(r"[_\-]+", " ", text))


def profile_path(project):
    return os.path.join(project, PROFILE_REL)


def load_profile(project):
    path = profile_path(project)
    if not os.path.exists(path):
        return None
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return None


def read_deps(project):
    deps = set()
    for root, dirs, files in os.walk(project):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS and not d.startswith(".")]
        if root[len(project):].count(os.sep) > 3:
            dirs[:] = []
        for name in files:
            path = os.path.join(root, name)
            try:
                if name == "package.json":
                    with open(path, encoding="utf-8") as f:
                        pkg = json.load(f)
                    for key in ("dependencies", "devDependencies"):
                        deps.update(k.lower() for k in (pkg.get(key) or {}))
                elif re.match(r"requirements.*\.txt$", name) or name == "pyproject.toml":
                    with open(path, encoding="utf-8") as f:
                        for raw in f:
                            m = re.match(r"\s*[\"']?([A-Za-z0-9_.\-]+)", raw.split("#")[0])
                            if m:
                                deps.add(m.group(1).lower())
                elif name == "go.mod":
                    with open(path, encoding="utf-8") as f:
                        for raw in f:
                            m = re.match(r"\s*(?:require\s+)?([\w.\-/]+\.[\w.\-/]+)\s+v", raw)
                            if m:
                                deps.add(m.group(1).lower().split("/")[-1])
            except Exception:
                continue
    return deps


def scan_facts(project):
    """Read the folder and return (facts, evidence). No network, no model."""
    deps = read_deps(project)
    features, evidence = set(), {}
    for feature, names in FEATURE_DEPS.items():
        hit = sorted(deps.intersection(names))
        if hit:
            features.add(feature)
            evidence[feature] = "dependency: " + ", ".join(hit[:4])

    personal_files, beyond_accounts, domain_files = [], [], {name: [] for name, _ in DOMAINS}
    domain_terms = {name: set() for name, _ in DOMAINS}
    code_files, has_tests, readme_text, seen = 0, False, "", 0
    deploy = [f for f in DEPLOY_FILES if os.path.exists(os.path.join(project, f))]
    if os.path.isdir(os.path.join(project, ".github", "workflows")):
        deploy.append(".github/workflows")

    for root, dirs, files in os.walk(project):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS and not d.startswith(".")]
        for name in sorted(files):
            ext = os.path.splitext(name)[1].lower()
            is_readme = name.lower().startswith("readme")
            if ext not in CODE_EXT and not is_readme:
                continue
            if seen >= MAX_FILES:
                break
            seen += 1
            path = os.path.join(root, name)
            rel = os.path.relpath(path, project)
            if common.is_own_file(rel):
                continue  # the pack this tool wrote describes the project; it is not the project
            try:
                with open(path, encoding="utf-8", errors="ignore") as f:
                    text = f.read(MAX_BYTES)
            except Exception:
                continue
            if is_readme:
                readme_text += text
                continue
            code_files += 1
            if re.search(r"(^|[/_.\-])(tests?|spec)([/_.\-]|$)", rel.lower()):
                has_tests = True
                continue  # test fixtures are not evidence of what the app holds
            plain = words(text)
            fields = {m.group(1).lower() for m in PERSONAL.finditer(plain)}
            if fields:
                personal_files.append(rel)
                if not all(ACCOUNT_FIELD.match(f) for f in fields) or not SIGN_IN_CODE.search(plain):
                    beyond_accounts.append(rel)
            about = words(model_only(text)) if ext in SCHEMA_EXT else plain
            for domain, pattern in DOMAINS:
                terms = {re.sub(r"\W", "", t.lower()).rstrip("s") for t in pattern.findall(about)}
                if terms:
                    domain_files[domain].append(rel)
                    domain_terms[domain] |= terms
            for feature, pattern in SOURCE_HINTS.items():
                if feature not in features and pattern.search(text):
                    features.add(feature)
                    evidence[feature] = "source: " + rel
            if "login-gate" not in evidence:
                unix = rel.replace(os.sep, "/")
                if any(where.search(unix) and what.search(text) for where, what in LOGIN_GATES):
                    evidence["login-gate"] = (rel,) + left_out(text)
            if ext == ".html" and "web" not in features:
                features.add("web")
                evidence["web"] = "source: " + rel

    domain = "general"
    for name, pattern in DOMAINS:
        in_readme = bool(pattern.search(readme_text))
        in_schema = any(os.path.splitext(f)[1].lower() in SCHEMA_EXT for f in domain_files[name])
        # One stray word is not a domain, however many files repeat it: it takes the data model, two
        # different terms across three files, or the README together with the code.
        in_code = len(domain_files[name]) >= 3 and len(domain_terms[name]) >= 2
        if in_schema or in_code or (in_readme and (domain_files[name] or code_files == 0)):
            domain = name
            evidence["domain"] = "terms found in " + ", ".join((domain_files[name] or ["README"])[:3])
            break
    evidence.setdefault("domain", "no domain-specific terms found")

    data = []
    if beyond_accounts:
        data.append("personal")
        evidence["personal"] = "personal fields in " + ", ".join(beyond_accounts[:3])
    elif personal_files:
        data.append("accounts")
        evidence["accounts"] = ("only the email or phone of sign-in accounts, in " + ", ".join(personal_files[:3]))
    if domain in ("health", "education"):
        data.append("special")
        evidence["special"] = "%s domain: health data or data about minors is likely" % domain
    if "payments" in features:
        data.append("payment")

    if deploy:
        stage = "production"
        evidence["stage"] = "deployment files: " + ", ".join(deploy[:3])
    elif code_files < 15 and not has_tests:
        stage = "prototype"
        evidence["stage"] = "%d source files, no tests, no deployment files" % code_files
    else:
        stage = "unknown"
        evidence["stage"] = "%d source files, %s, no deployment files" % (
            code_files, "tests present" if has_tests else "no tests")

    gate = evidence.pop("login-gate", None)
    if "web" not in features:
        exposure = "unknown"
        evidence["exposure"] = "no web framework found"
    elif gate:
        exposure = "behind-login"
        rel, open_routes, in_code = gate
        evidence["exposure"] = "a sign-in check for the whole app in %s; %s" % (rel, (
            "it leaves out: " + ", ".join(open_routes[:6]) if open_routes
            else "its exceptions are decided in code the scan did not follow" if in_code
            else "it names no exception besides sign-in pages and static files"))
    else:
        exposure = "public"
        evidence["exposure"] = "web framework or pages found, no app-wide sign-in check"

    facts = {"domain": domain, "data": data, "features": sorted(features), "stage": stage,
             "exposure": exposure, "source_files": code_files, "has_tests": has_tests}
    if exposure == "behind-login":
        facts["open_routes"] = open_routes[:20]
        facts["exceptions_in_code"] = in_code and not open_routes
    return facts, evidence


def effective_facts(profile):
    facts = dict(profile.get("facts") or {})
    for key, item in (profile.get("chat_facts") or {}).items():
        facts[key] = item["value"]
    # "special" follows from the domain alone, so it follows a corrected domain too.
    data = set(facts.get("data") or []) - {"special"}
    if facts.get("domain") in ("health", "education"):
        data.add("special")
    facts["data"] = sorted(data)
    return facts


def compute_levels(facts, overrides, topic_ids):
    """Fixed, explainable rules: facts in, a level and a reason per topic out."""
    data, feats = set(facts.get("data") or []), set(facts.get("features") or [])
    domain, stage, exposure = facts.get("domain"), facts.get("stage"), facts.get("exposure")
    sensitive = "special" in data or domain in ("health", "finance", "education")
    personal = bool(data & {"personal", "special", "payment"})
    why_sensitive = "%s domain" % domain if domain in ("health", "finance", "education") else "special-category data"
    # A finance app is strict where a mistake exposes people or money: personal data, sign-in, access and
    # secrets. Its other topics need a decision, but not a proof.
    broad = "special" in data or domain in ("health", "education")
    out = {}

    def put(topic, level, reason):
        # "absent": the scan found no such feature, so a request that adds it is new ground.
        out[topic] = {"level": level, "reason": reason, "absent": reason.startswith("no ")}

    if sensitive:
        put("personal-data", "strict", why_sensitive)
    elif personal:
        put("personal-data", "standard", "personal fields found in the code")
    elif "accounts" in data:
        put("personal-data", "light", "the only personal fields are the email or phone of sign-in accounts")
    else:
        put("personal-data", "light", "no personal data found in the code")

    if "auth" in feats:
        put("authentication", "strict" if sensitive else "standard",
            "login found" + (", " + why_sensitive if sensitive else ""))
    else:
        put("authentication", "light", "no login found in the code")

    if "database" in feats:
        put("access-control", "strict" if personal else "standard",
            "a database holding personal data" if personal else "a database is used")
    else:
        put("access-control", "light", "no database found")

    if "payments" in feats or sensitive:
        put("secrets", "strict", "payments are handled" if "payments" in feats else why_sensitive)
    else:
        put("secrets", "standard", "default")

    if sensitive:
        put("input-handling", "strict" if broad else "standard", why_sensitive)
    elif feats & {"web", "database"}:
        put("input-handling", "standard", "a web app or database takes input")
    else:
        put("input-handling", "light", "no web app or database found")

    if "upload" in feats:
        put("file-upload", "strict" if broad else "standard",
            "uploads found" + (", " + why_sensitive if sensitive else ""))
    else:
        put("file-upload", "light", "no upload handling found")

    if "payments" in feats:
        put("third-party", "strict", "a payment provider is integrated")
    elif "third-party" in feats:
        put("third-party", "standard", "external services are integrated")
    else:
        put("third-party", "light", "no external services found")

    if sensitive:
        put("logging", "strict" if broad else "standard", why_sensitive)
    elif stage == "production":
        put("logging", "standard", "the app is deployed")
    else:
        put("logging", "light", "not deployed yet")

    if stage == "production":
        put("dependencies", "standard", "the app is deployed")
    else:
        put("dependencies", "light", "not deployed yet; the component list covers it")

    reach = "web endpoints behind a sign-in" if exposure == "behind-login" else "public web endpoints"
    if "web" in feats and ("payments" in feats or "auth" in feats):
        put("abuse", "strict" if "payments" in feats else "standard",
            "%s with %s" % (reach, "payments" if "payments" in feats else "login"))
    elif "web" in feats:
        put("abuse", "standard", reach)
    else:
        put("abuse", "light", "no web endpoints found")

    def lower(topic, why):
        item = out[topic]
        index = LEVELS.index(item["level"])
        if index > LEVELS.index("light"):
            item["level"] = LEVELS[index - 1]
            item["reason"] += "; lowered one step: " + why

    if stage == "prototype":
        for topic in out:
            lower(topic, "prototype")
    if exposure == "internal":
        for topic in ("abuse", "input-handling"):
            lower(topic, "internal use only")
    elif exposure == "behind-login" and "payments" not in feats:
        # Strangers reach only the sign-in page. Signed-in users still send input, and who may see
        # what matters more, not less, so nothing else is lowered.
        open_routes = facts.get("open_routes") or []
        if open_routes:
            out["abuse"]["reason"] += "; not lowered: %s answer%s without a sign-in" % (
                ", ".join(open_routes[:3]), "s" if len(open_routes) == 1 else "")
        elif facts.get("exceptions_in_code"):
            out["abuse"]["reason"] += "; not lowered: the sign-in check has exceptions the scan could not read"
        else:
            lower("abuse", "only signed-in users reach the app")

    # The floor: an automatic profile may not loosen these when personal data is exposed.
    if personal and exposure != "internal":
        for topic in ("personal-data", "access-control", "secrets"):
            if LEVELS.index(out[topic]["level"]) < LEVELS.index("standard"):
                out[topic] = {"level": "standard", "absent": False,
                              "reason": "floor: personal data in an app that is not internal"}

    for topic, level in (overrides or {}).items():
        if topic in out and level in LEVELS:
            out[topic] = {"level": level, "absent": False, "reason": "set by hand in security/profile.json"}

    for topic in topic_ids:
        out.setdefault(topic, {"level": "standard", "reason": "default", "absent": False})
    return out


def build_profile(project, previous=None):
    facts, evidence = scan_facts(project)
    profile = {
        "version": 1,
        "scanned": common.now_iso(),
        "facts": facts,
        "evidence": evidence,
        "chat_facts": (previous or {}).get("chat_facts") or {},
        "overrides": (previous or {}).get("overrides") or {},
    }
    # The user's choice about secret files, set from the band or by hand, outlives a rescan.
    if (previous or {}).get("allow_secret_files"):
        profile["allow_secret_files"] = True
    # So does switching the daily dependency audit off.
    if (previous or {}).get("dependency_audit") is False:
        profile["dependency_audit"] = False
    topic_ids = [t["id"] for t in common.load_topics()["topics"]]
    profile["levels"] = compute_levels(effective_facts(profile), profile["overrides"], topic_ids)
    return profile


def save_profile(project, profile):
    path = profile_path(project)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(profile, f, indent=2, ensure_ascii=False)
        f.write("\n")


def refresh(project):
    """Scan again, keeping what the conversation and the person set."""
    profile = build_profile(project, load_profile(project))
    save_profile(project, profile)
    return profile


def summary(profile):
    facts = effective_facts(profile)
    data = ", ".join(facts["data"]) or "none found"
    feats = ", ".join(facts["features"]) or "none found"
    return "%s domain · data: %s · features: %s · stage: %s · exposure: %s" % (
        facts["domain"], data, feats, facts["stage"], facts["exposure"])


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="cmd", required=True)
    for name in ("scan", "show", "set"):
        p = sub.add_parser(name)
        p.add_argument("--project", default=None)
        if name == "set":
            p.add_argument("--fact", required=True, help="one of: " + "; ".join(
                "%s=%s" % (k, "|".join(v)) for k, v in CHAT_FACTS.items()))
            p.add_argument("--reason", required=True, help="the user's words that establish it")
    args = parser.parse_args()
    project = os.path.abspath(args.project) if args.project else common.default_project()

    if args.cmd == "set":
        if "=" not in args.fact:
            sys.exit("error: --fact expects key=value")
        key, value = [part.strip() for part in args.fact.split("=", 1)]
        if key not in CHAT_FACTS or value not in CHAT_FACTS[key]:
            sys.exit("error: allowed facts are " + "; ".join(
                "%s=%s" % (k, "|".join(v)) for k, v in CHAT_FACTS.items()))
        profile = load_profile(project) or build_profile(project)
        profile.setdefault("chat_facts", {})[key] = {
            "value": value, "reason": args.reason, "date": common.now_iso()}
        save_profile(project, profile)
        profile = refresh(project)
        print("recorded %s=%s" % (key, value))
    elif args.cmd == "scan":
        profile = refresh(project)
    else:
        profile = load_profile(project) or build_profile(project)  # show never writes

    print(summary(profile))
    for topic, item in profile["levels"].items():
        print("  %-16s %-9s %s" % (topic, item["level"], item["reason"]))


if __name__ == "__main__":
    main()
