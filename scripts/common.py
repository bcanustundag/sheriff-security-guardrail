"""Shared helpers: project root, topics, the decision ledger, session state and changed files.

  common.py root DIR      print the project root for a folder (used by the panel)
"""
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
from datetime import datetime, timezone

PLUGIN_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LEDGER_REL = os.path.join("security", "ledger.json")
STATUSES = ("verified", "self-attested", "open", "not-applicable")


def now_iso():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def load_topics():
    with open(os.path.join(PLUGIN_ROOT, "topics.json"), encoding="utf-8") as f:
        return json.load(f)


# --- project root ---------------------------------------------------------------

MANIFESTS = ("package.json", "pyproject.toml", "requirements.txt", "go.mod", "Cargo.toml", "Gemfile",
             "composer.json", "pom.xml", "build.gradle", ".git")


def git(folder, *args):
    """Output of a read-only git command, or None. Never takes the index lock."""
    try:
        out = subprocess.run(["git", "--no-optional-locks", "-C", folder] + list(args),
                             capture_output=True, timeout=10)
    except Exception:
        return None
    return out.stdout.decode("utf-8", "surrogateescape") if out.returncode == 0 else None


def project_root(folder):
    """The project a folder belongs to, so a session started in src/lib uses the same files as one at the top.

    1. The nearest folder above that already has a ledger.
    2. The repository root, when the repository tracks files in this folder.
    3. The nearest folder above with a manifest. This covers a project that merely sits inside a
       larger repository which does not track it.
    4. The folder itself.
    """
    folder = os.path.realpath(folder)
    home = os.path.realpath(os.path.expanduser("~"))
    top = (git(folder, "rev-parse", "--show-toplevel") or "").strip()
    top = os.path.realpath(top) if top else ""
    chain, here = [], folder
    while here != home and os.path.dirname(here) != here:
        chain.append(here)
        if here == top:
            break
        here = os.path.dirname(here)
    for item in chain:
        if os.path.exists(os.path.join(item, LEDGER_REL)):
            return item
    if top and top != home and git(folder, "ls-files", "--", "."):
        return top
    for item in chain:
        if any(os.path.exists(os.path.join(item, name)) for name in MANIFESTS):
            return item
    return folder


def default_project():
    return project_root(os.environ.get("CLAUDE_PROJECT_DIR") or os.getcwd())


# --- topics -----------------------------------------------------------------------

def _keyword(text, kw):
    return re.search(r"(?<!\w)" + re.escape(kw.lower()) + r"(?:s|es)?(?!\w)", text)


def _find(pattern, text, vocabulary):
    for name, words in vocabulary.items():
        pattern = pattern.replace("{%s}" % name, "(?:%s)" % words)
    return re.search(pattern, text, re.S)


def is_firm(text, topic, vocabulary):
    """True when the request itself is the decision: who may see or do something, or deleting or
    exporting people's data. The code change can be one condition that no code rule recognises."""
    text = text.replace("İ", "i").lower()
    return any(_find(p, text, vocabulary) for p in topic.get("firm", []))


def match_topics(text, topics, vocabulary=None):
    """Return the topics a request touches, most hits first.

    keywords   a word that is enough on its own (a plural also counts)
    patterns   a regular expression; {person}, {contact} and the other names come from "vocabulary"
    firm       a pattern that also asks for a decision from the prompt alone, see is_firm
    weak       an ambiguous word ("comment", "template"): ignored when the request only changes
               how something looks
    """
    if vocabulary is None:
        vocabulary = load_topics().get("vocabulary", {})
    text = text.replace("İ", "i").lower()

    def find(pattern):
        return _find(pattern, text, vocabulary)

    cosmetic = bool(find(r"\b{cosmetic}\b")) if "cosmetic" in vocabulary else False
    scored = []
    for topic in topics:
        hits = sum(1 for kw in topic["keywords"] if _keyword(text, kw))
        hits += sum(1 for p in topic.get("patterns", []) + topic.get("firm", []) if find(p))
        if not cosmetic:
            hits += sum(1 for kw in topic.get("weak", []) if _keyword(text, kw))
        if hits:
            scored.append((hits, topic))
    scored.sort(key=lambda pair: -pair[0])
    return [topic for _, topic in scored]


def is_small(text, vocabulary):
    """True for a request that only asks a question or only changes how something looks. Nothing is
    raised for it; if the code then touches a topic after all, the check after the edit says so."""
    text = text.replace("İ", "i").lower().strip()

    def has(name, form=r"\b(?:%s)\b"):
        return name in vocabulary and re.search(form % vocabulary[name], text) is not None

    if has("build"):
        return False
    asks = text.endswith("?") or has("question", r"^\W*(?:%s)\b")
    return has("cosmetic") or (asks and not has("change"))


# --- ledger -----------------------------------------------------------------

def ledger_path(project):
    return os.path.join(project, LEDGER_REL)


def load_ledger(project):
    path = ledger_path(project)
    if not os.path.exists(path):
        return {"version": 1, "entries": []}
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def active(entries):
    """Entries still in force: one replaced by a later decision is history, not a current answer."""
    return [e for e in entries if not e.get("superseded_by")]


def save_ledger(project, ledger):
    path = ledger_path(project)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(ledger, f, indent=2, ensure_ascii=False)
        f.write("\n")


def git_commit(project):
    try:
        # Only when the project is its own repository: a parent repository's commit says nothing about it.
        top = subprocess.run(["git", "-C", project, "rev-parse", "--show-toplevel"],
                             capture_output=True, text=True, timeout=5)
        if top.returncode != 0 or os.path.realpath(top.stdout.strip()) != os.path.realpath(project):
            return ""
        out = subprocess.run(
            ["git", "-C", project, "rev-parse", "--short", "HEAD"],
            capture_output=True, text=True, timeout=5,
        )
        return out.stdout.strip() if out.returncode == 0 else ""
    except Exception:
        return ""


# --- per-session state --------------------------------------------------------

def _state_path(session_id):
    safe = re.sub(r"[^A-Za-z0-9_-]", "_", session_id or "unknown")
    folder = os.path.join(tempfile.gettempdir(), "sheriff-security-guardrail")
    os.makedirs(folder, exist_ok=True)
    return os.path.join(folder, safe + ".json")


def load_state(session_id):
    path = _state_path(session_id)
    if os.path.exists(path):
        try:
            with open(path, encoding="utf-8") as f:
                return json.load(f)
        except Exception:
            pass
    return {"started": now_iso(), "topics": [], "code_edited": [], "nagged": []}


def save_state(session_id, state):
    # Hooks of parallel tool calls can overlap: replace the file whole, so none reads half of one.
    path = _state_path(session_id)
    fd, temp = tempfile.mkstemp(dir=os.path.dirname(path))
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(state, f)
    os.replace(temp, path)


# --- what changed in this session ---------------------------------------------------

IGNORED_DIRS = {"node_modules", "venv", "__pycache__", "dist", "build", "coverage", "target", "vendor", ".git",
                ".next", ".venv"}
MAX_CHANGED = 500


def is_own_file(rel):
    """Files this plugin writes; changing them is not building something."""
    rel = rel.replace(os.sep, "/")
    return rel in ("security/ledger.json", "security/profile.json") or rel.startswith("security/evidence-pack/")


def stamp(path):
    try:
        info = os.stat(path)
        return [info.st_mtime_ns, info.st_size]
    except OSError:
        return None


def dirty_files(project):
    """{relative path: [mtime, size] or None} of files git sees as changed. None without git."""
    out = git(project, "status", "--porcelain", "-z", "-uall", "--no-renames", "--", ".")
    top = git(project, "rev-parse", "--show-toplevel")
    if out is None or top is None:
        return None
    top, found = top.strip(), {}
    for item in out.split("\0"):
        if len(item) < 4:
            continue
        path = os.path.join(top, item[3:])
        rel = os.path.relpath(path, os.path.realpath(project))
        if is_own_file(rel) or IGNORED_DIRS.intersection(rel.split(os.sep)):
            continue
        found[rel] = stamp(path)
    return found


MAX_TEXT = 300000


def read_text(path):
    try:
        if os.path.getsize(path) > MAX_TEXT:
            return ""
        with open(path, encoding="utf-8", errors="ignore") as f:
            return f.read()
    except OSError:
        return ""


def line_changes(project, rel, head):
    """(added, removed) lines of one file against a commit; a file the commit lacks is all added."""
    known = head and git(project, "cat-file", "-e", "%s:./%s" % (head, rel)) is not None
    if not known:
        return read_text(os.path.join(project, rel)).split("\n"), []
    out = git(project, "diff", "--no-color", "--no-ext-diff", "--no-renames", "-U0", head, "--", rel) or ""
    added, removed, inside = [], [], False
    for line in out.split("\n"):
        if line.startswith("@@"):
            inside = True
        elif inside and line.startswith("+"):
            added.append(line[1:])
        elif inside and line.startswith("-"):
            removed.append(line[1:])
    return added, removed


def _mark(line):
    return hashlib.sha1(line.strip().encode("utf-8", "replace")).hexdigest()[:12]


def baseline(project):
    """Remember the starting point, so the user's own uncommitted work is not taken for this session's.
    Lines already added at that point are kept as hashes, never as text."""
    dirty = dirty_files(project)
    head = (git(project, "rev-parse", "HEAD") or "").strip()
    lines = {}
    for rel in sorted(dirty or {})[:MAX_CHANGED]:
        lines[rel] = [_mark(x) for x in line_changes(project, rel, head)[0] if x.strip()]
    return {"dirty": dirty, "head": head, "lines": lines}


def session_changes(project, state, rels):
    """{relative path: (added, removed)} for lines that are new since the session started."""
    base = state.get("baseline") or {}
    if base.get("dirty") is None:
        return {}
    out = {}
    for rel in rels:
        added, removed = line_changes(project, rel, base.get("head"))
        before = set((base.get("lines") or {}).get(rel, []))
        added = [x for x in added if x.strip() and _mark(x) not in before]
        if added:
            out[rel] = (added, removed)
    return out


def changed_files(project, state):
    """Files changed since the baseline by any means, including shell commands and commits."""
    base = state.get("baseline")
    if not base:
        return []
    now = dirty_files(project)
    if now is None or base.get("dirty") is None:
        return []
    changed = [rel for rel, stamp in now.items() if rel not in base["dirty"] or base["dirty"][rel] != stamp]
    head = (git(project, "rev-parse", "HEAD") or "").strip()
    if base.get("head") and head and head != base["head"]:
        # Commits made during the session. --since leaves out older ones that a pull brought in.
        log = git(project, "log", "--no-merges", "--since=" + state["started"], "--name-only", "--format=",
                  "-z", "--relative", base["head"] + "..HEAD") or ""
        for rel in log.replace("\n", "\0").split("\0"):
            if rel and rel not in changed and not is_own_file(rel):
                changed.append(rel)
    return changed[:MAX_CHANGED]


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "root":
        print(project_root(sys.argv[2]))
    else:
        sys.exit(__doc__)
