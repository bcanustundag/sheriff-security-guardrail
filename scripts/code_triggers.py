#!/usr/bin/env python3
"""Find the topics a code change touches, whatever words the request used.

Each topic in topics.json can have "code" rules:

  path    regular expression for the file's path
  added   regular expression for one added line
  file    regular expression for the whole file, for context (a "use server" file)
  fresh   true: the first group of "added" must not appear among the removed lines, so a
          version bump is not a new dependency
  what    what was found, in words; shown to Claude

Every key given must match. Only added lines count: editing a file that already has an
endpoint is not adding one. Tests, documentation and generated files are ignored.

  code_triggers.py --project DIR --commit REV      show what one commit would have raised
"""
import argparse
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import common  # noqa: E402

IGNORED = re.compile(r"(^|/)(tests?|__tests__|spec|specs|e2e|fixtures|docs|node_modules|vendor|dist|build|security/evidence-pack)/"
                     r"|[._-](test|spec)\.\w+$|(^|/)test_\w+\.py$|_test\.(go|py)$|\.d\.ts$|\.min\.js$"
                     r"|\.(md|mdx|txt|lock|svg|csv)$|(^|/)(package-lock\.json|pnpm-lock\.yaml|go\.sum)$", re.I)
ALLOWED = re.compile(r"(^|/)requirements[^/]*\.txt$", re.I)
COMMENT = re.compile(r"^\s*(//|#(?!\[)|\*|/\*|<!--|--\s)")


def rule_hit(rule, rel, added, removed, text):
    """The added line that satisfies the rule, or None."""
    if "path" in rule and not re.search(rule["path"], rel):
        return None
    if "file" in rule and not re.search(rule["file"], text, re.M):
        return None
    pattern = re.compile(rule["added"])
    gone = set()
    if rule.get("fresh"):
        gone = {m.group(1) for m in map(pattern.search, removed) if m}
    for line in added:
        # In an example settings file "# NEW_API_KEY=" is how an optional secret is listed.
        if len(line) > 2000 or (COMMENT.match(line) and "/.env" not in "/" + rel):
            continue
        m = pattern.search(line)
        if m and not (rule.get("fresh") and m.group(1) in gone):
            return line
    return None


def detect(topics, changes, read):
    """[(topic, [(file, what)])], most findings first.

    changes  {relative path: (added lines, removed lines)}
    read     function from a relative path to the whole file's text
    """
    found = []
    for topic in topics:
        hits = []
        for rel in sorted(changes):
            path = rel.replace(os.sep, "/")
            if IGNORED.search(path) and not ALLOWED.search(path):
                continue
            added, removed = changes[rel]
            for rule in topic.get("code", []):
                if rule_hit(rule, path, added, removed, read(rel) if "file" in rule else ""):
                    hits.append((path, rule["what"]))
                    break
        if hits:
            found.append((topic, hits))
    found.sort(key=lambda pair: -len(pair[1]))
    return found


def in_session(project, state, rels, topics):
    return detect(topics, common.session_changes(project, state, rels),
                  lambda rel: common.read_text(os.path.join(project, rel)))


def in_commit(project, rev, topics):
    names = common.git(project, "diff-tree", "--root", "--no-commit-id", "--name-only", "-r", "-z", rev) or ""
    changes = {}
    for rel in filter(None, names.split("\0")):
        out = common.git(project, "diff-tree", "--root", "-p", "-U0", "--no-color", "--no-commit-id", rev, "--", rel) or ""
        body = out.split("\n@@", 1)[1].split("\n") if "\n@@" in out else []
        changes[rel] = ([x[1:] for x in body if x.startswith("+")], [x[1:] for x in body if x.startswith("-")])
    return detect(topics, changes, lambda rel: common.git(project, "show", "%s:%s" % (rev, rel)) or "")


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--project", default=None)
    parser.add_argument("--commit", default="HEAD")
    args = parser.parse_args()
    project = os.path.abspath(args.project) if args.project else common.default_project()
    found = in_commit(project, args.commit, common.load_topics()["topics"])
    for topic, hits in found:
        print(topic["id"])
        for rel, what in hits:
            print("  %s: %s" % (rel, what))
    if not found:
        print("nothing found")


if __name__ == "__main__":
    main()
