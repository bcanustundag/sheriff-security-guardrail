#!/usr/bin/env python3
"""Check the project's dependencies against known vulnerability advisories.

  dep_audit.py --project DIR      print the result; exit 1 on a high or critical advisory,
                                  2 when the audit could not run
  dep_audit.py --project DIR --save   the same, and keep the result for the daily check

This runs the package manager's own audit (pnpm, npm, or pip-audit for Python) and reads its
answer; it has no advisory data of its own. The audit sends the names and versions of the
project's dependencies to the package registry, as the package manager always does.

  audit(project) -> {"ran", "tool", "reason", "counts", "advisories"}

A project without a lockfile, or without the tool installed, is reported as not checked, never
as clean.

The daily check: on the first prompt of a session the prompt hook calls start_if_due(), which runs
the audit in the background when the last one is older than a day or the lockfile changed since.
news() then hands each serious advisory to the conversation once. The last result is kept in the
temporary folder, per project. "dependency_audit": false in security/profile.json turns it off.
"""
import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import common  # noqa: E402

LEVELS = ("critical", "high", "moderate", "low")
TIMEOUT = 120
EVERY_HOURS = 24
SERIOUS = ("critical", "high", "unrated")  # pip-audit gives no severity, so its findings count
LOCKFILES = ("pnpm-lock.yaml", "package-lock.json", "requirements.txt", "pyproject.toml", "yarn.lock")


def _run(argv, cwd):
    done = subprocess.run(argv, cwd=cwd, capture_output=True, text=True, timeout=TIMEOUT)
    # The audit tools exit non-zero when they find something, so the exit code says nothing here.
    return json.loads(done.stdout)


def _node(tool, project):
    data = _run([tool, "audit", "--json"], project)
    if "error" in data and "advisories" not in data and "vulnerabilities" not in data:
        raise RuntimeError(str((data["error"] or {}).get("summary") or (data["error"] or {}).get("code") or "error"))
    found = []
    if isinstance(data.get("advisories"), dict):  # pnpm, npm 6
        for adv in data["advisories"].values():
            found.append({"package": adv.get("module_name", ""), "severity": adv.get("severity", ""),
                          "title": adv.get("title", ""), "id": adv.get("github_advisory_id") or str(adv.get("id", "")),
                          "fixed_in": adv.get("patched_versions", "")})
    else:  # npm 7 and later
        for name, vuln in (data.get("vulnerabilities") or {}).items():
            for via in vuln.get("via") or []:
                if isinstance(via, dict):
                    found.append({"package": name, "severity": via.get("severity", vuln.get("severity", "")),
                                  "title": via.get("title", ""), "id": (via.get("url") or "").rsplit("/", 1)[-1],
                                  "fixed_in": ""})
    return found


def _python(project):
    names = [n for n in ("requirements.txt", "pyproject.toml") if os.path.exists(os.path.join(project, n))]
    argv = ["pip-audit", "-f", "json", "--progress-spinner", "off"]
    if names[0] == "requirements.txt":
        argv += ["-r", "requirements.txt"]
    else:
        argv += ["."]
    data = _run(argv, project)
    deps = data.get("dependencies") if isinstance(data, dict) else data
    return [{"package": dep.get("name", ""), "severity": "unrated", "title": (v.get("description") or "")[:120],
             "id": v.get("id", ""), "fixed_in": ", ".join(v.get("fix_versions") or [])}
            for dep in deps or [] for v in dep.get("vulns") or []]


def audit(project):
    result = {"ran": False, "tool": "", "reason": "", "counts": {}, "advisories": []}
    has = lambda name: os.path.exists(os.path.join(project, name))  # noqa: E731
    if has("pnpm-lock.yaml"):
        tool, job = "pnpm", lambda: _node("pnpm", project)
    elif has("package-lock.json"):
        tool, job = "npm", lambda: _node("npm", project)
    elif has("requirements.txt") or has("pyproject.toml"):
        tool, job = "pip-audit", lambda: _python(project)
    elif has("yarn.lock"):
        result["reason"] = "yarn projects are not supported yet"
        return result
    else:
        result["reason"] = "no lockfile or requirements file found"
        return result
    result["tool"] = tool
    if not shutil.which(tool):
        result["reason"] = "%s is not installed" % tool
        return result
    try:
        found = job()
    except subprocess.TimeoutExpired:
        result["reason"] = "%s audit did not answer within %d seconds" % (tool, TIMEOUT)
        return result
    except Exception as exc:
        result["reason"] = "%s audit failed: %s" % (tool, str(exc)[:160] or type(exc).__name__)
        return result
    order = {level: i for i, level in enumerate(LEVELS)}
    found.sort(key=lambda a: (order.get(a["severity"], len(LEVELS)), a["package"]))
    counts = {}
    for adv in found:
        counts[adv["severity"] or "unrated"] = counts.get(adv["severity"] or "unrated", 0) + 1
    result.update(ran=True, advisories=found, counts=counts)
    return result


# --- the daily check -----------------------------------------------------------------

def _cache_path(project):
    digest = hashlib.sha1(os.path.realpath(project).encode("utf-8")).hexdigest()[:16]
    folder = os.path.join(tempfile.gettempdir(), "sheriff-security-guardrail")
    os.makedirs(folder, exist_ok=True)
    return os.path.join(folder, "audit-%s.json" % digest)


def last(project):
    """The kept result of the last audit: {"checked", "lock", "result", "told", "started"}, or {}."""
    try:
        with open(_cache_path(project), encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return {}


def _keep(project, data):
    path = _cache_path(project)
    fd, temp = tempfile.mkstemp(dir=os.path.dirname(path))
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(data, f)
    os.replace(temp, path)


def _lock_stamp(project):
    """Changes when a lockfile does, so new dependencies are checked without waiting a day."""
    parts = []
    for name in LOCKFILES:
        path = os.path.join(project, name)
        if os.path.exists(path):
            parts.append("%s:%d:%d" % (name, os.path.getsize(path), int(os.path.getmtime(path))))
    return "|".join(parts)


def enabled(project):
    try:
        with open(os.path.join(project, "security", "profile.json"), encoding="utf-8") as f:
            return json.load(f).get("dependency_audit") is not False
    except Exception:
        return True


def due(project, now=None):
    now = now or time.time()
    kept = last(project)
    if now - kept.get("started", 0) < 600:
        return False  # one is running, or just ran
    if kept.get("lock") != _lock_stamp(project):
        return True
    return now - kept.get("checked_at", 0) > EVERY_HOURS * 3600


def save(project, result):
    kept = last(project)
    kept.update(checked=common.now_iso(), checked_at=time.time(), lock=_lock_stamp(project), result=result)
    _keep(project, kept)


def start_if_due(project):
    """Run the audit in the background if it is time. Returns True when one was started."""
    if not _lock_stamp(project) or not enabled(project) or not due(project):
        return False
    kept = last(project)
    kept["started"] = time.time()
    _keep(project, kept)
    subprocess.Popen([sys.executable, os.path.abspath(__file__), "--project", project, "--save"],
                     stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                     start_new_session=True)
    return True


def news(project):
    """Serious advisories from the last audit that the conversation has not been told about yet.

    Each one is returned once, whatever the session: a list of advisories, with the kept result's
    "tool" and "checked" under the same names. Empty when there is nothing new.
    """
    kept = last(project)
    result = kept.get("result") or {}
    told = set(kept.get("told") or [])
    key = lambda a: "%s|%s" % (a.get("package"), a.get("id"))  # noqa: E731
    fresh = [a for a in result.get("advisories") or [] if a.get("severity") in SERIOUS and key(a) not in told]
    if not fresh:
        return {"advisories": [], "tool": result.get("tool", ""), "checked": kept.get("checked", "")}
    # Forget advisories that are gone, so one that comes back is told again.
    still = {key(a) for a in result.get("advisories") or []}
    kept["told"] = sorted((told & still) | {key(a) for a in fresh})
    _keep(project, kept)
    return {"advisories": fresh, "tool": result.get("tool", ""), "checked": kept.get("checked", "")}


def summary(result):
    if not result["ran"]:
        return "not checked: %s" % result["reason"]
    if not result["advisories"]:
        return "no known advisories (%s audit)" % result["tool"]
    parts = ["%d %s" % (result["counts"][k], k) for k in LEVELS + ("unrated",) if result["counts"].get(k)]
    return "%s (%s audit)" % (", ".join(parts), result["tool"])


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--project", default=None)
    parser.add_argument("--save", action="store_true", help="keep the result for the daily check")
    args = parser.parse_args()
    project = os.path.abspath(args.project) if args.project else common.default_project()
    result = audit(project)
    if args.save:
        save(project, result)
    for adv in result["advisories"]:
        print("%-9s %s  %s  %s" % (adv["severity"], adv["package"], adv["id"], adv["title"]))
    print("dependencies: %s" % summary(result))
    if not result["ran"]:
        sys.exit(2)
    sys.exit(1 if any(result["counts"].get(k) for k in SERIOUS) else 0)


if __name__ == "__main__":
    main()
