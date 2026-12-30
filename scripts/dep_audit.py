#!/usr/bin/env python3
"""Check the project's dependencies against known vulnerability advisories.

  dep_audit.py --project DIR      print the result; exit 1 on a high or critical advisory,
                                  2 when the audit could not run

This runs the package manager's own audit (pnpm, npm, or pip-audit for Python) and reads its
answer; it has no advisory data of its own. The audit sends the names and versions of the
project's dependencies to the package registry, as the package manager always does.

  audit(project) -> {"ran", "tool", "reason", "counts", "advisories"}

A project without a lockfile, or without the tool installed, is reported as not checked, never
as clean.
"""
import argparse
import json
import os
import shutil
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import common  # noqa: E402

LEVELS = ("critical", "high", "moderate", "low")
TIMEOUT = 120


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
    args = parser.parse_args()
    project = os.path.abspath(args.project) if args.project else common.default_project()
    result = audit(project)
    for adv in result["advisories"]:
        print("%-9s %s  %s  %s" % (adv["severity"], adv["package"], adv["id"], adv["title"]))
    print("dependencies: %s" % summary(result))
    if not result["ran"]:
        sys.exit(2)
    sys.exit(1 if any(result["counts"].get(k) for k in ("critical", "high", "unrated")) else 0)


if __name__ == "__main__":
    main()
