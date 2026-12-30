#!/usr/bin/env python3
"""What the guards stopped, kept for the band above the prompt, and the user's answers to it.

  guard_events.py list PROJECT          print {"events", "allow_once", "allow_always"} as JSON
  guard_events.py allow-once PROJECT    let the next read of a secret file through, once
  guard_events.py cancel-once PROJECT   withdraw that
  guard_events.py always PROJECT on|off allow or block secret files for this project
                                        ("allow_secret_files" in security/profile.json)
  guard_events.py dismiss PROJECT       clear the events shown in the band

Events live in the temporary folder, per project: they are session noise, not evidence, and
they never hold a secret's value, only its kind or the file's name.
"""
import hashlib
import json
import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import common  # noqa: E402

KEEP = 20


def _path(project):
    digest = hashlib.sha1(os.path.realpath(project).encode("utf-8")).hexdigest()[:16]
    folder = os.path.join(tempfile.gettempdir(), "sheriff-security-guardrail")
    os.makedirs(folder, exist_ok=True)
    return os.path.join(folder, "guard-%s.json" % digest)


def load(project):
    try:
        with open(_path(project), encoding="utf-8") as f:
            data = json.load(f)
    except Exception:
        data = {}
    data.setdefault("events", [])
    data.setdefault("allow_once", False)
    return data


def save(project, data):
    with open(_path(project), "w", encoding="utf-8") as f:
        json.dump(data, f)


def log(project, kind, what):
    """kind: read-blocked, read-allowed-once, prompt-blocked, output-redacted or audit-found. what: a file name or a kind of value."""
    try:
        data = load(project)
        data["events"] = (data["events"] + [{"time": common.now_iso(), "kind": kind, "what": what}])[-KEEP:]
        save(project, data)
    except Exception:
        pass  # a guard must never fail because its note could not be written


def take_allow_once(project):
    """True if the user allowed the next secret-file read; the permission is used up."""
    data = load(project)
    if not data["allow_once"]:
        return False
    data["allow_once"] = False
    save(project, data)
    return True


def _profile_path(project):
    return os.path.join(project, "security", "profile.json")


def allow_always(project):
    try:
        with open(_profile_path(project), encoding="utf-8") as f:
            return bool(json.load(f).get("allow_secret_files"))
    except Exception:
        return False


def set_always(project, on):
    path = _profile_path(project)
    try:
        with open(path, encoding="utf-8") as f:
            profile = json.load(f)
    except Exception:
        profile = {}
    profile["allow_secret_files"] = bool(on)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(profile, f, indent=2, ensure_ascii=False)
        f.write("\n")


def main():
    if len(sys.argv) < 3:
        sys.exit(__doc__)
    cmd, project = sys.argv[1], os.path.abspath(sys.argv[2])
    data = load(project)
    if cmd == "allow-once":
        data["allow_once"] = True
        save(project, data)
    elif cmd == "cancel-once":
        data["allow_once"] = False
        save(project, data)
    elif cmd == "dismiss":
        data["events"] = []
        save(project, data)
    elif cmd == "always" and len(sys.argv) == 4 and sys.argv[3] in ("on", "off"):
        set_always(project, sys.argv[3] == "on")
    elif cmd != "list":
        sys.exit(__doc__)
    data = load(project)
    print(json.dumps({"events": data["events"], "allow_once": data["allow_once"],
                      "allow_always": allow_always(project)}))


if __name__ == "__main__":
    main()
