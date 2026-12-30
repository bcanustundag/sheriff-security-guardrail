#!/usr/bin/env python3
"""Take credentials out of what a shell command printed, before the model reads it.

  redact(response) -> (new_response, kinds)

`response` is the Bash tool's result as the PostToolUse hook receives it: an object with
"stdout" and "stderr" (an error arrives as a plain string). A line that holds a key, a token,
a password or a connection string with a password is replaced by a note that names the kind of
value. Nothing else is touched, and kinds is empty when nothing was found.

This is the second line behind read_guard.py, for what no command name gives away: a script
that prints its configuration, a failing connection that echoes its URL, a debug log.
It is pattern matching, so it misses a secret with no recognisable shape.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import checks  # noqa: E402
import sensitive  # noqa: E402

MAX_LINES = 5000


def kind_of(line):
    """The kind of credential on this line, or None."""
    if len(line) > 4000:
        line = line[:4000]
    kind = checks.scan_line(line)
    if kind:
        return kind
    m = sensitive.SAID_PASSWORD.search(line)
    if m and not sensitive.PLACEHOLDER.search(m.group(0)):
        return "a password"
    m = sensitive.CONNECTION.search(line)
    if m and not sensitive.PLACEHOLDER.search(m.group(0)):
        return "a connection string with a password"
    if sensitive.JWT.search(line):
        return "a signed token (JWT)"
    return None


def clean(text):
    lines = text.split("\n")
    kinds = []
    for i, line in enumerate(lines[:MAX_LINES]):
        kind = kind_of(line)
        if kind:
            lines[i] = "[sheriff-security-guardrail: line removed, it held %s]" % kind
            if kind not in kinds:
                kinds.append(kind)
    return "\n".join(lines), kinds


def redact(response):
    if isinstance(response, str):
        return clean(response)
    if not isinstance(response, dict):
        return response, []
    out, kinds = dict(response), []
    for key in ("stdout", "stderr"):
        if isinstance(out.get(key), str) and out[key]:
            out[key], found = clean(out[key])
            kinds += [k for k in found if k not in kinds]
    return out, kinds


if __name__ == "__main__":
    text, found = clean(sys.stdin.read())
    sys.stdout.write(text)
    sys.stderr.write("\nremoved: %s\n" % (", ".join(found) or "nothing"))
