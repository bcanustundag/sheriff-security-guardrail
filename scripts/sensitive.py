#!/usr/bin/env python3
"""Find secrets and personal identifiers in a piece of text, such as a prompt.

  evaluate(text) -> {"block": [kinds], "warn": [kinds]}

"block" kinds should not reach a model at all: credentials, keys, card numbers,
national ID numbers, IBANs. "warn" kinds are personal data that is often sent on
purpose: email addresses and phone numbers. Only the kind of value is reported,
never the value. This is pattern matching: it catches recognisable formats and
obvious assignments, and it cannot recognise a username or a person's name.
"""
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import checks  # noqa: E402

PLACEHOLDER = re.compile(r"(?i)(example|change[_-]?me|your[_-]?|placeholder|dummy|x{4,}|\*{3,}|\.\.\.|<[^>]*>|"
                         r"\$\{|process\.env|os\.environ|getenv|redacted)")
# "password is hunter2", "şifre: abc123", "pwd=..." written in a sentence.
SAID_PASSWORD = re.compile(
    r"(?i)\b(password|passwd|pwd|passphrase|parola|şifre|sifre|şifresi|sifresi)\b\s*(?:is|was|=|:|->)\s*[\"'`]?([^\s\"'`,;]{6,})")
CONNECTION = re.compile(r"\b[a-z][a-z0-9+.\-]{1,20}://[^\s:/@]{1,64}:([^\s@/]{3,})@[^\s/]+")
JWT = re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}")
CARD = re.compile(r"(?<![\d.])(?:\d[ -]?){13,19}(?![\d.])")
ELEVEN = re.compile(r"(?<![\d.])[1-9]\d{10}(?![\d.])")
IBAN = re.compile(r"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,4})?\b")
EMAIL = re.compile(r"\b[A-Za-z0-9._%+\-]+@([A-Za-z0-9.\-]+\.[A-Za-z]{2,})\b")
PHONE = re.compile(r"(?<![\w.])(?:\+\d{1,3}[ .\-]?(?:\(?\d{2,4}\)?[ .\-]?){2,4}\d{2,4}|0\(?5\d{2}\)?[ .\-]?\d{3}[ .\-]?\d{2}[ .\-]?\d{2})(?![\w.])")
SAFE_MAIL = re.compile(r"(?i)(^|\.)(example\.(com|org|net)|test|localhost|invalid|anthropic\.com)$")


def luhn(digits):
    total, double = 0, False
    for ch in reversed(digits):
        n = int(ch)
        if double:
            n = n * 2 - 9 if n > 4 else n * 2
        total += n
        double = not double
    return total % 10 == 0


def is_card(raw):
    digits = re.sub(r"\D", "", raw)
    if not 13 <= len(digits) <= 19 or len(set(digits)) < 2:
        return False
    # Real card numbers start with a known network prefix; long order numbers mostly do not.
    if not re.match(r"(4|5[1-5]|2[2-7]|3[47]|6(?:011|5)|9792)", digits):
        return False
    return luhn(digits)


def is_tc_kimlik(digits):
    d = [int(c) for c in digits]
    if (sum(d[0:9:2]) * 7 - sum(d[1:8:2])) % 10 != d[9]:
        return False
    return sum(d[:10]) % 10 == d[10]


def is_iban(raw):
    value = raw.replace(" ", "").upper()
    if not 15 <= len(value) <= 34:
        return False
    moved = value[4:] + value[:4]
    number = "".join(str(int(ch, 36)) for ch in moved)
    return int(number) % 97 == 1


def evaluate(text):
    block, warn = [], []

    def add(bucket, kind):
        if kind not in bucket:
            bucket.append(kind)

    for line in text.split("\n"):
        if len(line) > 4000:
            line = line[:4000]
        # Key formats and hardcoded assignments, as the file scanner finds them.
        for _, kind in checks.scan_text(line):
            add(block, kind)
        m = SAID_PASSWORD.search(line)
        if m and not PLACEHOLDER.search(m.group(0)):
            add(block, "a password")
        m = CONNECTION.search(line)
        if m:
            # user:password@host also looks like an email address; it is not one.
            line = line.replace(m.group(0), " ")
            if not PLACEHOLDER.search(m.group(0)) and not any("connection" in k for k in block):
                add(block, "a connection string with a password")
        if JWT.search(line):
            add(block, "a signed token (JWT)")
        if any(is_card(m.group(0)) for m in CARD.finditer(line)):
            add(block, "a payment card number")
        if any(is_tc_kimlik(m.group(0)) for m in ELEVEN.finditer(line)):
            add(block, "a Turkish national ID number")
        if any(is_iban(m.group(0)) for m in IBAN.finditer(line)):
            add(block, "a bank account number (IBAN)")
        if any(not SAFE_MAIL.search(m.group(1)) for m in EMAIL.finditer(line)):
            add(warn, "an email address")
        if PHONE.search(line):
            add(warn, "a phone number")
    return {"block": block, "warn": warn}


if __name__ == "__main__":
    result = evaluate(sys.stdin.read())
    print("block: %s" % (", ".join(result["block"]) or "nothing"))
    print("warn:  %s" % (", ".join(result["warn"]) or "nothing"))
