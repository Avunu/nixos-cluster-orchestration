"""A PEM private key as GitHub hands it out, held to what the cluster-ci Worker reads.

The Worker (workers/cluster-ci/src/github.ts, pemToPkcs8) drops the BEGIN and END
lines and whitespace and base64-decodes the rest, so any other character breaks it.
Python's `cryptography` is more forgiving: it finds the PEM block inside whatever
surrounds it, so a key with a stray character signs here and fails there. A terminal
can type one into a paste: Ctrl-S (0x13) is the one that has. This says which, and on
which line, and never quotes the key."""

from __future__ import annotations

import re

_BEGIN = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")
_END = re.compile(r"-----END [A-Z ]*PRIVATE KEY-----")
_BASE64 = re.compile(r"[A-Za-z0-9+/=]*")


def _named(ch: str) -> str:
    code = ord(ch)
    if code < 0x20:
        return f"the control character 0x{code:02x} (Ctrl-{chr(code + 0x40)})"
    if code == 0x7F:
        return "the control character 0x7f (DEL)"
    return f"a character that is not base64 (U+{code:04X})"


def problem(text: str) -> str | None:
    """What is wrong with `text` as a PEM private key, or None."""
    lines = [line.strip(" \t\r") for line in text.strip().split("\n")]
    if not lines or not _BEGIN.fullmatch(lines[0]):
        return "it does not start with a -----BEGIN … PRIVATE KEY----- line"
    if len(lines) < 2 or not _END.fullmatch(lines[-1]):
        return "it does not end with its -----END … PRIVATE KEY----- line (is anything after it, or is it cut short?)"
    body = lines[1:-1]
    for n, line in enumerate(body, start=2):
        m = _BASE64.match(line)
        if m and m.end() < len(line):
            return f"line {n} has {_named(line[m.end()])}"
    joined = "".join(body)
    if not joined:
        return "it has no key between its BEGIN and END lines"
    if len(joined) % 4:
        return f"its {len(joined)} characters of base64 are not a whole number of groups of 4 (one lost in a paste?)"
    return None
