"""Which of the site's secrets a quantum computer could open later, from a copy taken now.

An age file is as strong as the weakest stanza in its header: each wraps the same file
key to one recipient, and any one opens it. The repository, its history and every node's
closure are public enough to be harvested, so a file with one classical stanza (X25519,
P-256: `piv-p256` from a YubiKey, `p256tag` from a TPM) is readable by whoever keeps a copy
until such a computer exists. A recipient is the same question asked before encrypting:
what `age -r` would write for it.

This reads the header only, as `age-inspect` (age 1.3) does, and classifies stanzas by the
same table, with two differences: a grease stanza (`*-grease`, which rage adds and which
wraps nothing) is skipped rather than counted as unknown, and age 1.4's `v2` tag types are
known. Nothing is decrypted and no key is asked for.
"""

from __future__ import annotations

import base64
from dataclasses import dataclass
from pathlib import Path

INTRO = b"age-encryption.org/v1\n"
ARMOR_BEGIN = "-----BEGIN AGE ENCRYPTED FILE-----"
ARMOR_END = "-----END AGE ENCRYPTED FILE-----"

# Stanza types by what a quantum computer does to them. scrypt is a passphrase:
# symmetric, so it is not one.
POSTQUANTUM_STANZAS = frozenset({"mlkem768x25519", "mlkem768p256tag", "mlkem768p256tagv2", "scrypt"})
CLASSICAL_STANZAS = frozenset({"X25519", "ssh-rsa", "ssh-ed25519", "p256tag", "p256tagv2", "piv-p256"})

# Recipient encodings: Go age's native hybrid (`age-keygen -pq`) and tagged hybrid
# (age-plugin-yubikey 0.6 `--type tagpq`). Every other one is classical, or a plugin's
# whose stanza only a file can show.
POSTQUANTUM_RECIPIENTS = ("age1pq1", "age1tagpq1")
CLASSICAL_RECIPIENTS = ("age1tag1", "age1yubikey1", "ssh-ed25519 ", "ssh-rsa ")

YES, NO, UNKNOWN = "yes", "no", "unknown"


def _header_lines(data: bytes) -> list[str]:
    if data.lstrip().startswith(ARMOR_BEGIN.encode()):
        text = data.decode("ascii", errors="replace").strip()
        body = text.split("\n")[1:]
        body = [ln.strip() for ln in body if ln.strip() and ln.strip() != ARMOR_END]
        data = base64.b64decode("".join(body))
    if not data.startswith(INTRO):
        raise ValueError("not an age file")
    lines = []
    for raw in data[len(INTRO) :].split(b"\n"):
        line = raw.decode("ascii", errors="replace")
        if line.startswith("---"):
            return lines
        lines.append(line)
    raise ValueError("an age header with no end")


def stanza_types(data: bytes) -> list[str]:
    """The type of each recipient stanza in an age file's header, in order, grease left out."""
    types = []
    for line in _header_lines(data):
        if line.startswith("-> "):
            parts = line[3:].split(" ")
            if parts and parts[0] and not parts[0].endswith("-grease"):
                types.append(parts[0])
    return types


def postquantum(types: list[str]) -> str:
    """`yes` when every stanza is one a quantum computer cannot open, `no` when one is
    classical, `unknown` otherwise (a plugin's type this does not know)."""
    if not types:
        return UNKNOWN
    if any(t in CLASSICAL_STANZAS for t in types):
        return NO
    return YES if all(t in POSTQUANTUM_STANZAS for t in types) else UNKNOWN


def recipient_postquantum(recipient: str) -> str:
    r = recipient.strip()
    if r.startswith(POSTQUANTUM_RECIPIENTS):
        return YES
    # age1<bech32 data>: a plain X25519 key has no plugin name before its data, so no
    # second `1` (bech32 data never holds one).
    if r.startswith(CLASSICAL_RECIPIENTS) or (len(r) > 4 and r.startswith("age1") and "1" not in r[4:]):
        return NO
    return UNKNOWN


@dataclass(frozen=True)
class Finding:
    path: str  # relative to the repository
    kind: str  # "file" or "recipient"
    postquantum: str
    what: str  # the stanza types, or the recipient's prefix

    @property
    def ok(self) -> bool:
        return self.postquantum == YES


def _prefix(recipient: str) -> str:
    r = recipient.strip()
    if r.startswith("age1") and "1" in r[4:]:
        return r[: r.index("1", 4) + 1] + "…"
    return r.split(" ")[0] if " " in r else r[:12] + "…"


def audit(root: Path) -> list[Finding]:
    """Every `.age` file under secrets/ (sources, node identity files, rekeyed files) and
    every recipient the repository names: the nodes' (secrets/recipients/*.pub) and the
    master set the sources were last encrypted to (secrets/.master-recipients)."""
    root = Path(root)
    secrets = root / "secrets"
    out: list[Finding] = []
    for p in sorted(secrets.rglob("*.age")) if secrets.is_dir() else []:
        if not p.is_file():
            continue
        rel = str(p.relative_to(root))
        try:
            types = stanza_types(p.read_bytes())
        except (OSError, ValueError) as e:
            out.append(Finding(rel, "file", UNKNOWN, str(e)))
            continue
        out.append(Finding(rel, "file", postquantum(types), ", ".join(sorted(set(types))) or "no stanza"))
    lists = sorted((secrets / "recipients").glob("*.pub")) if (secrets / "recipients").is_dir() else []
    master = secrets / ".master-recipients"
    for p in [*lists, *([master] if master.is_file() else [])]:
        rel = str(p.relative_to(root))
        for line in p.read_text().splitlines():
            r = line.strip()
            if not r or r.startswith("#"):
                continue
            out.append(Finding(rel, "recipient", recipient_postquantum(r), _prefix(r)))
    return out
