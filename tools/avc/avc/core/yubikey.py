"""Which operator YubiKey decrypts, chosen once per run.

Every secret is encrypted to every operator's YubiKey (`masterIdentities`). Given all of
their identity files, age hands them to age-plugin-yubikey, which asks for each key in
turn ("Please insert YubiKey with serial …") until the right one answers: an operator
skips every other operator's key, for every file. So before the first decryption of a
run, avc asks the plugin which YubiKeys are plugged in (`age-plugin-yubikey --list-all`,
which reads the keys' certificates and needs no PIN and no touch), keeps the master
identities whose key is one of them, and decrypts with those alone for the rest of the run:

  * one plugged in: it is used, and said once;
  * several: the operator is asked once which (with no terminal, all of them are used:
    none of them has to be inserted);
  * none: the run stops and lists the configured keys, unless an identity that needs
    no YubiKey is there to decrypt with (`AVC_AGE_IDENTITY`, a plain age key among the
    master identities), which is then used alone. Falling back to every identity would
    only be the same prompts again, each for a key that is not there;
  * the plugin cannot tell (no pcscd, no access to it): every identity, as before, and
    a warning.

`AVC_YUBIKEY_SERIAL=<serial>[,<serial>…]` chooses without asking the plugin anything,
for scripts. Who a file is encrypted to does not change, only what decrypts it. The PIN
and the touch are still the plugin's own to ask for.

An identity file is a YubiKey's when it holds an `AGE-PLUGIN-YUBIKEY-1…` line: its
serial is the first four bytes of that stub (little-endian), and the `# Serial:` comment
the plugin writes above it says the same. Any other identity is passed through as it is.
"""

from __future__ import annotations

import os
import subprocess
from collections.abc import Callable, Sequence
from dataclasses import dataclass

from avc import ui
from avc.errors import AvcError

SERIAL_ENV = "AVC_YUBIKEY_SERIAL"
PLUGIN = "age-plugin-yubikey"
STUB_PREFIX = "AGE-PLUGIN-YUBIKEY-1"
_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"


@dataclass(frozen=True)
class Key:
    """One master identity that is a YubiKey's."""

    path: str
    serial: int | None
    recipient: str | None

    @property
    def device(self) -> str:
        """The key it is on: two identities in two slots of one YubiKey are one choice."""
        return str(self.serial) if self.serial is not None else self.recipient or self.path

    def label(self) -> str:
        who = f"YubiKey {self.serial}" if self.serial is not None else "a YubiKey"
        return f"{who} ({os.path.basename(self.path)})"


@dataclass(frozen=True)
class Connected:
    """One key slot `age-plugin-yubikey --list-all` printed."""

    serial: int
    recipients: tuple[str, ...]


# ── reading identity files and the plugin's listing ─────────────────────────


def _bech32_polymod(values: Sequence[int]) -> int:
    gen = (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)
    chk = 1
    for v in values:
        top = chk >> 25
        chk = (chk & 0x1FFFFFF) << 5 ^ v
        for i in range(5):
            chk ^= gen[i] if (top >> i) & 1 else 0
    return chk


def stub_serial(stub: str) -> int | None:
    """The serial an `AGE-PLUGIN-YUBIKEY-1…` stub names, or None if it is not one."""
    s = stub.strip().lower()
    hrp, sep, data = s.rpartition("1")
    if not sep or hrp != STUB_PREFIX[:-1].lower() or len(data) < 6 + 7:
        return None
    try:
        values = [_CHARSET.index(c) for c in data]
    except ValueError:
        return None
    expanded = [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp]
    if _bech32_polymod(expanded + values) != 1:
        return None
    acc = bits = 0
    out = bytearray()
    for v in values[:-6]:
        acc = acc << 5 | v
        bits += 5
        while bits >= 8:
            bits -= 8
            out.append(acc >> bits & 0xFF)
    return int.from_bytes(out[:4], "little") if len(out) >= 5 else None


def _comment_serial(line: str) -> int | None:
    body = line.lstrip("#").strip()
    if not body.startswith("Serial:"):
        return None
    value = body[len("Serial:") :].split(",", 1)[0].strip()
    return int(value) if value.isdigit() else None


def read_key(path: str, text: str, recipient: str | None) -> Key | None:
    """`path` as a YubiKey's identity, or None if it is another kind of identity."""
    lines = [ln.strip() for ln in text.splitlines()]
    stubs = [ln for ln in lines if ln.upper().startswith(STUB_PREFIX)]
    if not stubs:
        return None
    serial = stub_serial(stubs[0])
    if serial is None:
        serial = next((s for ln in lines if ln.startswith("#") and (s := _comment_serial(ln)) is not None), None)
    return Key(path, serial, recipient)


def parse_listing(out: str) -> list[Connected]:
    """`age-plugin-yubikey --list` / `--list-all`: per slot, a comment block that starts
    `#       Serial: N, Slot: M`, maybe `# Legacy recipient: …`, then the recipient."""
    found: list[Connected] = []
    serial: int | None = None
    recipients: list[str] = []
    for raw in out.splitlines():
        line = raw.strip()
        if not line:
            continue
        if line.startswith("#"):
            s = _comment_serial(line)
            if s is not None:
                serial, recipients = s, []
            elif "Legacy recipient:" in line:
                recipients.append(line.split("Legacy recipient:", 1)[1].strip())
            continue
        if serial is not None:
            found.append(Connected(serial, (*recipients, line)))
            serial, recipients = None, []
    return found


def connected() -> list[Connected] | None:
    """The YubiKey slots that are plugged in, or None when the plugin cannot tell."""
    try:
        p = subprocess.run([PLUGIN, "--list-all"], stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=30, check=False)
    except (FileNotFoundError, subprocess.TimeoutExpired) as e:
        ui.warn(f"{PLUGIN} could not list the YubiKeys that are plugged in ({e.__class__.__name__}): every master identity is tried, as age asks")
        return None
    if p.returncode != 0:
        detail = (p.stderr or "").strip().splitlines()
        ui.warn(
            f"{PLUGIN} could not list the YubiKeys that are plugged in"
            + (f" ({detail[0]})" if detail else "")
            + ": every master identity is tried, as age asks"
        )
        return None
    return parse_listing(p.stdout)


# ── the choice, once per process ────────────────────────────────────────────

# The identity paths a run's choice was made over → the paths it chose. Kept for the
# whole process, across the menu's actions; a run that stopped (none plugged in, and
# nothing else to decrypt with) chose nothing, and asks again next time.
_chosen: dict[tuple[str, ...], tuple[str, ...]] = {}


def reset() -> None:
    """Forget the choice (tests)."""
    _chosen.clear()


def _configured(keys: Sequence[Key]) -> str:
    return "\n".join(f"  {k.label()}" + (f": {k.recipient}" if k.recipient else "") for k in keys)


def _by_device(keys: Sequence[Key]) -> dict[str, list[Key]]:
    out: dict[str, list[Key]] = {}
    for k in keys:
        out.setdefault(k.device, []).append(k)
    return out


def _override(keys: Sequence[Key], value: str) -> list[Key]:
    wanted = [v.strip() for v in value.split(",") if v.strip()]
    if not all(v.isdigit() for v in wanted) or not wanted:
        raise AvcError(f"{SERIAL_ENV}={value!r}: not a YubiKey serial (or several, separated by commas)")
    picked = [k for k in keys if k.serial is not None and str(k.serial) in wanted]
    if not picked:
        raise AvcError(f"{SERIAL_ENV}={value} names no YubiKey the site's master identities are on. They are:\n{_configured(keys)}")
    ui.info(f"decrypting with {', '.join(sorted({k.label() for k in picked}))}, as {SERIAL_ENV} says")
    return picked


def _present(keys: Sequence[Key], listing: Sequence[Connected]) -> list[Key]:
    serials = {c.serial for c in listing}
    recipients = {r for c in listing for r in c.recipients}
    # By serial: that key is plugged in, so the plugin will not ask for it. An identity
    # whose serial cannot be read is matched by its recipient.
    return [k for k in keys if (k.serial in serials if k.serial is not None else k.recipient in recipients)]


def select(
    keys: Sequence[Key],
    others: bool,
    strict: bool = True,
    listing: Callable[[], list[Connected] | None] | None = None,
) -> list[Key] | None:
    """The YubiKey identities this run decrypts with, out of `keys`.

    `others`: an identity that needs no YubiKey is there too, so none plugged in is not
    an error (an empty list). `strict=False` (for a command avc runs, which may decrypt
    nothing) never stops and never asks: None when it cannot tell, or none is plugged
    in, or the choice is the operator's to make and has not been."""
    if not keys:
        return []
    cache = tuple(k.path for k in keys)
    if cache in _chosen:
        return [k for k in keys if k.path in _chosen[cache]]
    if os.environ.get(SERIAL_ENV, "").strip():
        picked = _override(keys, os.environ[SERIAL_ENV])
        _chosen[cache] = tuple(k.path for k in picked)
        return picked
    found = (listing or connected)()
    if found is None:
        if not strict:
            return None
        _chosen[cache] = cache
        return list(keys)
    present = _present(keys, found)
    devices = _by_device(present)
    if not devices:
        if not strict:
            return None
        if others:
            ui.info("none of the operators' YubiKeys is plugged in: decrypting with the identities that need none")
            _chosen[cache] = ()
            return []
        raise AvcError(
            "none of the operators' YubiKeys is plugged in. The site's master identities are on:\n"
            f"{_configured(keys)}\n"
            f"Plug yours in and run again, or set {SERIAL_ENV} to its serial."
        )
    if len(devices) == 1:
        picked = present
        ui.info(f"{picked[0].label()} is plugged in: it decrypts this run's secrets")
    elif ui.can_ask():
        if not strict:
            return None
        device = ui.choose(
            "Several of the operators' YubiKeys are plugged in. Which decrypts this run's secrets?",
            [(group[0].label(), d) for d, group in devices.items()],
        )
        picked = devices[device]
    else:
        picked = present
        ui.info(f"{', '.join(g[0].label() for g in devices.values())} are plugged in: they decrypt this run's secrets")
    _chosen[cache] = tuple(k.path for k in picked)
    return picked
