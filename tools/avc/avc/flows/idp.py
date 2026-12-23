"""Directory smart cards: a user's YubiKey for a sambaDc app with pkinit
(modules/kinds/samba-dc.nix).

`avc idp enrol <app> <login>`, with the card named in `sambaDc.pkinit.cards.<login>`
plugged in:

  1. a new RSA-4096 key, made on the card, in PIV slot 9a, with a PIN and a cached
     touch to use it (`--renew` keeps the key the card has);
  2. the card's attestation of that key, and the card's own attestation certificate
     (slot f9), which Yubico signed at the factory;
  3. a signing request, signed by the card with that key (the PIN, and a touch);
  4. the card generator, <app>-card-<login>, given (2) and (3): it signs a certificate
     for <login>@<upnSuffix> only if the attestation chains to Yubico, names this
     card's serial, and is for the request's key (modules/kinds/samba-dc/pki.py);
  5. the certificate, put on the card in slot 9a, and shipped.

Only slot 9a is touched. A YubiKey holding an operator's age identity keeps it: that
is in a retired slot (82-95), and nothing here resets the PIV application. The card
asks for its management key to generate and to import; with a PIN-protected
management key, the PIN.

A lost card is the same command, with the new card's serial in pkinit.cards: its
certificate replaces the old one in the directory, and the old one maps to nobody
from the moment that deploys.
"""

from __future__ import annotations

import re
import subprocess
import tempfile
from pathlib import Path
from typing import TYPE_CHECKING

from avc import ui
from avc.actions import Arg, action
from avc.core import secretstore, ship
from avc.core.index import Card, Pkinit
from avc.errors import AvcError
from avc.flows.secrets import _stored

if TYPE_CHECKING:
    from avc.context import Ctx

SLOT = "9a"
# RSA-4096 on a PIV slot came with firmware 5.7.
MIN_FIRMWARE = (5, 7, 0)


def _apps(ctx: Ctx) -> list[str]:
    return sorted(n for n, a in ctx.index.apps.items() if a.pkinit)


def _pkinit(ctx: Ctx, app: str) -> Pkinit:
    a = ctx.index.apps.get(app)
    if a is None or a.pkinit is None:
        raise AvcError(
            f"{app!r} is not a sambaDc app with pkinit.enable (those are: {', '.join(_apps(ctx)) or 'none'})"
        )
    return a.pkinit


def _card(ctx: Ctx, app: str, login: str) -> Card:
    pk = _pkinit(ctx, app)
    card = pk.cards.get(login)
    if card is None:
        raise AvcError(
            f"{app} declares no card for {login!r}: add `sambaDc.pkinit.cards.{login} = <serial>;` "
            f"(`ykman list --serials`) and the user to sambaDc.server.users, then run this again"
        )
    return card


def ykman(serial: int, *args: str, interactive: bool = False) -> str:
    """ykman on one card. `interactive`: the card's own questions (PIN, management key,
    touch) go to the terminal."""
    cmd = ["ykman", "--device", str(serial), *args]
    try:
        if interactive:
            p = subprocess.run(cmd, text=True, check=False)
            if p.returncode != 0:
                raise AvcError(f"`{' '.join(cmd)}` failed ({p.returncode})")
            return ""
        p = subprocess.run(
            cmd, text=True, capture_output=True, stdin=subprocess.DEVNULL, check=False
        )
    except FileNotFoundError as e:
        raise AvcError(
            "ykman: not found on PATH; run avc from `nix run .#avc` or the devShell"
        ) from e
    if p.returncode != 0:
        raise AvcError(
            f"`{' '.join(cmd)}` failed ({p.returncode}): {(p.stderr or p.stdout).strip()}"
        )
    return p.stdout


def firmware(info: str) -> tuple[int, ...] | None:
    m = re.search(r"^Firmware version:\s*(\d+)\.(\d+)\.(\d+)", info, re.MULTILINE)
    return tuple(int(x) for x in m.groups()) if m else None


def slot_in_use(piv_info: str) -> bool:
    """Whether `ykman piv info` shows anything in slot 9a."""
    return re.search(r"\bSlot 9A\b", piv_info, re.IGNORECASE) is not None


def plugged_in() -> list[int]:
    p = subprocess.run(
        ["ykman", "list", "--serials"],
        text=True,
        capture_output=True,
        stdin=subprocess.DEVNULL,
        check=False,
    )
    return [int(s) for s in p.stdout.split() if s.isdigit()]


def sign(ctx: Ctx, card: Card, request: str, attestation: str) -> bytes:
    """Run the card generator with what the card gave, and return the certificate."""
    store = secretstore.store(ctx.root)
    machine = ctx.index.reference
    units = store.plan([(machine, card.generator)], regenerate=True, reference=machine)
    others = [u.gen.name for u in units if u.gen.name != card.generator]
    if others:
        raise AvcError(
            f"{card.generator} would also make {', '.join(others)}: `avc secrets provision` first"
        )
    answers = {"request": request, "attestation": attestation}
    written = store.run(units, ask=lambda _label, p: answers[p.name])
    cert = [w for w in written if w.endswith("/cert.pem")]
    if len(cert) != 1:
        raise AvcError(f"{card.generator} wrote {written}, not one cert.pem")
    return (ctx.root / cert[0]).read_bytes()


@action(
    "idp",
    "enrol",
    "Enrol a user's YubiKey: a key made on the card, attested, and signed by the app's card CA",
    Arg("app", "sambaDc app", choices=_apps),
    Arg(
        "login",
        "User",
        choices=lambda ctx: sorted(
            {c for a in ctx.index.apps.values() if a.pkinit for c in a.pkinit.cards}
        ),
    ),
    Arg(
        "renew",
        "Keep the key the card has, and sign it again (a certificate about to expire)",
        flag=True,
    ),
)
def enrol(ctx: Ctx, app: str, login: str, renew: bool = False) -> None:
    card = _card(ctx, app, login)
    ui.header(f"Enrol {card.upn} on YubiKey {card.serial}")

    # The card CA first: checked before the card is touched, so
    # a key is never made that cannot be signed yet.
    unmade = secretstore.store(ctx.root).unmade_inputs(
        ctx.index.reference, card.generator, reference=ctx.index.reference
    )
    if unmade:
        raise AvcError(
            f"{', '.join(unmade)} not made yet: `avc secrets provision` first. Nothing on the card was changed"
        )

    if card.serial not in plugged_in():
        raise AvcError(
            f"YubiKey {card.serial} is not plugged in (plugged in: {', '.join(map(str, plugged_in())) or 'none'})"
        )
    fw = firmware(ykman(card.serial, "info"))
    if fw is None or fw < MIN_FIRMWARE:
        raise AvcError(
            f"YubiKey {card.serial} has firmware {fw}: RSA-4096 in a PIV slot needs 5.7 or later"
        )
    in_use = slot_in_use(ykman(card.serial, "piv", "info"))

    if renew:
        if not in_use:
            raise AvcError(
                f"YubiKey {card.serial} has nothing in slot {SLOT} to renew: enrol it without --renew"
            )
        ui.say(
            f"the key in slot {SLOT} is kept, and signed again if the card attests it"
        )
    else:
        if in_use:
            ui.warn(
                f"slot {SLOT} of YubiKey {card.serial} already holds a key: it is replaced, and whatever used it stops working"
            )
        ui.say(
            f"a new RSA-4096 key is made on the card, in slot {SLOT}, and never leaves it. Only slot {SLOT} changes"
        )
        if not ui.confirm(
            f"Make a new key in slot {SLOT} of YubiKey {card.serial}?",
            default=not in_use,
        ):
            return
        ui.say(
            "the card asks for its management key (or its PIN, when the PIN protects it)"
        )
        with tempfile.TemporaryDirectory() as t:
            ykman(
                card.serial,
                "piv", "keys", "generate",
                "--algorithm", "rsa4096",
                "--pin-policy", "once",
                "--touch-policy", "cached",
                SLOT, str(Path(t) / "public.pem"),
                interactive=True,
            )  # fmt: skip

    with tempfile.TemporaryDirectory() as t:
        d = Path(t)
        ykman(card.serial, "piv", "keys", "attest", SLOT, str(d / "attestation.pem"))
        ykman(card.serial, "piv", "certificates", "export", "f9", str(d / "f9.pem"))
        ykman(card.serial, "piv", "keys", "export", SLOT, str(d / "public.pem"))
        ui.say("the card signs the request: its PIN, then touch it when it blinks")
        ykman(
            card.serial,
            "piv", "certificates", "request",
            "--subject", f"CN={login}",
            SLOT, str(d / "public.pem"), str(d / "request.pem"),
            interactive=True,
        )  # fmt: skip
        attestation = (d / "attestation.pem").read_text() + (d / "f9.pem").read_text()
        cert = sign(ctx, card, (d / "request.pem").read_text(), attestation)
        ui.ok(f"{card.generator}: signed for {card.upn}")
        (d / "cert.pem").write_bytes(cert)
        ui.say(
            "the certificate goes on the card: its management key (or PIN) once more"
        )
        ykman(
            card.serial,
            "piv",
            "certificates",
            "import",
            SLOT,
            str(d / "cert.pem"),
            interactive=True,
        )

    _stored(ctx)
    ui.ok(f"YubiKey {card.serial} holds {card.upn}'s key and certificate")
    ui.say(
        f"ship it with the change that declares the card (sambaDc.pkinit.cards.{login}): both are ticked below"
    )
    verb = "renew" if renew else "enrol"
    ship.ship(ctx, f"feat(secrets): {verb} {login}'s card for {app}")
