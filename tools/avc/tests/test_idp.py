"""`avc idp enrol`: a key made on the declared card, in slot 9a, and nothing else touched."""

from __future__ import annotations

import dataclasses
import re

import pytest
from avc import actions, ui
from avc.core import secretstore
from avc.core.index import parse_index
from avc.core.secretstore import Summary
from avc.errors import AvcError
from avc.flows import idp, secrets
from conftest import INDEX

PKINIT = {
    "realm": "AD.EXAMPLE.COM",
    "cards": {
        "alice": {
            "serial": 12345678,
            "upn": "alice@example.com",
            "generator": "demo-idm-card-alice",
        }
    },
}

PIV_EMPTY = "PIV version: 5.8.0\nPIN tries remaining: 3/3\nCHUID: No data available\n"
PIV_9A = PIV_EMPTY + "Slot 9A (AUTHENTICATION):\n  Private key type: RSA4096\n"


@pytest.fixture
def cards(ctx):
    data = {
        **INDEX,
        "apps": {
            **INDEX["apps"],
            "demo-idm": {**INDEX["apps"]["demo-idm"], "pkinit": PKINIT},
        },
    }
    ctx.__dict__["index"] = parse_index(data)
    return ctx


@pytest.fixture
def card(monkeypatch):
    """A YubiKey 12345678 on firmware 5.8.0: every ykman call, and what was signed and shipped."""
    state = {
        "piv": PIV_EMPTY,
        "calls": [],
        "signed": [],
        "shipped": [],
        "plugged": [12345678],
        "unmade": [],
    }

    def ykman(serial, *args, interactive=False):
        state["calls"].append((serial, args))
        if args == ("info",):
            return "Device type: YubiKey 5C NFC\nSerial number: 12345678\nFirmware version: 5.8.0\n"
        if args == ("piv", "info"):
            return state["piv"]
        return ""

    monkeypatch.setattr(idp, "ykman", ykman)
    monkeypatch.setattr(idp, "plugged_in", lambda: state["plugged"])
    monkeypatch.setattr(
        idp.secretstore,
        "store",
        lambda root: type("S", (), {"unmade_inputs": lambda self, m, n, reference=None: state["unmade"]})(),
    )
    monkeypatch.setattr(
        idp,
        "sign",
        lambda ctx, c, req, att: state["signed"].append(c.generator) or b"cert",
    )
    monkeypatch.setattr(idp, "_stored", lambda ctx: None)
    monkeypatch.setattr(
        idp.ship,
        "ship",
        lambda ctx, message, **k: state["shipped"].append(message) or True,
    )
    # The files ykman would have written: read back by the flow.
    real_read = idp.Path.read_text
    monkeypatch.setattr(
        idp.Path, "read_text", lambda p: "PEM\n" if p.suffix == ".pem" else real_read(p)
    )
    return state


def _args(state):
    return [args for _, args in state["calls"]]


def test_firmware_and_slot_are_read_from_ykman():
    assert idp.firmware("Firmware version: 5.8.0\n") == (5, 8, 0)
    assert idp.firmware("nothing") is None
    assert idp.slot_in_use(PIV_9A)
    assert not idp.slot_in_use(PIV_EMPTY)


def test_enrol_makes_an_rsa4096_key_in_9a_and_signs_it(cards, card):
    with ui.scripted([True]):
        actions.find("idp", "enrol").run(
            cards, {"app": "demo-idm", "login": "alice", "renew": False}
        )
    calls = _args(card)
    generate = next(a for a in calls if a[:3] == ("piv", "keys", "generate"))
    assert "rsa4096" in generate and "9a" in generate
    assert generate[generate.index("--pin-policy") + 1] == "once"
    assert ("piv", "keys", "attest", "9a") == next(
        a for a in calls if a[:3] == ("piv", "keys", "attest")
    )[:4]
    assert any(a[:4] == ("piv", "certificates", "export", "f9") for a in calls)
    assert any(
        a[:3] == ("piv", "certificates", "import") and a[3] == "9a" for a in calls
    )
    assert card["signed"] == ["demo-idm-card-alice"]
    assert card["shipped"] == ["feat(secrets): enrol alice's card for demo-idm"]
    # Only ever the declared card, and never anything that resets it.
    assert {s for s, _ in card["calls"]} == {12345678}
    assert not any("reset" in a for a in calls)
    # No slot but 9a, and f9 read: the retired slots (82-95), where an operator's age
    # identity is, are never named.
    slots = {
        x.lower()
        for a in calls
        for x in a
        if re.fullmatch(r"(9[a-e]|8[2-9a-f]|9[0-5]|f9)", x.lower())
    }
    assert slots == {"9a", "f9"}


def test_renew_keeps_the_key(cards, card):
    card["piv"] = PIV_9A
    actions.find("idp", "enrol").run(
        cards, {"app": "demo-idm", "login": "alice", "renew": True}
    )
    calls = _args(card)
    assert not any(a[:3] == ("piv", "keys", "generate") for a in calls)
    assert card["signed"] == ["demo-idm-card-alice"]
    assert card["shipped"] == ["feat(secrets): renew alice's card for demo-idm"]


def test_renew_needs_a_key(cards, card):
    with pytest.raises(AvcError, match="nothing in slot 9a"):
        actions.find("idp", "enrol").run(
            cards, {"app": "demo-idm", "login": "alice", "renew": True}
        )
    assert card["signed"] == []


def test_a_key_already_in_9a_is_replaced_only_when_confirmed(cards, card):
    card["piv"] = PIV_9A
    with ui.scripted([False]):
        actions.find("idp", "enrol").run(
            cards, {"app": "demo-idm", "login": "alice", "renew": False}
        )
    assert not any(a[:3] == ("piv", "keys", "generate") for a in _args(card))
    assert card["signed"] == []


def test_another_card_plugged_in_is_refused(cards, card):
    card["plugged"] = [87654321]
    with pytest.raises(AvcError, match="12345678 is not plugged in"):
        actions.find("idp", "enrol").run(
            cards, {"app": "demo-idm", "login": "alice", "renew": False}
        )
    assert [a for a in _args(card) if a[:1] == ("piv",)] == []


def test_an_undeclared_user_is_refused(cards, card):
    with pytest.raises(AvcError, match="pkinit.cards.bob"):
        actions.find("idp", "enrol").run(
            cards, {"app": "demo-idm", "login": "bob", "renew": False}
        )


def test_an_app_without_pkinit_is_refused(cards, card):
    with pytest.raises(AvcError, match="not a sambaDc app with pkinit"):
        actions.find("idp", "enrol").run(
            cards, {"app": "demo-erp", "login": "alice", "renew": False}
        )


def test_old_firmware_is_refused(cards, card, monkeypatch):
    old = idp.ykman

    def ykman(serial, *args, interactive=False):
        return (
            "Firmware version: 5.4.3\n"
            if args == ("info",)
            else old(serial, *args, interactive=interactive)
        )

    monkeypatch.setattr(idp, "ykman", ykman)
    with pytest.raises(AvcError, match="needs 5.7"):
        actions.find("idp", "enrol").run(
            cards, {"app": "demo-idm", "login": "alice", "renew": False}
        )


def test_a_card_ca_not_made_yet_is_refused_before_the_card_is_touched(cards, card):
    card["unmade"] = ["demo-idm-pkinit-ca"]
    with pytest.raises(AvcError, match="demo-idm-pkinit-ca not made yet: `avc secrets provision` first"):
        actions.find("idp", "enrol").run(
            cards, {"app": "demo-idm", "login": "alice", "renew": False}
        )
    assert card["calls"] == []


def test_provision_makes_the_card_ca_and_skips_the_card(cards, monkeypatch):
    calls = []
    monkeypatch.setattr(secretstore, "generators", lambda root, machine: [])
    monkeypatch.setattr(secrets, "cloud_issued", lambda ctx: set())
    monkeypatch.setattr(
        secretstore,
        "generate",
        lambda root, targets=None, regenerate=False, reference=None, skip=(): calls.append(
            (targets, set(skip))
        ),
    )
    monkeypatch.setattr(secretstore, "rekey", lambda root: None)
    monkeypatch.setattr(secrets.ship, "ship", lambda *a, **k: True)
    missing = ["demo-idm-card-alice/cert.pem", "demo-idm-pkinit-ca/ca.pem"]
    monkeypatch.setattr(secretstore, "status", lambda root, m: Summary(missing, [], []))
    with ui.scripted([True]):
        actions.find("secrets", "provision").run(cards, {})
    [(targets, skip)] = calls
    assert {g for _, g in targets} == {"demo-idm-pkinit-ca"}
    assert skip == {"demo-idm-card-alice"}


def test_provision_leaves_a_card_to_enrol(cards, monkeypatch):
    nodes = {n: dict(cards.index.nodes["node1"]) for n in ("node1", "node2", "node3")}
    cards.__dict__["index"] = dataclasses.replace(cards.index, nodes=nodes)
    calls = []
    monkeypatch.setattr(secretstore, "generators", lambda root, machine: [])
    monkeypatch.setattr(secrets, "cloud_issued", lambda ctx: set())
    monkeypatch.setattr(
        secretstore,
        "generate",
        lambda root, targets=None, regenerate=False, reference=None, skip=(): calls.append(
            targets
        ),
    )
    monkeypatch.setattr(secretstore, "rekey", lambda root: None)
    monkeypatch.setattr(secrets.ship, "ship", lambda *a, **k: True)
    statuses = {
        m: Summary(["demo-idm-card-alice/cert.pem"] if m == "node1" else [], [], [])
        for m in nodes
    }
    monkeypatch.setattr(secretstore, "status", lambda root, m: statuses[m])
    actions.find("secrets", "provision").run(cards, {})
    assert calls == []
    assert secrets.card_command(cards, "demo-idm-card-alice") == "demo-idm alice"
