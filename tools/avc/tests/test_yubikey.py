"""Which operator YubiKey decrypts (avc/core/yubikey.py): chosen once per run, from the
keys age-plugin-yubikey says are plugged in. The plugin's listing and age are stood in
for: no test touches a YubiKey."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest
from avc import ui
from avc.core import secretstore, yubikey
from avc.core.secretstore import Store
from avc.errors import AvcError

HRP = "age-plugin-yubikey-"


def stub(serial: int, slot: int = 0x82) -> str:
    """An identity stub as age-plugin-yubikey encodes one: serial (LE), slot, a tag."""
    data = serial.to_bytes(4, "little") + bytes([slot]) + b"\x01" + bytes(32)
    acc = bits = 0
    values = []
    for b in data:
        acc = acc << 8 | b
        bits += 8
        while bits >= 5:
            bits -= 5
            values.append(acc >> bits & 31)
    if bits:
        values.append(acc << (5 - bits) & 31)
    expanded = [ord(c) >> 5 for c in HRP] + [0] + [ord(c) & 31 for c in HRP]
    pm = yubikey._bech32_polymod(expanded + values + [0] * 6) ^ 1
    values += [(pm >> 5 * (5 - i)) & 31 for i in range(6)]
    return (HRP + "1" + "".join(yubikey._CHARSET[v] for v in values)).upper()


def identity_file(serial: int, recipient: str, slot: int = 1) -> str:
    return (
        f"#       Serial: {serial}, Slot: {slot}\n"
        "#         Name: age identity 00000000\n"
        "#      Created: Thu, 1 Jan 2026 00:00:00 +0000\n"
        "#   PIN policy: Once   (A PIN is required once per session, if set)\n"
        "# Touch policy: Always (A physical touch is required for every decryption)\n"
        f"#    Recipient: {recipient}\n"
        f"{stub(serial)}\n"
    )


def listing(*slots: tuple[int, str]) -> str:
    """What `age-plugin-yubikey --list-all` prints for these (serial, recipient)."""
    out = ""
    for serial, recipient in slots:
        out += (
            f"#       Serial: {serial}, Slot: 1\n#         Name: age identity 00000000\n"
            "#      Created: Thu, 1 Jan 2026 00:00:00 +0000\n#   PIN policy: Once\n# Touch policy: Always\n"
            f"{recipient}\n\n"
        )
    return out + "\n"


class Site:
    """Three operators' YubiKeys (serials 1001, 1002, 1003) as master identities, and
    a plain age key when asked for, with age stood in for."""

    def __init__(self, root: Path, monkeypatch, plain: bool = False) -> None:
        self.root = root
        master = root / "secrets" / "master"
        master.mkdir(parents=True)
        self.keys = {}
        identities = []
        for serial in (1001, 1002, 1003):
            f = master / f"yubikey-{serial}.pub"
            recipient = f"age1tagpq1operator{serial}"
            f.write_text(identity_file(serial, recipient))
            self.keys[serial] = str(f)
            identities.append({"identity": f"secrets/master/yubikey-{serial}.pub", "pubkey": recipient})
        self.plain = None
        if plain:
            self.plain = str(master / "plain.txt")
            Path(self.plain).write_text("AGE-SECRET-KEY-1PLAINTESTKEYNOTREAL\n")
            identities.append({"identity": self.plain, "pubkey": "age1plain"})
        self.export = {"node1": {"masterIdentities": identities, "extraRecipients": [], "generators": {}}}
        self.files = []
        for n in range(3):
            f = root / "secrets" / "shared" / f"s{n}.age"
            f.parent.mkdir(parents=True, exist_ok=True)
            f.write_bytes(b"ciphertext")
            self.files.append(f)
        self.ages: list[list[str]] = []
        self.lists = 0
        self.plugged: list[int] = []

        def age(_store, args, data, what):
            self.ages.append([args[i + 1] for i, a in enumerate(args) if a == "-i"])
            return b"plain"

        def connected():
            self.lists += 1
            return yubikey.parse_listing(listing(*[(s, f"age1tagpq1operator{s}") for s in self.plugged]))

        monkeypatch.setattr(Store, "_age", age)
        monkeypatch.setattr(yubikey, "connected", connected)

    def store(self) -> Store:
        return Store(self.root, self.export)

    def decrypt_all(self, store: Store | None = None) -> None:
        store = store or self.store()
        for f in self.files:
            store.decrypt(f)


@pytest.fixture
def site(tmp_path, monkeypatch) -> Site:
    return Site(tmp_path, monkeypatch)


# ── reading what the plugin wrote ─────────────────────────────────────────────


def test_a_stub_names_its_serial():
    assert yubikey.stub_serial(stub(16021234)) == 16021234
    assert yubikey.stub_serial(stub(7)) == 7
    # A stub with a broken checksum, or something else, names none.
    broken = stub(7)
    assert yubikey.stub_serial(broken[:-1] + ("Q" if broken[-1] != "Q" else "P")) is None
    assert yubikey.stub_serial("AGE-SECRET-KEY-1QQQQ") is None


def test_an_identity_file_is_a_yubikeys_by_its_stub_and_its_serial_falls_back_to_the_comment():
    k = yubikey.read_key("/k", identity_file(42, "age1tagpq1x"), "age1tagpq1x")
    assert k == yubikey.Key("/k", 42, "age1tagpq1x")
    # A stub that does not decode: the comment the plugin wrote above it says the serial.
    k = yubikey.read_key("/k", "#       Serial: 9, Slot: 1\nAGE-PLUGIN-YUBIKEY-1EXAMPLE\n", None)
    assert k is not None and k.serial == 9
    assert yubikey.read_key("/k", "AGE-SECRET-KEY-1QQQQ\n", None) is None


def test_the_listing_is_read_slot_by_slot():
    out = listing((1001, "age1tagpq1a"), (1002, "age1tagpq1b"))
    out += "#       Serial: 1003, Slot: 2\n# Legacy recipient: age1yubikey1old\nage1tagpq1c\n"
    assert yubikey.parse_listing(out) == [
        yubikey.Connected(1001, ("age1tagpq1a",)),
        yubikey.Connected(1002, ("age1tagpq1b",)),
        yubikey.Connected(1003, ("age1yubikey1old", "age1tagpq1c")),
    ]
    assert yubikey.parse_listing("") == []


# ── one choice per run ───────────────────────────────────────────────────────


def test_one_plugged_in_is_used_alone_and_nothing_is_asked(site):
    site.plugged = [1002]
    with ui.scripted([]):
        site.decrypt_all()
    assert site.ages == [[site.keys[1002]]] * 3
    assert site.lists == 1


def test_several_plugged_in_are_asked_about_once_for_the_run(site):
    site.plugged = [1001, 1003]
    with ui.scripted(["1003"]):
        site.decrypt_all()
        # The menu drops its stores between actions: the choice is the process's.
        secretstore.forget()
        site.decrypt_all()
    assert site.ages == [[site.keys[1003]]] * 6
    assert site.lists == 1


def test_several_plugged_in_with_no_terminal_are_all_used(site, monkeypatch):
    site.plugged = [1001, 1003]
    monkeypatch.setattr(ui, "can_ask", lambda: False)
    site.decrypt_all()
    assert site.ages == [[site.keys[1001], site.keys[1003]]] * 3


def test_none_plugged_in_stops_and_names_the_keys_and_is_asked_again_next_time(site):
    with pytest.raises(AvcError, match="none of the operators' YubiKeys is plugged in") as e:
        site.decrypt_all()
    for serial in (1001, 1002, 1003):
        assert f"YubiKey {serial}" in str(e.value)
    assert yubikey.SERIAL_ENV in str(e.value)
    assert site.ages == []
    # Plugged in now: the same process tries again.
    site.plugged = [1001]
    site.decrypt_all()
    assert site.ages == [[site.keys[1001]]] * 3
    assert site.lists == 2


def test_none_plugged_in_decrypts_with_an_identity_that_needs_none(tmp_path, monkeypatch):
    site = Site(tmp_path, monkeypatch, plain=True)
    site.decrypt_all()
    assert site.ages == [[site.plain]] * 3
    assert site.lists == 1
    yubikey.reset()
    site.ages.clear()
    site.plain = None
    site.export["node1"]["masterIdentities"].pop()
    offline = str(tmp_path / "offline.txt")
    monkeypatch.setenv(secretstore.IDENTITY_ENV, offline)
    site.decrypt_all()
    assert site.ages == [[offline]] * 3


def test_a_plain_age_key_is_kept_beside_the_yubikey_chosen(tmp_path, monkeypatch):
    site = Site(tmp_path, monkeypatch, plain=True)
    site.plugged = [1003]
    site.decrypt_all()
    assert site.ages == [[site.keys[1003], site.plain]] * 3


def test_the_serial_given_is_used_and_the_plugin_is_not_asked(site, monkeypatch):
    monkeypatch.setenv(yubikey.SERIAL_ENV, "1002")
    site.plugged = [1001, 1002]
    with ui.scripted([]):
        site.decrypt_all()
    assert site.ages == [[site.keys[1002]]] * 3
    assert site.lists == 0


def test_a_serial_given_that_no_master_identity_is_on_is_refused(site, monkeypatch):
    monkeypatch.setenv(yubikey.SERIAL_ENV, "999")
    with pytest.raises(AvcError, match="names no YubiKey"):
        site.decrypt_all()
    monkeypatch.setenv(yubikey.SERIAL_ENV, "abc")
    with pytest.raises(AvcError, match="not a YubiKey serial"):
        site.decrypt_all()


def test_when_the_plugin_cannot_tell_every_identity_is_tried_as_before(site, monkeypatch):
    monkeypatch.setattr(yubikey, "connected", lambda: None)
    site.decrypt_all()
    assert site.ages == [[site.keys[1001], site.keys[1002], site.keys[1003]]] * 3


def test_a_site_with_no_yubikey_asks_the_plugin_nothing(tmp_path, monkeypatch):
    """A plain age key, decrypted by real age: nothing about it changes."""
    key = tmp_path / "master.txt"
    subprocess.run(["age-keygen", "-o", str(key)], check=True, capture_output=True)
    pub = subprocess.run(["age-keygen", "-y", str(key)], check=True, capture_output=True, text=True).stdout.strip()
    f = tmp_path / "s.age"
    f.write_bytes(subprocess.run(["age", "-e", "-r", pub], input=b"value", check=True, capture_output=True).stdout)
    monkeypatch.setattr(yubikey, "connected", lambda: pytest.fail("the plugin was asked"))
    store = Store(tmp_path, {"node1": {"masterIdentities": [{"identity": str(key), "pubkey": pub}], "extraRecipients": [], "generators": {}}})
    assert store.decrypt(f) == b"value"


# ── agenix rekey ─────────────────────────────────────────────────────────────


def test_agenix_rekey_is_given_the_chosen_key_alone(site, monkeypatch):
    site.plugged = [1001, 1002]
    with ui.scripted(["1002"]):
        site.decrypt_all()
    assert site.store().rekey_env() == {secretstore.PRIMARY_ENV: "age1tagpq1operator1002", secretstore.PRIMARY_ONLY_ENV: "true"}
    # The operator's own primary is theirs.
    monkeypatch.setenv(secretstore.PRIMARY_ENV, "age1tagpq1operator1001")
    assert site.store().rekey_env() == {}


def test_agenix_rekey_before_any_decryption_neither_asks_nor_stops(site, monkeypatch):
    monkeypatch.setattr(ui, "can_ask", lambda: True)
    with ui.scripted([]):
        assert site.store().rekey_env() == {}  # none plugged in: agenix-rekey's own way
        site.plugged = [1001, 1002]
        assert site.store().rekey_env() == {}  # several, and nobody has chosen yet
        site.plugged = [1003]
        assert site.store().rekey_env() == {secretstore.PRIMARY_ENV: "age1tagpq1operator1003", secretstore.PRIMARY_ONLY_ENV: "true"}


def test_agenix_rekey_runs_with_that_environment(tmp_path, monkeypatch):
    seen = {}

    def run(argv, cwd=None, env=None):
        seen.update(argv=argv, env=env)
        return subprocess.CompletedProcess(argv, 0)

    monkeypatch.setattr(secretstore.shutil, "which", lambda name: "/bin/agenix")
    monkeypatch.setattr(secretstore.subprocess, "run", run)
    secretstore.agenix_rekey(tmp_path, {secretstore.PRIMARY_ENV: "age1x", secretstore.PRIMARY_ONLY_ENV: "true"})
    assert seen["argv"] == ["agenix", "rekey", "-a"]
    assert seen["env"][secretstore.PRIMARY_ENV] == "age1x" and seen["env"][secretstore.PRIMARY_ONLY_ENV] == "true"
    assert seen["env"].get("PATH") == os.environ.get("PATH")
