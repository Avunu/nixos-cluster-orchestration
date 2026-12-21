"""`avc secrets pq`: which committed files and recipients are not post-quantum.

The files are real: age encrypts them, to a classical X25519 key and to a native
post-quantum one (`age-keygen -pq`), and the agenix fixture's node and its rekeyed files
are read as committed. Where age-inspect is on the PATH, the verdict is held to its own.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

from avc import actions, ui
from avc.core import pq
from avc.errors import AvcError
from avc.flows import secrets as _registers_the_actions  # noqa: F401

FIXTURE = os.environ.get("AVC_AGENIX_FIXTURE")


def keygen(path: Path, *flags: str) -> str:
    subprocess.run(["age-keygen", *flags, "-o", str(path)], check=True, capture_output=True)
    return subprocess.run(["age-keygen", "-y", str(path)], check=True, capture_output=True, text=True).stdout.strip()


def encrypt(recipient: str, *flags: str) -> bytes:
    return subprocess.run(["age", "-e", *flags, "-r", recipient], input=b"value", check=True, capture_output=True).stdout


@pytest.fixture
def keys(tmp_path):
    return {
        # Classical on purpose: age 1.4's age-keygen makes post-quantum keys by default.
        "classic": keygen(tmp_path / "classic.txt", "-pq=false"),
        "pq": keygen(tmp_path / "pq.txt", "-pq"),
    }


def inspect(data: bytes, tmp_path: Path) -> str | None:
    if shutil.which("age-inspect") is None:
        return None
    f = tmp_path / "inspect.age"
    f.write_bytes(data)
    return json.loads(subprocess.run(["age-inspect", "--json", str(f)], check=True, capture_output=True).stdout)["postquantum"]


def test_a_classical_file_is_not_post_quantum(keys, tmp_path):
    data = encrypt(keys["classic"])
    assert pq.stanza_types(data) == ["X25519"]
    assert pq.postquantum(pq.stanza_types(data)) == "no"
    assert inspect(data, tmp_path) in (None, "no")


@pytest.mark.parametrize("armor", [False, True])
def test_a_native_post_quantum_file_is(keys, tmp_path, armor):
    assert keys["pq"].startswith("age1pq1")
    data = encrypt(keys["pq"], *(["-a"] if armor else []))
    assert pq.stanza_types(data) == ["mlkem768x25519"]
    assert pq.postquantum(pq.stanza_types(data)) == "yes"
    assert inspect(data, tmp_path) in (None, "yes")


@pytest.mark.skipif(not FIXTURE, reason="AVC_AGENIX_FIXTURE is set by the package's build")
def test_a_sealed_node_and_what_is_rekeyed_to_it_are_post_quantum(tmp_path):
    fixture = Path(FIXTURE)
    recipient = (fixture / "secrets/recipients/node1.pub").read_text().strip()
    assert pq.recipient_postquantum(recipient) == "yes"
    # What Go age writes for it, as `agenix rekey` and avc's runner now do.
    assert pq.stanza_types(encrypt(recipient)) == ["mlkem768x25519"]
    # What was committed, grease and all.
    rekeyed = list((fixture / "secrets/rekeyed/node1").rglob("*.age"))
    assert rekeyed
    for f in rekeyed:
        assert pq.stanza_types(f.read_bytes()) == ["mlkem768x25519"], f


def test_grease_is_not_a_recipient():
    header = b"age-encryption.org/v1\n-> mlkem768x25519 abc\nAAAA\n-> a.b-grease x\nBBBB\n--- mac\n"
    assert pq.stanza_types(header) == ["mlkem768x25519"]
    assert pq.postquantum(pq.stanza_types(header)) == "yes"


def test_a_mixed_or_unknown_header():
    assert pq.postquantum(["mlkem768x25519", "X25519"]) == "no"
    assert pq.postquantum(["mlkem768p256tag", "piv-p256"]) == "no"
    assert pq.postquantum(["mlkem768p256tag"]) == "yes"
    # A plugin's stanza this does not know: not called safe.
    assert pq.postquantum(["tpm-ecc"]) == "unknown"
    assert pq.postquantum([]) == "unknown"


@pytest.mark.parametrize(
    ("recipient", "verdict"),
    [
        ("age1pq1abc", "yes"),
        ("age1tagpq1abc", "yes"),
        ("age1tag1abc", "no"),
        ("age1yubikey1abc", "no"),
        ("age1cge292383r7k8sn4tmy20dr37rhd5gqlxuwrhsx9t5pkx2xrap6q4jpflz", "no"),
        ("ssh-ed25519 AAAA", "no"),
        ("age1tpm1abc", "unknown"),
        ("identity:secrets/master/yubikey-1.pub", "unknown"),
    ],
)
def test_recipients(recipient, verdict):
    assert pq.recipient_postquantum(recipient) == verdict


def site(root: Path, keys: dict, pq_everywhere: bool) -> None:
    master = keys["pq"] if pq_everywhere else keys["classic"]
    for rel in ("secrets/shared/canary/value.age", "secrets/rekeyed/node1/abc-shared/canary/value.age"):
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_bytes(encrypt(master))
    (root / "secrets/recipients").mkdir(parents=True, exist_ok=True)
    (root / "secrets/recipients/node1.pub").write_text(master + "\n")
    (root / "secrets/.master-recipients").write_text(master + "\n")
    (root / "secrets/shared/canary/public").write_text("not an age file\n")


def test_the_audit_names_every_classical_file_and_recipient(ctx, keys):
    site(ctx.root, keys, pq_everywhere=False)
    findings = pq.audit(ctx.root)
    assert sorted((f.path, f.kind, f.postquantum) for f in findings) == [
        ("secrets/.master-recipients", "recipient", "no"),
        ("secrets/recipients/node1.pub", "recipient", "no"),
        ("secrets/rekeyed/node1/abc-shared/canary/value.age", "file", "no"),
        ("secrets/shared/canary/value.age", "file", "no"),
    ]
    # Report only by default: a site that is not post-quantum yet still works.
    actions.find("secrets", "pq").run(ctx, {})
    with pytest.raises(AvcError, match="0 of 2 age file\\(s\\) and 0 of 2 recipient\\(s\\) are post-quantum"):
        actions.find("secrets", "pq").run(ctx, {"strict": True})


def test_strict_passes_a_post_quantum_site(ctx, keys):
    site(ctx.root, keys, pq_everywhere=True)
    assert all(f.ok for f in pq.audit(ctx.root))
    actions.find("secrets", "pq").run(ctx, {"strict": True})


def test_one_classical_file_fails_strict(ctx, keys):
    site(ctx.root, keys, pq_everywhere=True)
    (ctx.root / "secrets/shared/canary/value.age").write_bytes(encrypt(keys["classic"]))
    with pytest.raises(AvcError, match="1 of 2 age file"):
        actions.find("secrets", "pq").run(ctx, {"strict": True})


def test_an_unreadable_file_is_not_called_safe(ctx):
    (ctx.root / "secrets/shared/x").mkdir(parents=True)
    (ctx.root / "secrets/shared/x/y.age").write_bytes(b"not age\n")
    [f] = pq.audit(ctx.root)
    assert f.postquantum == "unknown" and not f.ok
    with ui.scripted([]):
        actions.find("secrets", "pq").run(ctx, {})
