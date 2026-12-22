"""A stand-in for a YubiKey's PIV attestation, for the tests of the sambaDc card PKI
(modules/kinds/samba-dc/pki.py). It writes, into DIR:

  roots.pem          a self-signed "attestation root", in place of Yubico's
  intermediates.pem  an intermediate under it, as Yubico's 5.7.4+ chain has
  card.key           the "card's" RSA key (a card never lets it out: here it is a file)
  request.pem        a signing request from that key, as `ykman piv certificates request 9a`
  attestation.pem    the slot 9a attestation and the f9 certificate under the intermediate,
                     as `ykman piv keys attest 9a` and `ykman piv certificates export f9`

  fake-yubikey.py DIR --serial N [--pin-policy 1|2|3] [--slot 9a] [--bits 4096] [--other-key]

`--other-key` attests one key and signs the request with another: what the CA must refuse.
"""

from __future__ import annotations

import argparse
import datetime as dt
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

YK_SERIAL = x509.ObjectIdentifier("1.3.6.1.4.1.41482.3.7")
YK_POLICY = x509.ObjectIdentifier("1.3.6.1.4.1.41482.3.8")


def name(cn: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def cert(subject, issuer, key, sign_key, ca: bool, extra=()):
    now = dt.datetime.now(dt.UTC)
    b = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key)
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(days=1))
        .not_valid_after(now + dt.timedelta(days=3650))
    )
    if ca:
        b = b.add_extension(
            x509.BasicConstraints(ca=True, path_length=None), critical=True
        )
        b = b.add_extension(
            x509.KeyUsage(False, False, False, False, False, True, True, False, False),
            critical=True,
        )
    for oid, value in extra:
        b = b.add_extension(x509.UnrecognizedExtension(oid, value), critical=False)
    return b.sign(sign_key, hashes.SHA256())


def pem(*certs) -> bytes:
    return b"".join(c.public_bytes(serialization.Encoding.PEM) for c in certs)


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("dir", type=Path)
    p.add_argument("--serial", type=int, required=True)
    p.add_argument("--pin-policy", type=int, default=2)
    p.add_argument("--slot", default="9a")
    p.add_argument("--bits", type=int, default=4096)
    p.add_argument("--other-key", action="store_true")
    a = p.parse_args()
    a.dir.mkdir(parents=True, exist_ok=True)

    def k(bits=2048):
        return rsa.generate_private_key(public_exponent=65537, key_size=bits)

    root_key, mid_key, f9_key = k(), k(), k()
    root = cert(
        name("Test Attestation Root"),
        name("Test Attestation Root"),
        root_key.public_key(),
        root_key,
        True,
    )
    mid = cert(
        name("Test PIV Attestation"), root.subject, mid_key.public_key(), root_key, True
    )
    f9 = cert(
        name("Yubico PIV Attestation"), mid.subject, f9_key.public_key(), mid_key, True
    )

    card_key = k(a.bits)
    serial_der = b"\x02" + bytes([4]) + a.serial.to_bytes(4, "big")
    attested = (k(a.bits) if a.other_key else card_key).public_key()
    leaf = cert(
        name(f"YubiKey PIV Attestation {a.slot}"),
        f9.subject,
        attested,
        f9_key,
        False,
        [(YK_SERIAL, serial_der), (YK_POLICY, bytes([a.pin_policy, 3]))],
    )
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(name("yubikey"))
        .sign(card_key, hashes.SHA256())
    )
    (a.dir / "roots.pem").write_bytes(pem(root))
    (a.dir / "intermediates.pem").write_bytes(pem(mid))
    (a.dir / "card.key").write_bytes(
        card_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        )
    )
    (a.dir / "card.key").chmod(0o600)
    (a.dir / "request.pem").write_bytes(csr.public_bytes(serialization.Encoding.PEM))
    (a.dir / "attestation.pem").write_bytes(pem(leaf, f9))


if __name__ == "__main__":
    main()
