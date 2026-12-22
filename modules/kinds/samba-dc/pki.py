"""The smart-card PKI of a sambaDc app (modules/kinds/samba-dc.nix), as its generators run it.

  ca    the card CA: <app>-pkinit-ca
  kdc   the KDC's certificate, from that CA: <app>-pkinit-kdc
  card  one user's card certificate, from the card's own key: <app>-card-<login>

Every key is RSA-4096. The CA signs a card certificate only for a key the YubiKey says it
made itself, on the card, in slot 9a, with a PIN to use it:

  * the attestation (`ykman piv keys attest 9a`) is signed by the card's attestation key
    (slot f9, exported with it), and that chains to Yubico's PIV attestation roots;
  * the attestation names the declared serial number;
  * its public key is the signing request's, and the request is signed by that key;
  * the PIN policy is not `never`.

A key that was imported onto the card, or that lives anywhere else, has no attestation,
and is refused. The card's PIN and touch are the card's to ask for, every time the key is
used: they are not in the certificate.

Run under the generator runner's sandbox: no network, $in and $prompts read-only, and
$out the one place it writes (tools/avc/avc/core/secretstore.py).
"""

from __future__ import annotations

import argparse
import datetime as dt
import subprocess
import sys
import tempfile
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

KEY_BITS = 4096

# Microsoft's UPN otherName, and the smart-card logon usage samba-nix requires.
UPN_OID = x509.ObjectIdentifier("1.3.6.1.4.1.311.20.2.3")
SMARTCARD_LOGON = x509.ObjectIdentifier("1.3.6.1.4.1.311.20.2.2")
# RFC 4556: the client and KDC usages, and the KDC's principal name.
PKINIT_CLIENT = x509.ObjectIdentifier("1.3.6.1.5.2.3.4")
PKINIT_KDC = x509.ObjectIdentifier("1.3.6.1.5.2.3.5")
PKINIT_SAN = x509.ObjectIdentifier("1.3.6.1.5.2.2")

# Yubico's PIV attestation extensions (developers.yubico.com, "PIV attestation").
YK_SERIAL = x509.ObjectIdentifier("1.3.6.1.4.1.41482.3.7")
YK_POLICY = x509.ObjectIdentifier("1.3.6.1.4.1.41482.3.8")
PIN_POLICY = {1: "never", 2: "once", 3: "always"}
TOUCH_POLICY = {1: "never", 2: "always", 3: "cached"}


class Refused(Exception):
    pass


# ── DER, for the two otherNames ─────────────────────────────────────────────


def _len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(raw)]) + raw


def _tlv(tag: int, content: bytes) -> bytes:
    return bytes([tag]) + _len(len(content)) + content


def _explicit(n: int, content: bytes) -> bytes:
    return _tlv(0xA0 | n, content)


def _general_string(s: str) -> bytes:
    return _tlv(0x1B, s.encode("ascii"))


def krb5_principal_name(realm: str, *names: str) -> bytes:
    """KRB5PrincipalName (RFC 4556, 3.2.2), name type NT-SRV-INST (2)."""
    name_type = _explicit(0, _tlv(0x02, b"\x02"))
    name_string = _explicit(1, _tlv(0x30, b"".join(_general_string(n) for n in names)))
    return _tlv(
        0x30,
        _explicit(0, _general_string(realm))
        + _explicit(1, _tlv(0x30, name_type + name_string)),
    )


def upn_value(upn: str) -> bytes:
    return _tlv(0x0C, upn.encode("utf-8"))


# ── reading ─────────────────────────────────────────────────────────────────


def _certs(path: Path) -> list[x509.Certificate]:
    try:
        return x509.load_pem_x509_certificates(path.read_bytes())
    except ValueError as e:
        raise Refused(f"{path.name}: not PEM certificates ({e})") from e


def _der_int_or_raw(raw: bytes) -> int:
    # The serial is a DER INTEGER; older keys wrote the bare bytes.
    if len(raw) >= 2 and raw[0] == 0x02 and raw[1] == len(raw) - 2:
        return int.from_bytes(raw[2:], "big", signed=True)
    return int.from_bytes(raw, "big")


def _ext(cert: x509.Certificate, oid: x509.ObjectIdentifier) -> bytes | None:
    try:
        value = cert.extensions.get_extension_for_oid(oid).value
    except x509.ExtensionNotFound:
        return None
    return value.value if isinstance(value, x509.UnrecognizedExtension) else None


def _spki(key) -> bytes:
    return key.public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )


def check_attestation(
    request: x509.CertificateSigningRequest,
    attestation: list[x509.Certificate],
    serial: int,
    roots: Path,
    intermediates: Path,
) -> str:
    """Refuse unless the attestation proves the request's key was made on card `serial`, in
    slot 9a, with a PIN. Returns what it found, for the operator."""
    leaves = [
        c
        for c in attestation
        if c.subject.rfc4514_string().startswith("CN=YubiKey PIV Attestation")
    ]
    if len(leaves) != 1:
        raise Refused(
            "the attestation must hold one `YubiKey PIV Attestation` certificate (`ykman piv keys attest 9a`)"
        )
    leaf = leaves[0]
    if leaf.subject.rfc4514_string() != "CN=YubiKey PIV Attestation 9a":
        raise Refused(
            f"the attestation is for another slot ({leaf.subject.rfc4514_string()}): the card key goes in 9a"
        )
    issuers = [c for c in attestation if c is not leaf and c.subject == leaf.issuer]
    if len(issuers) != 1:
        raise Refused(
            "the attestation must hold the card's attestation certificate, slot f9 (`ykman piv certificates export f9`)"
        )
    f9 = issuers[0]
    try:
        leaf.verify_directly_issued_by(f9)
    except (
        ValueError,
        TypeError,
        Exception,
    ) as e:  # InvalidSignature has no common base
        raise Refused(
            f"the attestation is not signed by the card's attestation key: {e!r}"
        ) from e

    with tempfile.TemporaryDirectory() as t:
        p = Path(t) / "f9.pem"
        p.write_bytes(f9.public_bytes(serialization.Encoding.PEM))
        r = subprocess.run(
            [
                "openssl",
                "verify",
                "-no-CApath",
                "-no-CAfile",
                "-CAfile",
                str(roots),
                "-untrusted",
                str(intermediates),
                str(p),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
    if r.returncode != 0:
        raise Refused(
            f"the card's attestation certificate does not chain to Yubico's PIV roots: {(r.stderr or r.stdout).strip()}"
        )

    raw = _ext(leaf, YK_SERIAL)
    if raw is None:
        raise Refused("the attestation names no serial number")
    found = _der_int_or_raw(raw)
    if found != serial:
        raise Refused(
            f"the attestation is from YubiKey {found}, and this user's card is declared as {serial}"
        )

    policy = _ext(leaf, YK_POLICY)
    if policy is None or len(policy) < 2:
        raise Refused("the attestation names no PIN and touch policy")
    pin, touch = (
        PIN_POLICY.get(policy[0], str(policy[0])),
        TOUCH_POLICY.get(policy[1], str(policy[1])),
    )
    if pin == "never":
        raise Refused(
            "the key's PIN policy is `never`: anyone holding the card could use it. Generate it with --pin-policy ONCE"
        )

    if _spki(leaf.public_key()) != _spki(request.public_key()):
        raise Refused(
            "the signing request is for another key than the one the card attested"
        )
    if not request.is_signature_valid:
        raise Refused("the signing request's signature does not verify")
    key = request.public_key()
    if not isinstance(key, rsa.RSAPublicKey) or key.key_size != KEY_BITS:
        raise Refused(
            f"the card key must be RSA-{KEY_BITS} (`ykman piv keys generate -a RSA4096 9a`)"
        )
    return f"YubiKey {serial}, slot 9a, RSA-{KEY_BITS}, PIN {pin}, touch {touch}"


# ── writing ─────────────────────────────────────────────────────────────────


def _new_key() -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(public_exponent=65537, key_size=KEY_BITS)


def _write_key(path: Path, key: rsa.RSAPrivateKey) -> None:
    path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        )
    )
    path.chmod(0o600)


def _pem(cert: x509.Certificate) -> bytes:
    return cert.public_bytes(serialization.Encoding.PEM)


def _builder(
    subject: x509.Name, issuer: x509.Name, key, days: int, now: dt.datetime
) -> x509.CertificateBuilder:
    return (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key)
        .serial_number(x509.random_serial_number())
        # An hour back: a clock behind this one still sees it as valid.
        .not_valid_before(now - dt.timedelta(hours=1))
        .not_valid_after(now + dt.timedelta(days=days))
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key), critical=False)
    )


def ca_name(realm: str) -> x509.Name:
    return x509.Name(
        [
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, realm),
            x509.NameAttribute(NameOID.COMMON_NAME, f"{realm} smart-card CA"),
        ]
    )


def make_ca(out: Path, realm: str, days: int, now: dt.datetime) -> None:
    """The card CA: it signs the KDC's certificate and every card's."""
    key = _new_key()
    name = ca_name(realm)
    ca = (
        _builder(name, name, key.public_key(), days, now)
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.KeyUsage(False, False, False, False, False, True, True, False, False),
            critical=True,
        )
        .sign(key, hashes.SHA256())
    )
    _write_key(out / "ca-key.pem", key)
    (out / "ca.pem").write_bytes(_pem(ca))


def make_kdc(
    out: Path,
    ca_cert: Path,
    ca_key: Path,
    realm: str,
    fqdn: str,
    days: int,
    now: dt.datetime,
) -> None:
    """The KDC's certificate: the KPKdc usage and the id-pkinit-san name krbtgt/REALM@REALM,
    which Heimdal clients both require."""
    ca = x509.load_pem_x509_certificate(ca_cert.read_bytes())
    signer = serialization.load_pem_private_key(ca_key.read_bytes(), password=None)
    assert isinstance(signer, rsa.RSAPrivateKey)
    key = _new_key()
    kdc = (
        _builder(
            x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, fqdn)]),
            ca.subject,
            key.public_key(),
            days,
            now,
        )
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(True, False, True, False, False, False, False, False, False),
            critical=True,
        )
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH, PKINIT_KDC]),
            critical=False,
        )
        .add_extension(
            x509.SubjectAlternativeName(
                [
                    x509.DNSName(fqdn),
                    x509.OtherName(
                        PKINIT_SAN, krb5_principal_name(realm, "krbtgt", realm)
                    ),
                ]
            ),
            critical=False,
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(signer.public_key()),
            critical=False,
        )
        .sign(signer, hashes.SHA256())
    )
    _write_key(out / "kdc-key.pem", key)
    (out / "kdc-cert.pem").write_bytes(_pem(kdc) + _pem(ca))


def sign_card(
    out: Path,
    ca_cert: Path,
    ca_key: Path,
    request: Path,
    attestation: Path,
    serial: int,
    login: str,
    upn: str,
    days: int,
    roots: Path,
    intermediates: Path,
    now: dt.datetime,
) -> str:
    try:
        csr = x509.load_pem_x509_csr(request.read_bytes())
    except ValueError as e:
        raise Refused(
            f"the signing request is not PEM ({e}): `ykman piv certificates request 9a`"
        ) from e
    found = check_attestation(csr, _certs(attestation), serial, roots, intermediates)
    ca = x509.load_pem_x509_certificate(ca_cert.read_bytes())
    key = serialization.load_pem_private_key(ca_key.read_bytes(), password=None)
    assert isinstance(key, rsa.RSAPrivateKey)
    # Nothing from the request but its key: the CA writes the name and every usage.
    cert = (
        _builder(
            x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, login)]),
            ca.subject,
            csr.public_key(),
            days,
            now,
        )
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(True, False, False, False, False, False, False, False, False),
            critical=True,
        )
        .add_extension(
            x509.ExtendedKeyUsage(
                [ExtendedKeyUsageOID.CLIENT_AUTH, SMARTCARD_LOGON, PKINIT_CLIENT]
            ),
            critical=False,
        )
        .add_extension(
            x509.SubjectAlternativeName([x509.OtherName(UPN_OID, upn_value(upn))]),
            critical=False,
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(key.public_key()),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    # Checked once more with the CA's own key, as the KDC will.
    key.public_key().verify(
        cert.signature, cert.tbs_certificate_bytes, padding.PKCS1v15(), hashes.SHA256()
    )
    (out / "cert.pem").write_bytes(_pem(cert))
    return found


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="samba-dc-pki")
    sub = p.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("ca", help="the card CA")
    c.add_argument("--out", type=Path, required=True)
    c.add_argument("--realm", required=True)
    c.add_argument("--days", type=int, required=True)
    k = sub.add_parser("kdc", help="the KDC's certificate")
    k.add_argument("--out", type=Path, required=True)
    k.add_argument("--ca-cert", type=Path, required=True)
    k.add_argument("--ca-key", type=Path, required=True)
    k.add_argument("--realm", required=True)
    k.add_argument("--fqdn", required=True)
    k.add_argument("--days", type=int, required=True)
    s = sub.add_parser("card", help="one card's certificate, from its attested key")
    s.add_argument("--out", type=Path, required=True)
    s.add_argument("--ca-cert", type=Path, required=True)
    s.add_argument("--ca-key", type=Path, required=True)
    s.add_argument("--request", type=Path, required=True)
    s.add_argument("--attestation", type=Path, required=True)
    s.add_argument("--serial", type=int, required=True)
    s.add_argument("--login", required=True)
    s.add_argument("--upn", required=True)
    s.add_argument("--days", type=int, required=True)
    s.add_argument("--roots", type=Path, required=True)
    s.add_argument("--intermediates", type=Path, required=True)
    a = p.parse_args(argv)
    now = dt.datetime.now(dt.UTC)
    try:
        if a.cmd == "ca":
            make_ca(a.out, a.realm, a.days, now)
        elif a.cmd == "kdc":
            make_kdc(a.out, a.ca_cert, a.ca_key, a.realm, a.fqdn, a.days, now)
        else:
            found = sign_card(
                a.out,
                a.ca_cert,
                a.ca_key,
                a.request,
                a.attestation,
                a.serial,
                a.login,
                a.upn,
                a.days,
                a.roots,
                a.intermediates,
                now,
            )
            print(f"{a.upn}: {found}", file=sys.stderr)
    except Refused as e:
        print(f"refused: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
