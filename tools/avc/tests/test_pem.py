"""avc.core.pem: a GitHub App key held to what the cluster-ci Worker can read."""

from __future__ import annotations

from avc.core import pem

BODY = "MIIBOgIBAAJBAKj34GkxFhD90vcNLYLInFEX6Ppy1tPf9Cnzj4p4WGeKLs1Pt8Qu"


def key(*body: str, end: str = "-----END RSA PRIVATE KEY-----") -> str:
    return "\n".join(["-----BEGIN RSA PRIVATE KEY-----", *body, end]) + "\n"


def test_a_key_as_github_hands_it_out_is_clean():
    assert pem.problem(key(BODY, BODY[:22] + "==")) is None
    assert pem.problem(key(BODY).replace("\n", "\r\n")) is None  # saved on Windows
    assert pem.problem("-----BEGIN PRIVATE KEY-----\n" + BODY + "\n-----END PRIVATE KEY-----") is None


def test_a_stray_control_character_is_named_with_its_line_and_none_of_the_key():
    # What a terminal typed into a real paste: Ctrl-S, which the Worker's atob refuses
    # and Python's cryptography skips over.
    why = pem.problem(key(BODY, BODY[:20] + "\x13" + BODY[20:]))
    assert why == "line 3 has the control character 0x13 (Ctrl-S)"
    assert pem.problem(key(BODY + '"')) == "line 2 has a character that is not base64 (U+0022)"


def test_a_key_cut_short_or_with_something_after_it_is_refused():
    assert "does not end" in pem.problem(key(BODY, end="")) or ""
    assert "does not end" in (pem.problem(key(BODY) + "and then some\n") or "")
    assert "does not start" in (pem.problem("ssh-ed25519 AAAA") or "")
    assert "no key between" in (pem.problem(key()) or "")
    # What a paste that lost a character leaves: the Worker's atob refuses it too.
    assert "63 characters" in (pem.problem(key(BODY[1:])) or "")
