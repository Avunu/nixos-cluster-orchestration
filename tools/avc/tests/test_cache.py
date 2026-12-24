"""`avc cache`: what it writes into an app's JSON and what it prints for a flake."""

import pytest
from avc.errors import AvcError
from avc.flows.cache import (
    add_cache,
    cache_url,
    generators,
    is_public,
    nix_config,
    push_rule,
    remove_cache,
)


def test_a_rule_names_repositories_or_an_owner_and_not_both() -> None:
    assert push_rule(["acme/shop"], None, False) == {"repositories": ["acme/shop"]}
    assert push_rule([], 42, True) == {"ownerId": 42, "events": ["push", "schedule"]}
    with pytest.raises(AvcError):
        push_rule([], None, False)
    with pytest.raises(AvcError):
        push_rule(["acme/shop"], 42, False)
    with pytest.raises(AvcError):
        push_rule(["not-a-repository"], None, False)


def test_a_cache_is_added_to_and_removed_from_the_json() -> None:
    data = {"tunnel": {"id": "t"}}
    add_cache(data, "acme", {"ownerId": 7})
    assert data == {"tunnel": {"id": "t"}, "niks3": {"caches": {"acme": {"push": {"ownerId": 7}}}}}
    with pytest.raises(AvcError):
        add_cache(data, "acme", {"ownerId": 7})
    assert remove_cache(data, "acme")
    assert not remove_cache(data, "acme")
    assert data["niks3"]["caches"] == {}


def test_a_public_cache_says_so_and_a_private_one_does_not() -> None:
    data = add_cache({}, "layer", {"ownerId": 7}, public=True)
    add_cache(data, "acme", {"ownerId": 7})
    assert data["niks3"]["caches"]["layer"] == {"push": {"ownerId": 7}, "public": True}
    assert "public" not in data["niks3"]["caches"]["acme"]
    assert is_public(data["niks3"], "layer")
    assert not is_public(data["niks3"], "acme")


def test_the_flake_snippet_lists_each_cache_with_its_key_in_order() -> None:
    url = cache_url("cache.example.com", "0123456789abcdef0123456789abcdef\n")
    assert url == "https://cache.example.com/0123456789abcdef0123456789abcdef"
    text = nix_config([(url, "acme-1:AAA=\n"), ("https://cache.example.com/ff", "odoo-nix-1:BBB=")])
    assert text.index(url) < text.index("https://cache.example.com/ff")
    assert 'extra-trusted-public-keys = [ "acme-1:AAA=" "odoo-nix-1:BBB=" ];' in text


def test_the_generated_secrets_are_the_kinds_and_not_the_bucket_pair() -> None:
    assert generators("acme") == ["cache-acme-signing", "cache-acme-admin", "cache-acme-path"]
