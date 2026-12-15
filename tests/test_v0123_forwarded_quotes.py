"""
v0.12.3 R4: RFC 7239 Forwarded header quoted-string parsing tests.

Verifies that delimiters (';', ',') inside quoted-string values and escaped quotes
never start a new Forwarded parameter or element, preventing attacker-controlled
'for=' injection.
"""

from __future__ import annotations

import pytest

from synapse_shield.core import parse_forwarded_header, resolve_client_ip


def test_quoted_semicolon_for_does_not_inject_ip() -> None:
    header = 'for=198.51.100.5;by="proxy;for=203.0.113.99"'
    assert parse_forwarded_header(header) == ["198.51.100.5"]


def test_quoted_comma_for_does_not_inject_hop() -> None:
    header = 'for=198.51.100.5;host="example.com,for=203.0.113.99"'
    assert parse_forwarded_header(header) == ["198.51.100.5"]


def test_escaped_quote_inside_quoted_string_does_not_break_out() -> None:
    header = r'for=198.51.100.5;by="foo\";for=203.0.113.99"'
    assert parse_forwarded_header(header) == ["198.51.100.5"]


def test_unclosed_quote_does_not_parse_trailing_for() -> None:
    header = 'for=198.51.100.5;by="unclosed;for=203.0.113.99'
    assert parse_forwarded_header(header) == ["198.51.100.5"]


def test_case_insensitive_for_and_quoted_ipv6_preserved() -> None:
    header = 'FOR="[2001:db8:cafe::17]:4711";proto=https, For=192.0.2.60:8080'
    assert parse_forwarded_header(header) == ["2001:db8:cafe::17", "192.0.2.60"]


def test_repeated_for_in_same_element_takes_only_first() -> None:
    header = "for=198.51.100.5;for=203.0.113.99"
    assert parse_forwarded_header(header) == ["198.51.100.5"]


@pytest.mark.parametrize(
    "header",
    [
        'for=198.51.100.5;by="x;for=203.0.113.99"',
        'for=198.51.100.5;host="a,for=203.0.113.99"',
        r'for=198.51.100.5;by="a\";for=203.0.113.99"',
        'by="x;for=203.0.113.99";for=198.51.100.5',
    ],
)
def test_resolve_client_ip_ignores_quoted_for_injection(monkeypatch, header: str) -> None:
    monkeypatch.setenv("SYNAPSE_PROXY_HEADER", "forwarded")
    ip = resolve_client_ip("127.0.0.1", {"forwarded": header}, trusted_proxies={"127.0.0.1"})
    assert ip == "198.51.100.5"
