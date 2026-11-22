"""
Tests for v0.12.0: Proxy Header IP Spoofing & DEV_MODE Admin Hardening.
"""
import logging
import pytest
from starlette.requests import Request
from starlette.exceptions import HTTPException

from synapse_shield.core import resolve_client_ip
from synapse_shield.main import verify_admin


@pytest.fixture(autouse=True)
def clean_proxy_env(monkeypatch):
    """Ensure clean env for each test."""
    monkeypatch.delenv("SYNAPSE_PROXY_HEADER", raising=False)
    monkeypatch.delenv("SYNAPSE_DEV_MODE", raising=False)
    monkeypatch.delenv("SYNAPSE_ADMIN_SECRET", raising=False)
    import synapse_shield.core as c
    monkeypatch.setattr(c, "_cf_connecting_ip_warned", False)
    monkeypatch.setattr(c, "_unknown_proxy_header_warned", False)


# --- 1. PoC #1 Reproduction Cases ---

def test_poc_cf_and_x_real_override_prevented(monkeypatch):
    """In default mode, cf-connecting-ip and x-real-ip cannot override trusted XFF."""
    monkeypatch.delenv("SYNAPSE_PROXY_HEADER", raising=False)
    trusted = {"127.0.0.1"}

    # Attacker injects cf-connecting-ip or x-real-ip to override real client IP in XFF
    ip_cf = resolve_client_ip(
        "127.0.0.1",
        {"cf-connecting-ip": "9.9.9.9", "x-forwarded-for": "203.0.113.5, 127.0.0.1"},
        trusted_proxies=trusted,
    )
    assert ip_cf == "203.0.113.5", "cf-connecting-ip must not override x-forwarded-for in default mode"

    ip_real = resolve_client_ip(
        "127.0.0.1",
        {"x-real-ip": "8.8.8.8", "x-forwarded-for": "203.0.113.5, 127.0.0.1"},
        trusted_proxies=trusted,
    )
    assert ip_real == "203.0.113.5", "x-real-ip must not override x-forwarded-for in default mode"


def test_poc_rfc7239_forwarded(monkeypatch):
    """Forwarded header is read when SYNAPSE_PROXY_HEADER=forwarded, and ignored in default mode."""
    trusted = {"127.0.0.1"}

    # Default mode: forwarded is ignored
    monkeypatch.delenv("SYNAPSE_PROXY_HEADER", raising=False)
    ip_def = resolve_client_ip(
        "127.0.0.1",
        {"forwarded": "for=203.0.113.42;proto=https"},
        trusted_proxies=trusted,
    )
    assert ip_def == "127.0.0.1", "forwarded header must be ignored in default mode"

    # Forwarded mode: parsed properly
    monkeypatch.setenv("SYNAPSE_PROXY_HEADER", "forwarded")
    ip_fwd = resolve_client_ip(
        "127.0.0.1",
        {"forwarded": "for=203.0.113.42;proto=https"},
        trusted_proxies=trusted,
    )
    assert ip_fwd == "203.0.113.42"


def test_poc_django_meta_keys(monkeypatch):
    """Django META HTTP_* keys must work for the configured header mode."""
    trusted = {"127.0.0.1"}

    # Default mode (x-forwarded-for)
    monkeypatch.delenv("SYNAPSE_PROXY_HEADER", raising=False)
    ip_xff = resolve_client_ip("127.0.0.1", {"HTTP_X_FORWARDED_FOR": "198.51.100.9"}, trusted_proxies=trusted)
    assert ip_xff == "198.51.100.9"

    # cf-connecting-ip mode
    monkeypatch.setenv("SYNAPSE_PROXY_HEADER", "cf-connecting-ip")
    ip_cf = resolve_client_ip("127.0.0.1", {"HTTP_CF_CONNECTING_IP": "198.51.100.7"}, trusted_proxies=trusted)
    assert ip_cf == "198.51.100.7"

    # x-real-ip mode
    monkeypatch.setenv("SYNAPSE_PROXY_HEADER", "x-real-ip")
    ip_real = resolve_client_ip("127.0.0.1", {"HTTP_X_REAL_IP": "198.51.100.8"}, trusted_proxies=trusted)
    assert ip_real == "198.51.100.8"

    # forwarded mode
    monkeypatch.setenv("SYNAPSE_PROXY_HEADER", "forwarded")
    ip_fwd = resolve_client_ip("127.0.0.1", {"HTTP_FORWARDED": "for=198.51.100.10"}, trusted_proxies=trusted)
    assert ip_fwd == "198.51.100.10"


def test_poc_dev_mode_admin_bypass_prevented(monkeypatch):
    """SYNAPSE_DEV_MODE=1 must refuse bypass if any forwarding header is present."""
    monkeypatch.setenv("SYNAPSE_DEV_MODE", "1")
    monkeypatch.setenv("SYNAPSE_ADMIN_SECRET", "top-secret-admin-key-123456")

    # Spoofed request via local reverse proxy with X-Real-IP: 127.0.0.1
    scope = {
        "type": "http",
        "method": "GET",
        "path": "/api/admin/stats",
        "client": ("127.0.0.1", 54321),
        "headers": [
            (b"x-real-ip", b"127.0.0.1"),
            (b"x-forwarded-for", b"203.0.113.99"),
        ],
    }
    req = Request(scope)
    with pytest.raises(HTTPException) as exc_info:
        verify_admin(req)
    assert exc_info.value.status_code == 401


# --- 2. Default Mode & Strict Header Isolation ---

def test_default_mode_ignores_cf_and_real_ip(monkeypatch):
    """Default mode (x-forwarded-for) strictly ignores cf-connecting-ip and x-real-ip."""
    monkeypatch.delenv("SYNAPSE_PROXY_HEADER", raising=False)
    trusted = {"127.0.0.1"}

    assert resolve_client_ip("127.0.0.1", {"cf-connecting-ip": "1.2.3.4"}, trusted_proxies=trusted) == "127.0.0.1"
    assert resolve_client_ip("127.0.0.1", {"x-real-ip": "1.2.3.4"}, trusted_proxies=trusted) == "127.0.0.1"
    assert resolve_client_ip("127.0.0.1", {"forwarded": "for=1.2.3.4"}, trusted_proxies=trusted) == "127.0.0.1"


def test_each_mode_reads_only_selected_header(monkeypatch):
    """Only the configured SYNAPSE_PROXY_HEADER is read; all others are ignored."""
    trusted = {"127.0.0.1"}
    headers = {
        "cf-connecting-ip": "1.1.1.1",
        "x-real-ip": "2.2.2.2",
        "x-forwarded-for": "3.3.3.3",
        "forwarded": "for=4.4.4.4",
    }

    monkeypatch.setenv("SYNAPSE_PROXY_HEADER", "cf-connecting-ip")
    assert resolve_client_ip("127.0.0.1", headers, trusted_proxies=trusted) == "1.1.1.1"

    monkeypatch.setenv("SYNAPSE_PROXY_HEADER", "CF-CONNECTING-IP")  # case-insensitive
    assert resolve_client_ip("127.0.0.1", headers, trusted_proxies=trusted) == "1.1.1.1"

    monkeypatch.setenv("SYNAPSE_PROXY_HEADER", "x-real-ip")
    assert resolve_client_ip("127.0.0.1", headers, trusted_proxies=trusted) == "2.2.2.2"

    monkeypatch.setenv("SYNAPSE_PROXY_HEADER", "forwarded")
    assert resolve_client_ip("127.0.0.1", headers, trusted_proxies=trusted) == "4.4.4.4"

    monkeypatch.setenv("SYNAPSE_PROXY_HEADER", "x-forwarded-for")
    assert resolve_client_ip("127.0.0.1", headers, trusted_proxies=trusted) == "3.3.3.3"


def test_single_value_modes_invalid_ip_fallback(monkeypatch):
    """x-real-ip and cf-connecting-ip fall back to socket peer if value is not a valid IP."""
    trusted = {"127.0.0.1"}

    monkeypatch.setenv("SYNAPSE_PROXY_HEADER", "x-real-ip")
    assert resolve_client_ip("127.0.0.1", {"x-real-ip": "invalid-ip"}, trusted_proxies=trusted) == "127.0.0.1"
    assert resolve_client_ip("127.0.0.1", {}, trusted_proxies=trusted) == "127.0.0.1"

    monkeypatch.setenv("SYNAPSE_PROXY_HEADER", "cf-connecting-ip")
    assert resolve_client_ip("127.0.0.1", {"cf-connecting-ip": "not_an_ip"}, trusted_proxies=trusted) == "127.0.0.1"
    assert resolve_client_ip("127.0.0.1", {}, trusted_proxies=trusted) == "127.0.0.1"


# --- 3. RFC 7239 Forwarded Parsing ---

def test_forwarded_parsing(monkeypatch):
    """Test Forwarded header edge cases: quoted IPv6 with port, multiple for=, unknown, obfuscated."""
    trusted = {"127.0.0.1", "10.0.0.1"}
    monkeypatch.setenv("SYNAPSE_PROXY_HEADER", "forwarded")

    # Quoted IPv6 with port
    h1 = {"forwarded": 'for="[2001:db8:cafe::17]:4711";proto=https'}
    assert resolve_client_ip("127.0.0.1", h1, trusted_proxies=trusted) == "2001:db8:cafe::17"

    # Quoted IPv6 without port
    h2 = {"forwarded": 'for="[2001:db8::1]"'}
    assert resolve_client_ip("127.0.0.1", h2, trusted_proxies=trusted) == "2001:db8::1"

    # Bare IPv4 with port
    h3 = {"forwarded": "for=192.0.2.60:8080"}
    assert resolve_client_ip("127.0.0.1", h3, trusted_proxies=trusted) == "192.0.2.60"

    # Multiple hops right-to-left: 10.0.0.1 is trusted, 192.0.2.43 is not
    h4 = {"forwarded": "for=192.0.2.43, for=10.0.0.1"}
    assert resolve_client_ip("127.0.0.1", h4, trusted_proxies=trusted) == "192.0.2.43"

    # Multiple hops: unknown and obfuscated are skipped
    h5 = {"forwarded": "for=unknown, for=_obf123, for=198.51.100.5, for=10.0.0.1"}
    assert resolve_client_ip("127.0.0.1", h5, trusted_proxies=trusted) == "198.51.100.5"

    # All entries skipped/invalid -> fallback to socket peer
    h6 = {"forwarded": "for=unknown, for=_hidden"}
    assert resolve_client_ip("127.0.0.1", h6, trusted_proxies=trusted) == "127.0.0.1"


# --- 4. All-Trusted Chain Returns Leftmost ---

def test_all_trusted_returns_leftmost(monkeypatch):
    """When every IP in the chain is trusted, return the LEFTMOST valid IP."""
    trusted = {"127.0.0.1", "10.0.0.1", "10.0.0.2", "10.0.0.3"}

    # XFF chain: 10.0.0.1 -> 10.0.0.2 -> 10.0.0.3 -> socket peer 127.0.0.1
    monkeypatch.delenv("SYNAPSE_PROXY_HEADER", raising=False)
    ip_xff = resolve_client_ip(
        "127.0.0.1",
        {"x-forwarded-for": "10.0.0.1, 10.0.0.2, 10.0.0.3"},
        trusted_proxies=trusted,
    )
    assert ip_xff == "10.0.0.1", "All-trusted XFF must return the leftmost valid IP (10.0.0.1)"

    # Forwarded chain
    monkeypatch.setenv("SYNAPSE_PROXY_HEADER", "forwarded")
    ip_fwd = resolve_client_ip(
        "127.0.0.1",
        {"forwarded": "for=10.0.0.1, for=10.0.0.2, for=10.0.0.3"},
        trusted_proxies=trusted,
    )
    assert ip_fwd == "10.0.0.1", "All-trusted Forwarded must return the leftmost valid IP (10.0.0.1)"


# --- 5. Untrusted Peer Ignores All Headers ---

def test_untrusted_peer_ignores_all_headers(monkeypatch):
    """Untrusted peer always returns socket peer, regardless of SYNAPSE_PROXY_HEADER."""
    trusted = {"127.0.0.1"}
    headers = {
        "x-forwarded-for": "1.1.1.1",
        "cf-connecting-ip": "2.2.2.2",
        "x-real-ip": "3.3.3.3",
        "forwarded": "for=4.4.4.4",
    }
    for mode in ["x-forwarded-for", "cf-connecting-ip", "x-real-ip", "forwarded"]:
        monkeypatch.setenv("SYNAPSE_PROXY_HEADER", mode)
        assert resolve_client_ip("203.0.113.1", headers, trusted_proxies=trusted) == "203.0.113.1"


# --- 6. Admin DEV_MODE Bypass Hardening ---

def test_dev_mode_clean_loopback_allowed(monkeypatch):
    """DEV_MODE allows bypass ONLY on clean loopback peer with no forwarding headers."""
    monkeypatch.setenv("SYNAPSE_DEV_MODE", "1")
    monkeypatch.setenv("SYNAPSE_ADMIN_SECRET", "secret-123")

    # Clean loopback (127.0.0.1) without forwarding headers
    scope = {
        "type": "http",
        "method": "GET",
        "path": "/api/admin/stats",
        "client": ("127.0.0.1", 54321),
        "headers": [],
    }
    assert verify_admin(Request(scope)) is True


def test_dev_mode_forwarding_headers_rejected(monkeypatch):
    """DEV_MODE refuses bypass if any forwarding header is present."""
    monkeypatch.setenv("SYNAPSE_DEV_MODE", "1")
    monkeypatch.setenv("SYNAPSE_ADMIN_SECRET", "secret-123")

    for header_name in [b"x-forwarded-for", b"forwarded", b"x-real-ip", b"cf-connecting-ip"]:
        scope = {
            "type": "http",
            "method": "GET",
            "path": "/api/admin/stats",
            "client": ("127.0.0.1", 54321),
            "headers": [(header_name, b"127.0.0.1")],
        }
        with pytest.raises(HTTPException) as exc_info:
            verify_admin(Request(scope))
        assert exc_info.value.status_code == 401


def test_dev_mode_non_loopback_rejected(monkeypatch):
    """DEV_MODE refuses bypass for non-loopback socket peer."""
    monkeypatch.setenv("SYNAPSE_DEV_MODE", "1")
    monkeypatch.setenv("SYNAPSE_ADMIN_SECRET", "secret-123")

    scope = {
        "type": "http",
        "method": "GET",
        "path": "/api/admin/stats",
        "client": ("198.51.100.1", 54321),
        "headers": [],
    }
    with pytest.raises(HTTPException) as exc_info:
        verify_admin(Request(scope))
    assert exc_info.value.status_code == 401


def test_prod_mode_loopback_rejected_without_secret(monkeypatch):
    """Without DEV_MODE, loopback requires admin secret."""
    monkeypatch.delenv("SYNAPSE_DEV_MODE", raising=False)
    monkeypatch.setenv("SYNAPSE_ADMIN_SECRET", "secret-123")

    scope = {
        "type": "http",
        "method": "GET",
        "path": "/api/admin/stats",
        "client": ("127.0.0.1", 54321),
        "headers": [],
    }
    with pytest.raises(HTTPException) as exc_info:
        verify_admin(Request(scope))
    assert exc_info.value.status_code == 401


# --- 7. Warnings: Invalid Mode & Cloudflare Hint ---

def test_invalid_proxy_header_mode_fallback_and_warn(monkeypatch, caplog):
    """Unknown SYNAPSE_PROXY_HEADER logs warning once and falls back to x-forwarded-for."""
    monkeypatch.setenv("SYNAPSE_PROXY_HEADER", "INVALID_UNKNOWN_HEADER")
    trusted = {"127.0.0.1"}

    with caplog.at_level(logging.WARNING):
        ip = resolve_client_ip(
            "127.0.0.1",
            {"x-forwarded-for": "203.0.113.7"},
            trusted_proxies=trusted,
        )
    assert ip == "203.0.113.7"
    assert any("SYNAPSE_PROXY_HEADER" in record.message for record in caplog.records)


def test_cloudflare_hint_warning(monkeypatch, caplog):
    """Log one warning when trusted request carries cf-connecting-ip but proxy header is not cf-connecting-ip."""
    monkeypatch.delenv("SYNAPSE_PROXY_HEADER", raising=False)
    trusted = {"127.0.0.1"}

    # Untrusted request carries cf-connecting-ip -> NO warning
    with caplog.at_level(logging.WARNING):
        resolve_client_ip("203.0.113.1", {"cf-connecting-ip": "1.1.1.1"}, trusted_proxies=trusted)
    assert not any("Cloudflare" in record.message for record in caplog.records)

    # Trusted request carries cf-connecting-ip -> logs warning
    with caplog.at_level(logging.WARNING):
        resolve_client_ip("127.0.0.1", {"cf-connecting-ip": "1.1.1.1"}, trusted_proxies=trusted)
    assert any("Cloudflare" in record.message for record in caplog.records)


# --- 8. Header variant injection regressions ---

def test_asgi_header_injection_prevented_all_modes(monkeypatch):
    """
    Attacker sending (b'http-*', b'...') or (b'*_*', b'...') alongside the legitimate
    proxy header in ASGI lists must NOT inject or override the real IP.
    """
    trusted = {"127.0.0.1"}

    # Mode 1: x-forwarded-for
    monkeypatch.setenv("SYNAPSE_PROXY_HEADER", "x-forwarded-for")
    # (b'x-forwarded-for', b'203.0.113.5') + (b'http-x-forwarded-for', b'9.9.9.9')
    h1 = [(b"x-forwarded-for", b"203.0.113.5"), (b"http-x-forwarded-for", b"9.9.9.9")]
    assert resolve_client_ip("127.0.0.1", h1, trusted_proxies=trusted) == "203.0.113.5"

    # (b'x-forwarded-for', b'203.0.113.5') + (b'x_forwarded_for', b'8.8.8.8')
    h2 = [(b"x-forwarded-for", b"203.0.113.5"), (b"x_forwarded_for", b"8.8.8.8")]
    assert resolve_client_ip("127.0.0.1", h2, trusted_proxies=trusted) == "203.0.113.5"

    # Mode 2: forwarded
    monkeypatch.setenv("SYNAPSE_PROXY_HEADER", "forwarded")
    h3 = [(b"forwarded", b"for=203.0.113.5"), (b"http-forwarded", b"for=9.9.9.9")]
    assert resolve_client_ip("127.0.0.1", h3, trusted_proxies=trusted) == "203.0.113.5"

    h4 = [(b"forwarded", b"for=203.0.113.5"), (b"http_forwarded", b"for=8.8.8.8")]
    assert resolve_client_ip("127.0.0.1", h4, trusted_proxies=trusted) == "203.0.113.5"

    # Mode 3: x-real-ip
    monkeypatch.setenv("SYNAPSE_PROXY_HEADER", "x-real-ip")
    h5 = [(b"x-real-ip", b"203.0.113.5"), (b"http-x-real-ip", b"9.9.9.9")]
    assert resolve_client_ip("127.0.0.1", h5, trusted_proxies=trusted) == "203.0.113.5"

    h6 = [(b"x-real-ip", b"203.0.113.5"), (b"x_real_ip", b"8.8.8.8")]
    assert resolve_client_ip("127.0.0.1", h6, trusted_proxies=trusted) == "203.0.113.5"

    # Mode 4: cf-connecting-ip
    monkeypatch.setenv("SYNAPSE_PROXY_HEADER", "cf-connecting-ip")
    h7 = [(b"cf-connecting-ip", b"203.0.113.5"), (b"http-cf-connecting-ip", b"9.9.9.9")]
    assert resolve_client_ip("127.0.0.1", h7, trusted_proxies=trusted) == "203.0.113.5"

    h8 = [(b"cf-connecting-ip", b"203.0.113.5"), (b"cf_connecting_ip", b"8.8.8.8")]
    assert resolve_client_ip("127.0.0.1", h8, trusted_proxies=trusted) == "203.0.113.5"


def test_plain_dict_variants_ignored(monkeypatch):
    """
    Plain dicts must ignore 'x_forwarded_for', 'http-x-forwarded-for', etc.
    Only exact canonical lowercase or exact Django META uppercase (HTTP_X_FORWARDED_FOR) are accepted.
    """
    trusted = {"127.0.0.1"}
    monkeypatch.setenv("SYNAPSE_PROXY_HEADER", "x-forwarded-for")

    # Injected alongside legitimate header
    assert resolve_client_ip("127.0.0.1", {"x-forwarded-for": "203.0.113.5", "http-x-forwarded-for": "9.9.9.9"}, trusted_proxies=trusted) == "203.0.113.5"
    assert resolve_client_ip("127.0.0.1", {"x-forwarded-for": "203.0.113.5", "x_forwarded_for": "8.8.8.8"}, trusted_proxies=trusted) == "203.0.113.5"

    # Sent alone: must be ignored and fall back to socket peer
    assert resolve_client_ip("127.0.0.1", {"http-x-forwarded-for": "9.9.9.9"}, trusted_proxies=trusted) == "127.0.0.1"
    assert resolve_client_ip("127.0.0.1", {"x_forwarded_for": "8.8.8.8"}, trusted_proxies=trusted) == "127.0.0.1"

