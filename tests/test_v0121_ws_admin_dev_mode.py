"""Tests for v0.12.1: /ws/terminal DEV_MODE bypass must enforce the same
clean-loopback + no-forwarding-header rule as HTTP verify_admin.
"""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from synapse_shield import main

WS_HEADERS = {"Origin": "http://testserver", "Host": "testserver"}
ADMIN_SECRET = "v0121-ws-admin-secret"
FORWARDING_HEADERS = [
    ("X-Forwarded-For", "203.0.113.66"),
    ("X-Real-IP", "203.0.113.66"),
    ("Forwarded", "for=203.0.113.66"),
    ("CF-Connecting-IP", "203.0.113.66"),
]


@pytest.fixture
def client(monkeypatch):
    monkeypatch.delenv("SYNAPSE_PROXY_HEADER", raising=False)
    monkeypatch.setenv("SYNAPSE_ADMIN_SECRET", ADMIN_SECRET)
    return TestClient(main.app)


def test_dev_mode_clean_loopback_ws_opens_without_secret(client, monkeypatch):
    """a. SYNAPSE_DEV_MODE=1 with no forwarding header and raw peer testclient opens."""
    monkeypatch.setenv("SYNAPSE_DEV_MODE", "1")
    with client.websocket_connect("/ws/terminal", headers=WS_HEADERS) as ws:
        banner = ws.receive_text()
        assert "Synapse Shield Cyber-Console" in banner


@pytest.mark.parametrize("header_name,header_val", FORWARDING_HEADERS)
def test_dev_mode_forwarding_header_ws_rejected_without_secret(
    client, monkeypatch, header_name, header_val
):
    """b. SYNAPSE_DEV_MODE=1 refuses WS bypass when any forwarding header is present."""
    monkeypatch.setenv("SYNAPSE_DEV_MODE", "1")
    headers = {**WS_HEADERS, header_name: header_val}
    with pytest.raises(WebSocketDisconnect):
        with client.websocket_connect("/ws/terminal", headers=headers) as ws:
            ws.receive_text()


@pytest.mark.parametrize("header_name,header_val", FORWARDING_HEADERS)
def test_dev_mode_forwarding_header_ws_opens_with_secret(
    client, monkeypatch, header_name, header_val
):
    """c. SYNAPSE_DEV_MODE=1 with forwarding header still allows valid admin secret."""
    monkeypatch.setenv("SYNAPSE_DEV_MODE", "1")
    headers = {**WS_HEADERS, header_name: header_val}
    with client.websocket_connect(f"/ws/terminal?token={ADMIN_SECRET}", headers=headers) as ws:
        banner = ws.receive_text()
        assert "Synapse Shield Cyber-Console" in banner


def test_prod_mode_clean_loopback_ws_rejected_without_secret(client, monkeypatch):
    """d. SYNAPSE_DEV_MODE=0 rejects WS without secret even on clean loopback."""
    monkeypatch.setenv("SYNAPSE_DEV_MODE", "0")
    with pytest.raises(WebSocketDisconnect):
        with client.websocket_connect("/ws/terminal", headers=WS_HEADERS) as ws:
            ws.receive_text()


@pytest.mark.parametrize(
    "extra_headers",
    [
        {},
        {"X-Forwarded-For": "203.0.113.66"},
        {"X-Real-IP": "203.0.113.66"},
        {"Forwarded": "for=203.0.113.66"},
        {"CF-Connecting-IP": "203.0.113.66"},
    ],
)
def test_http_and_ws_dev_mode_parity(client, monkeypatch, extra_headers):
    """e. HTTP verify_admin and WS /ws/terminal make the same bypass decision."""
    monkeypatch.setenv("SYNAPSE_DEV_MODE", "1")
    http_resp = client.get("/api/logs", headers=extra_headers)
    http_allowed = http_resp.status_code == 200

    ws_headers = {**WS_HEADERS, **extra_headers}
    try:
        with client.websocket_connect("/ws/terminal", headers=ws_headers) as ws:
            banner = ws.receive_text()
            ws_allowed = "Synapse Shield Cyber-Console" in banner
    except WebSocketDisconnect:
        ws_allowed = False

    expected = len(extra_headers) == 0
    assert http_allowed is expected
    assert ws_allowed is expected
    assert http_allowed == ws_allowed
