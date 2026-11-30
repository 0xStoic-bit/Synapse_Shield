"""
Contract parity tests for Litestar non-allowed SynapseDecision statuses (403, 429, 503).

Verifies that both synapse_guard and LitestarSynapseMiddleware preserve the decision's
real HTTP status code, response headers (including Retry-After: 1 on 503), and body
shape compared to FastAPI/ASGI, both with and without SYNAPSE_EXCEPTION_HANDLERS.
"""

from __future__ import annotations

import asyncio
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

pytest.importorskip("litestar")

from fastapi import FastAPI, Request as FastAPIRequest  # noqa: E402
from fastapi.testclient import TestClient as FastAPITestClient  # noqa: E402
from litestar import Litestar, Request as LitestarRequest, post  # noqa: E402
from litestar.exceptions import PermissionDeniedException  # noqa: E402
from litestar.middleware import DefineMiddleware  # noqa: E402
from litestar.response import Response as LitestarResponse  # noqa: E402
from litestar.testing import TestClient as LitestarTestClient  # noqa: E402

from synapse_shield.asgi import SynapseShieldASGIMiddleware  # noqa: E402
from synapse_shield.core import SynapseDecision  # noqa: E402
from synapse_shield.litestar import (  # noqa: E402
    SYNAPSE_EXCEPTION_HANDLERS,
    LitestarSynapseMiddleware,
    SynapseChallengeException,
    SynapseDecisionException,
    SynapseDeniedException,
    synapse_guard,
)
from synapse_shield.middleware import SynapseShieldMiddleware, shield_protect  # noqa: E402


def _make_decisions() -> list[SynapseDecision]:
    return [
        SynapseDecision(
            allowed=False,
            status_code=403,
            error_message="Missing or invalid Synapse token",
            classification="Bot",
            bot_score=95.0,
            reasons=["MISSING_TOKEN"],
            action="block",
            headers={"X-Synapse-Decision": "block"},
        ),
        SynapseDecision(
            allowed=False,
            status_code=429,
            classification="Suspicious",
            bot_score=45.0,
            reasons=["LOW_INTERACTION"],
            action="challenge",
            challenge_data={
                "status": "challenge_required",
                "pow_salt": "salt.1800000000000.4.sig",
                "pow_difficulty": 4,
                "challenge_required": True,
            },
            headers={"X-Synapse-Decision": "challenge"},
        ),
        SynapseDecision(
            allowed=False,
            status_code=503,
            error_message="Service temporarily unavailable: nonce store error",
            classification="Unknown",
            bot_score=0.0,
            reasons=["NONCE_STORE_UNAVAILABLE"],
            action="error",
            headers={"Retry-After": "1", "X-Synapse-Decision": "unavailable"},
        ),
    ]


def _build_fastapi_and_asgi_clients() -> tuple[FastAPITestClient, FastAPITestClient]:
    fapi = FastAPI()

    @fapi.post("/deco")
    @shield_protect()
    async def fapi_deco(request: FastAPIRequest):
        return {"ok": True}

    @fapi.post("/mw/login")
    async def fapi_mw():
        return {"ok": True}

    fapi.add_middleware(SynapseShieldMiddleware, protected_paths=["/mw"])

    raw_asgi = FastAPI()

    @raw_asgi.post("/asgi")
    async def raw_ep():
        return {"ok": True}

    return FastAPITestClient(fapi), FastAPITestClient(
        SynapseShieldASGIMiddleware(raw_asgi, protected_paths=["/asgi"])
    )


def _build_litestar_app(with_handlers: bool) -> Litestar:
    @post("/guard", guards=[synapse_guard()], status_code=200)
    async def guarded(request: LitestarRequest) -> dict:
        return {"ok": True}

    @post("/mw/login", status_code=200)
    async def mw_login(request: LitestarRequest) -> dict:
        return {"ok": True}

    kwargs: dict = {
        "route_handlers": [guarded, mw_login],
        "middleware": [DefineMiddleware(LitestarSynapseMiddleware, protected_paths=["/mw"])],
    }
    if with_handlers:
        kwargs["exception_handlers"] = SYNAPSE_EXCEPTION_HANDLERS
    return Litestar(**kwargs)


@pytest.mark.parametrize("decision", _make_decisions(), ids=["403", "429", "503"])
@pytest.mark.parametrize("with_handlers", [False, True], ids=["without_handlers", "with_handlers"])
@pytest.mark.parametrize("entry", ["guard", "middleware"])
def test_litestar_status_headers_and_body_parity(
    decision: SynapseDecision,
    with_handlers: bool,
    entry: str,
) -> None:
    fapi_client, asgi_client = _build_fastapi_and_asgi_clients()

    with (
        patch("synapse_shield.middleware.evaluate_synapse_request", new=AsyncMock(return_value=decision)),
        patch("synapse_shield.asgi.evaluate_synapse_request", new=AsyncMock(return_value=decision)),
    ):
        ref_deco = fapi_client.post("/deco", json={"token": "dummy"})
        ref_mw = fapi_client.post("/mw/login", json={"token": "dummy"})
        ref_asgi = asgi_client.post("/asgi", json={"token": "dummy"})

    assert ref_deco.status_code == decision.status_code
    assert ref_mw.status_code == decision.status_code
    assert ref_asgi.status_code == decision.status_code
    ref_body = ref_deco.json()
    assert ref_mw.json() == ref_body
    assert ref_asgi.json() == ref_body

    lapp = _build_litestar_app(with_handlers=with_handlers)
    path = "/guard" if entry == "guard" else "/mw/login"

    with LitestarTestClient(lapp) as lclient:
        with (
            patch("synapse_shield.litestar.evaluate_synapse_request", new=AsyncMock(return_value=decision)),
            patch("synapse_shield.asgi.evaluate_synapse_request", new=AsyncMock(return_value=decision)),
        ):
            resp = lclient.post(path, json={"token": "dummy"})

    assert resp.status_code == decision.status_code
    for hk, hv in decision.headers.items():
        assert resp.headers.get(hk) == hv
    if decision.status_code == 503:
        assert resp.headers.get("Retry-After") == "1"

    body = resp.json()
    if entry == "middleware" or with_handlers:
        assert body == ref_body
    else:
        assert body["status_code"] == decision.status_code
        assert body["detail"] == ref_body


def test_litestar_guard_raises_challenge_exception_only_for_429() -> None:
    guard = synapse_guard()
    conn = MagicMock()
    conn.client.host = "127.0.0.1"
    conn.headers = {"user-agent": "ua", "x-synapse-token": "tok"}

    decisions = {d.status_code: d for d in _make_decisions()}

    async def _run() -> None:
        with patch("synapse_shield.litestar.evaluate_synapse_request", new=AsyncMock(return_value=decisions[429])):
            with pytest.raises(SynapseChallengeException) as exc_info:
                await guard(conn, MagicMock())
            assert exc_info.value.status_code == 429
            assert exc_info.value.headers == decisions[429].headers

        with patch("synapse_shield.litestar.evaluate_synapse_request", new=AsyncMock(return_value=decisions[503])):
            with pytest.raises(SynapseDecisionException) as exc_info_503:
                await guard(conn, MagicMock())
            assert not isinstance(exc_info_503.value, SynapseChallengeException)
            assert not isinstance(exc_info_503.value, PermissionDeniedException)
            assert exc_info_503.value.status_code == 503
            assert exc_info_503.value.headers == decisions[503].headers

        with patch("synapse_shield.litestar.evaluate_synapse_request", new=AsyncMock(return_value=decisions[403])):
            with pytest.raises(SynapseDeniedException) as exc_info_403:
                await guard(conn, MagicMock())
            assert not isinstance(exc_info_403.value, SynapseChallengeException)
            assert isinstance(exc_info_403.value, PermissionDeniedException)
            assert isinstance(exc_info_403.value, SynapseDecisionException)
            assert exc_info_403.value.status_code == 403
            assert exc_info_403.value.headers == decisions[403].headers

    asyncio.run(_run())


def test_litestar_custom_permission_denied_handler_catches_403_not_503() -> None:
    seen: list[tuple[int, dict]] = []

    def custom_denied_handler(request: LitestarRequest, exc: PermissionDeniedException) -> LitestarResponse:
        seen.append((exc.status_code, dict(exc.headers or {})))
        return LitestarResponse(
            content={"custom_handler": True, "detail": exc.detail},
            status_code=exc.status_code,
            headers=exc.headers,
        )

    @post("/guard", guards=[synapse_guard()], status_code=200)
    async def guarded(request: LitestarRequest) -> dict:
        return {"ok": True}

    app = Litestar(
        route_handlers=[guarded],
        exception_handlers={PermissionDeniedException: custom_denied_handler},
    )
    decisions = {d.status_code: d for d in _make_decisions()}

    with LitestarTestClient(app) as client:
        with patch("synapse_shield.litestar.evaluate_synapse_request", new=AsyncMock(return_value=decisions[403])):
            r403 = client.post("/guard", json={"token": "dummy"})
        assert r403.status_code == 403
        assert r403.headers.get("X-Synapse-Decision") == "block"
        assert r403.json()["custom_handler"] is True
        assert r403.json()["detail"] == decisions[403].to_dict()
        assert len(seen) == 1

        with patch("synapse_shield.litestar.evaluate_synapse_request", new=AsyncMock(return_value=decisions[503])):
            r503 = client.post("/guard", json={"token": "dummy"})
        assert r503.status_code == 503
        assert r503.headers.get("Retry-After") == "1"
        assert r503.json()["detail"] == decisions[503].to_dict()
        assert len(seen) == 1
