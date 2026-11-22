import base64
import hashlib
import json
import time

# pyrefly: ignore [missing-import]
from fastapi.testclient import TestClient
from synapse_shield.main import app
from synapse_shield.engine import analyze_behavior
from synapse_shield import engine
from unittest.mock import patch

client = TestClient(app)


def test_sdk_static_serving():
    """Verify that the SDK static endpoint serves the updated v0.7.9 JavaScript SDK."""
    response = client.get("/static/synapse-sdk.js")
    assert response.status_code == 200
    assert "application/javascript" in response.headers.get("content-type", "")
    content = response.text
    assert "Synapse Shield SDK v0.12.0" in content
    assert "safeBtoa" in content
    assert "solvePoW" in content
    assert "touchstart" in content
    assert "touchmove" in content
    assert "touchend" in content
    assert "checkLeadingZeroHex" in content
    assert "SynapseShield" in content
    assert "Object.defineProperty" in content


def test_utf8_token_handling():
    """Verify that non-Latin1 / UTF-8 Unicode characters are handled correctly by the scoring endpoint."""
    chal_res = client.get("/api/challenge")
    assert chal_res.status_code == 200
    challenge = chal_res.json()["challenge"]

    telemetry = {
        "mouse_movements": [
            {"x": 100 + i * 5 + (i % 5), "y": 150 + i * 3 - (i % 4), "t": 1000 + i * 25 + (i % 3) * 5}
            for i in range(25)
        ],
        "clicks": [{"x": 220, "y": 222, "t": 1700}],
        "keystrokes": [],
        "scrolls": [],
        "browser": {
            "webdriver": False,
            "screen_width": 1920,
            "screen_height": 1080,
            "touch_supported": False,
            "plugins_length": 3,
            "languages": "tr-TR,tr,en-US,en",
            "user_comment": "İstanbul Şişli İstasyon / Türkçe karakter testi: çğıöşü ÇĞİÖŞÜ",
        },
    }

    envelope = {
        "challenge": challenge,
        "telemetry": telemetry,
        "created_at": int(time.time() * 1000),
    }

    raw_json = json.dumps(envelope, ensure_ascii=False)
    token_str = base64.b64encode(raw_json.encode("utf-8")).decode("utf-8")

    res = client.post("/api/score", json={"token": token_str})
    assert res.status_code == 200
    data = res.json()
    assert data["status"] == "success"
    assert data["classification"] == "Human"
    assert data["threat_type"] == "CLEAN_HUMAN"


@patch.object(engine._ai_model, "predict_raw", return_value=0.1)
def test_pow_gray_area_and_fresh_retry(mock_predict):
    """
    Test the complete PoW workflow:
    1. Initial request lands in gray area (35.0 <= score <= 65.0) -> returns 'challenge_required'.
    2. Client solves PoW.
    3. Client fetches a fresh challenge (v0.7.2 SDK fix) to prevent Replay Attack.
    4. Client resubmits with fresh token and PoW credentials -> succeeds with reduced risk.
    """
    # 1. First challenge
    chal1_res = client.get("/api/challenge")
    challenge1 = chal1_res.json()["challenge"]

    # Telemetry designed for gray area: is_webgl_hooked adds +45.0 risk (exactly on the >= 45 step: difficulty 5, as in core.py) without hard bot violation
    telemetry = {
        "mouse_movements": [
            {"x": 100, "y": 100, "t": 1000},
            {"x": 105, "y": 105, "t": 1053},
            {"x": 110, "y": 110, "t": 1098},
            {"x": 115, "y": 115, "t": 1152},
            {"x": 120, "y": 120, "t": 1203},
        ],
        "clicks": [{"x": 120, "y": 120, "t": 1250}],
        "keystrokes": [],
        "scrolls": [],
        "browser": {
            "webdriver": False,
            "screen_width": 1920,
            "screen_height": 1080,
            "touch_supported": False,
            "plugins_length": 3,
            "is_webgl_hooked": True,
            "is_canvas_hooked": False,
        },
    }

    envelope1 = {
        "challenge": challenge1,
        "telemetry": telemetry,
        "created_at": int(time.time() * 1000),
    }
    token1 = base64.b64encode(json.dumps(envelope1).encode("utf-8")).decode("utf-8")

    # Initial submission -> challenge_required
    res1 = client.post("/api/score", json={"token": token1})
    assert res1.status_code == 200
    data1 = res1.json()
    assert data1["status"] == "challenge_required"
    assert "pow_salt" in data1
    assert data1["pow_difficulty"] == 5  # risk 45.0 is on the >= 45 step (parity with core.py)

    pow_salt = data1["pow_salt"]

    # 2. Solve PoW
    nonce = 0
    found_nonce = None
    prefix = "0" * data1["pow_difficulty"]
    while nonce < 20_000_000:
        hash_val = hashlib.sha256((pow_salt + str(nonce)).encode()).hexdigest()
        if hash_val.startswith(prefix):
            found_nonce = str(nonce)
            break
        nonce += 1

    assert found_nonce is not None, "PoW should be solved within bounds"

    # 3. Fetch a fresh challenge (SDK v0.7.2 behavior)
    chal2_res = client.get("/api/challenge")
    challenge2 = chal2_res.json()["challenge"]

    envelope2 = {
        "challenge": challenge2,
        "telemetry": telemetry,
        "created_at": int(time.time() * 1000),
    }
    token2 = base64.b64encode(json.dumps(envelope2).encode("utf-8")).decode("utf-8")

    # 4. Retry with fresh challenge token and valid PoW
    res2 = client.post(
        "/api/score",
        json={
            "token": token2,
            "pow_nonce": found_nonce,
            "pow_salt": pow_salt,
        },
    )
    assert res2.status_code == 200
    data2 = res2.json()
    assert data2["status"] == "success"
    assert data2["classification"] == "Human"
    assert data2["bot_score"] <= 35.0
    assert any("PoW Challenge successfully solved" in r for r in data2["reasons"])


@patch.object(engine._ai_model, "predict_raw", return_value=0.1)
def test_pow_replay_attack_rejection_on_reused_token(mock_predict):
    """Verify that reusing the consumed challenge token during PoW retry is rejected as REPLAY_ATTACK."""
    chal_res = client.get("/api/challenge")
    challenge = chal_res.json()["challenge"]

    telemetry = {
        "mouse_movements": [
            {"x": 100, "y": 100, "t": 1000},
            {"x": 105, "y": 105, "t": 1053},
            {"x": 110, "y": 110, "t": 1098},
            {"x": 115, "y": 115, "t": 1152},
            {"x": 120, "y": 120, "t": 1203},
        ],
        "clicks": [{"x": 120, "y": 120, "t": 1250}],
        "keystrokes": [],
        "scrolls": [],
        "browser": {
            "webdriver": False,
            "screen_width": 1920,
            "screen_height": 1080,
            "touch_supported": False,
            "plugins_length": 3,
            "is_webgl_hooked": True,
        },
    }

    envelope = {
        "challenge": challenge,
        "telemetry": telemetry,
        "created_at": int(time.time() * 1000),
    }
    token = base64.b64encode(json.dumps(envelope).encode("utf-8")).decode("utf-8")

    res1 = client.post("/api/score", json={"token": token})
    assert res1.json()["status"] == "challenge_required"
    pow_salt = res1.json()["pow_salt"]

    # Reusing the SAME consumed token (reproducing the pre-v0.7.2 bug)
    res_buggy_retry = client.post(
        "/api/score",
        json={
            "token": token,
            "pow_nonce": "12345",
            "pow_salt": pow_salt,
        },
    )
    assert res_buggy_retry.status_code == 200
    data_buggy = res_buggy_retry.json()
    assert data_buggy["status"] == "blocked"
    assert data_buggy["threat_type"] == "REPLAY_ATTACK"
    assert data_buggy["bot_score"] == 100.0


@patch.object(engine._ai_model, "predict_raw", return_value=0.1)
def test_mobile_touch_telemetry_support(mock_predict):
    """Verify that mobile telemetry with touch events avoids missing mouse and plugin false positives."""
    # When a mobile user taps the screen, SDK captures touchstart and touchmove points into mouseMovements
    # Payloads without touch fields are the A1 spoof shape and are tested in tests/test_touch_spoofing.py.
    telemetry = {
        "mouse_movements": [
            {"x": 180, "y": 320, "t": 1000, "r": 12.0, "source": "touch"},
            {"x": 181, "y": 321, "t": 1025, "r": 12.5, "source": "touch"},
        ],
        "clicks": [{"x": 181, "y": 321, "t": 1030, "source": "touch", "tap_duration_ms": 95}],
        "keystrokes": [],
        "scrolls": [],
        "browser": {
            "webdriver": False,
            "screen_width": 390,
            "screen_height": 844,
            "touch_supported": True,
            "plugins_length": 0,  # Mobile browsers usually have 0 plugins
            "languages": "en-US,en",
        },
    }

    score, classification, reasons, details = analyze_behavior(telemetry)
    assert classification == "Human"
    assert score < 30.0
    assert not any("Missing browser plugins in desktop environment" in r for r in reasons)
    assert not any("Interactive events occurred without mouse movement telemetry" in r for r in reasons)


def test_dynamic_pow_difficulty_logic():
    """Test dynamic difficulty validator with various leading zero targets."""

    def check_leading_zero_hex(hash_bytes: bytes, difficulty: int) -> bool:
        full_bytes = difficulty // 2
        for i in range(full_bytes):
            if hash_bytes[i] != 0:
                return False
        if difficulty % 2 != 0:
            if (hash_bytes[full_bytes] >> 4) != 0:
                return False
        return True

    # 4 zeros = 2 zero bytes (0x00, 0x00)
    assert check_leading_zero_hex(bytes([0x00, 0x00, 0x12, 0x34]), 4) is True
    assert check_leading_zero_hex(bytes([0x00, 0x01, 0x12, 0x34]), 4) is False

    # 3 zeros = 1 zero byte + upper nibble 0 (0x00, 0x0F)
    assert check_leading_zero_hex(bytes([0x00, 0x05, 0x12, 0x34]), 3) is True
    assert check_leading_zero_hex(bytes([0x00, 0x15, 0x12, 0x34]), 3) is False

    # 5 zeros = 2 zero bytes + upper nibble 0 (0x00, 0x00, 0x0A)
    assert check_leading_zero_hex(bytes([0x00, 0x00, 0x0A, 0x34]), 5) is True
    assert check_leading_zero_hex(bytes([0x00, 0x00, 0xFA, 0x34]), 5) is False


@patch.object(engine._ai_model, "predict_raw", return_value=0.05)
def test_capacitive_touch_radius_and_compliance(mock_predict):
    """Verify that human touch events with physical contact radius and variance receive compliance verification."""
    telemetry = {
        "mouse_movements": [
            {"x": 120, "y": 250, "t": 100, "r": 12.0, "f": 0.75},
            {"x": 122, "y": 254, "t": 120, "r": 13.5, "f": 0.82},
            {"x": 125, "y": 260, "t": 140, "r": 11.2, "f": 0.70},
        ],
        "clicks": [{"x": 125, "y": 260, "t": 150, "r": 12.5}],
        "keystrokes": [],
        "scrolls": [],
        "browser": {
            "webdriver": False,
            "screen_width": 390,
            "screen_height": 844,
            "touch_supported": True,
            "max_touch_points": 5,
            "plugins_length": 0,
            "languages": "en-US,en",
        },
    }

    score, classification, reasons, details = analyze_behavior(telemetry)
    assert classification == "Human"
    assert any("Capacitive human touch contact verified" in r for r in reasons)
    assert details["features"]["avg_touch_radius"] > 10.0
    assert details["features"]["touch_radius_var"] > 0.5


def test_synthetic_mobile_emulation_detection():
    """Verify that headless/automated browsers claiming mobile viewport with maxTouchPoints=0 are flagged."""
    telemetry = {
        "mouse_movements": [
            {"x": 100, "y": 200, "t": 1000, "source": "touch"},
            {"x": 150, "y": 200, "t": 1100, "source": "touch"},
        ],
        "clicks": [{"x": 150, "y": 200, "t": 1110}],
        "keystrokes": [],
        "scrolls": [],
        "browser": {
            "webdriver": False,
            "screen_width": 375,
            "screen_height": 667,
            "touch_supported": True,
            "max_touch_points": 0,  # Emulated touch with 0 hardware digitizer points
            "plugins_length": 0,
            "languages": "en-US,en",
        },
    }

    score, classification, reasons, details = analyze_behavior(telemetry)
    assert any("Synthetic mobile emulation" in r for r in reasons)
    assert score >= 60.0


def test_mobile_single_tap_human_allowed():
    """Verify that a genuine mobile single-tap (1 touchstart point + 1 click with tap_duration_ms) is allowed end-to-end without false positive."""
    chal_res = client.get("/api/challenge")
    assert chal_res.status_code == 200
    challenge = chal_res.json()["challenge"]

    telemetry = {
        "mouse_movements": [
            {"x": 195, "y": 540, "t": 1200, "r": 14.25, "f": 0.5, "source": "touch"},
        ],
        "clicks": [
            {"x": 195, "y": 540, "t": 1285, "r": 14.25, "source": "touch", "tap_duration_ms": 85.0},
        ],
        "keystrokes": [],
        "scrolls": [],
        "browser": {
            "webdriver": False,
            "screen_width": 390,
            "screen_height": 844,
            "touch_supported": True,
            "max_touch_points": 5,
            "device_pixel_ratio": 3.0,
            "webgl_renderer": "Apple GPU",
            "motion_variance": 0.0124,
            "plugins_length": 0,
            "languages": "tr-TR,tr,en-US",
        },
    }

    envelope = {
        "challenge": challenge,
        "telemetry": telemetry,
        "created_at": int(time.time() * 1000),
    }
    token_str = base64.b64encode(json.dumps(envelope).encode("utf-8")).decode("utf-8")

    res = client.post("/api/score", json={"token": token_str})
    assert res.status_code == 200
    data = res.json()
    assert data["status"] == "success"
    assert data["classification"] == "Human"
    assert data["bot_score"] < 35.0


def test_mobile_webview_zero_radius_with_touch_source_allowed():
    """Verify that iOS/WebView browsers reporting r=0.0 with source='touch' are not penalized as missing touch radius."""
    telemetry = {
        "mouse_movements": [
            {"x": 200, "y": 400, "t": 1000, "r": 0.0, "f": 0.0, "source": "touch"},
            {"x": 202, "y": 405, "t": 1020, "r": 0.0, "f": 0.0, "source": "touch"},
        ],
        "clicks": [
            {"x": 202, "y": 405, "t": 1095, "r": 0.0, "source": "touch", "tap_duration_ms": 95.0},
        ],
        "keystrokes": [],
        "scrolls": [],
        "browser": {
            "webdriver": False,
            "screen_width": 393,
            "screen_height": 852,
            "touch_supported": True,
            "max_touch_points": 5,
            "device_pixel_ratio": 3.0,
            "webgl_renderer": "Apple GPU",
            "motion_variance": 0.0085,
            "plugins_length": 0,
            "languages": "tr-TR,tr",
        },
    }

    score, classification, reasons, details = analyze_behavior(telemetry)
    assert classification == "Human"
    assert score < 30.0
    assert details["features"]["touch_event_count"] >= 2


def test_mobile_android_ime_soft_keyboard_allowed():
    """Verify that Android Gboard / virtual IME keystrokes ('Unidentified' with <15ms synthetic dwell) are not flagged as robotic keystrokes."""
    t0 = 1000
    # Virtual keyboard fires keydown + keyup within 2-4ms with key='Unidentified', but human flight intervals
    flight_offsets = [0, 85, 230, 480, 565, 720, 1050, 1190]
    keystrokes = []
    for idx, offset in enumerate(flight_offsets):
        down_t = t0 + offset
        up_t = down_t + 3 + (idx % 2)  # 3-4ms synthetic IME dwell
        keystrokes.append({"key": "Unidentified", "type": "down", "t": down_t})
        keystrokes.append({"key": "Unidentified", "type": "up", "t": up_t})

    telemetry = {
        "mouse_movements": [
            {"x": 180, "y": 300, "t": 900, "r": 11.4, "f": 0.4, "source": "touch"},
        ],
        "clicks": [
            {"x": 180, "y": 300, "t": 975, "r": 11.4, "source": "touch", "tap_duration_ms": 75.0},
        ],
        "keystrokes": keystrokes,
        "scrolls": [],
        "browser": {
            "webdriver": False,
            "screen_width": 412,
            "screen_height": 915,
            "touch_supported": True,
            "max_touch_points": 10,
            "device_pixel_ratio": 2.625,
            "webgl_renderer": "Adreno (TM) 740",
            "motion_variance": 0.015,
            "plugins_length": 0,
            "languages": "tr-TR,tr",
        },
    }

    score, classification, reasons, details = analyze_behavior(telemetry)
    assert classification == "Human"
    assert score < 35.0
    assert not any("Keystroke dynamics mismatch" in r for r in reasons)


def test_mobile_swipe_then_distant_tap_allowed():
    """Verify that flick-scrolling (accelerating swipe) followed by tapping a distant button does not trigger Fitts or Click-to-Cursor false positives."""
    # User swipes upward from y=650 to y=250 (accelerating flick), then taps a button at (310, 580)
    swipe_points = [
        {"x": 200, "y": 650, "t": 1000, "r": 12.1, "source": "touch"},
        {"x": 202, "y": 620, "t": 1020, "r": 12.4, "source": "touch"},
        {"x": 205, "y": 570, "t": 1040, "r": 12.8, "source": "touch"},
        {"x": 207, "y": 500, "t": 1060, "r": 12.5, "source": "touch"},
        {"x": 210, "y": 410, "t": 1080, "r": 11.9, "source": "touch"},
        {"x": 212, "y": 300, "t": 1100, "r": 11.2, "source": "touch"},
        # Then user touches button at (310, 580)
        {"x": 310, "y": 580, "t": 1600, "r": 13.1, "source": "touch"},
    ]
    telemetry = {
        "mouse_movements": swipe_points,
        "clicks": [
            {"x": 310, "y": 580, "t": 1690, "r": 13.1, "source": "touch", "tap_duration_ms": 90.0},
        ],
        "keystrokes": [],
        "scrolls": [{"deltaY": 350, "t": 1120}],
        "browser": {
            "webdriver": False,
            "screen_width": 390,
            "screen_height": 844,
            "touch_supported": True,
            "max_touch_points": 5,
            "device_pixel_ratio": 3.0,
            "webgl_renderer": "Apple GPU",
            "motion_variance": 0.021,
            "plugins_length": 0,
            "languages": "tr-TR,tr",
        },
    }

    score, classification, reasons, details = analyze_behavior(telemetry)
    assert classification == "Human"
    assert score < 35.0
    assert not any("Fitts's Law violation" in r for r in reasons)
    assert not any("Click-to-Cursor violation" in r for r in reasons)


def test_mobile_gpu_emulator_mismatch_blocked():
    """Verify that desktop/headless GPU renderers (SwiftShader, NVIDIA) spoofing a mobile touch viewport are blocked."""
    telemetry = {
        "mouse_movements": [
            {"x": 180, "y": 400, "t": 1000, "r": 10.0, "source": "touch"},
        ],
        "clicks": [
            {"x": 180, "y": 400, "t": 1002, "r": 10.0, "source": "touch", "tap_duration_ms": 2.0},
        ],
        "keystrokes": [],
        "scrolls": [],
        "browser": {
            "webdriver": False,
            "screen_width": 390,
            "screen_height": 844,
            "touch_supported": True,
            "max_touch_points": 5,
            "device_pixel_ratio": 3.0,
            "webgl_renderer": "ANGLE (NVIDIA, NVIDIA GeForce RTX 4090 Direct3D11 vs_5_0 ps_5_0)",
            "motion_variance": 0.0,
            "plugins_length": 0,
            "languages": "en-US,en",
        },
    }

    score, classification, reasons, details = analyze_behavior(telemetry)
    assert classification == "Bot"
    assert score >= 85.0
    assert details["features"]["is_mobile_gpu_mismatch"] is True
    assert any("Synthetic mobile emulator detected" in r for r in reasons)
    assert any("Superhuman instantaneous touch tap detected" in r for r in reasons)

