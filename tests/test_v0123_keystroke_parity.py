"""
v0.12.3 K2: Rust/Python keystroke event-pairing parity tests.

Verifies exact feature parity (< 1e-5) between native Rust core and Python fallback
for crafted/mixed keystroke event streams: mixed typed + untyped events, orphan 'up'
events with 'up'/'down'/'duration_ms' fields, unknown event types, non-string keys,
and boolean timestamps.
"""

from __future__ import annotations

import math

import pytest

import synapse_shield.features as feat_mod
from synapse_shield.features import extract_features


def _assert_keystroke_parity(keystrokes: list) -> None:
    tel = {
        "browser": {"webdriver": False, "screen_width": 1920, "screen_height": 1080, "plugins_length": 3},
        "keystrokes": keystrokes,
    }
    rs = extract_features(tel, force_python=False)
    py = extract_features(tel, force_python=True)

    keys = (
        "key_count",
        "avg_dwell_time",
        "dwell_time_var",
        "avg_flight_time",
        "flight_time_var",
        "key_interval_avg",
        "key_interval_var",
        "digraph_entropy",
        "keystroke_score",
    )
    for k in keys:
        if isinstance(py[k], float):
            assert math.isclose(rs[k], py[k], rel_tol=1e-5, abs_tol=1e-5), (
                f"Parity mismatch on {k}: rs={rs[k]} py={py[k]}"
            )
        else:
            assert rs[k] == py[k], f"Parity mismatch on {k}: rs={rs[k]} py={py[k]}"


@pytest.mark.skipif(not feat_mod.HAS_RUST_CORE, reason="Rust core required for parity verification")
@pytest.mark.parametrize(
    "keystrokes",
    [
        # 1. Mixed typed ('down'/'up') and untyped (down+up) events
        [
            {"type": "down", "key": "a", "t": 100.0},
            {"type": "up", "key": "a", "t": 180.0},
            {"key": "b", "down": 250.0, "up": 320.0},
            {"key": "c", "t": 400.0, "duration_ms": 60.0},
        ],
        # 2. Orphan 'up' event carrying explicit 'up' and 'down' timestamps
        [
            {"type": "up", "key": "a", "t": 100.0, "down": 100.0, "up": 175.0},
            {"type": "up", "key": "b", "t": 260.0, "down": 260.0, "up": 340.0},
            {"type": "up", "key": "c", "t": 420.0, "down": 420.0, "up": 510.0},
        ],
        # 3. Unknown event type mixed with down/up
        [
            {"type": "down", "key": "a", "t": 100.0},
            {"type": "up", "key": "a", "t": 160.0},
            {"type": "press", "key": "b", "t": 240.0, "duration_ms": 70.0},
            {"type": "down", "key": "c", "t": 350.0},
            {"type": "up", "key": "c", "t": 420.0},
        ],
        # 4. Non-string key names (None, int) with down/up pairing
        [
            {"type": "down", "key": None, "t": 100.0},
            {"type": "up", "key": None, "t": 170.0},
            {"type": "down", "key": 42, "t": 250.0},
            {"type": "up", "key": 42, "t": 330.0},
            {"key": None, "down": 420.0, "up": 500.0},
        ],
        # 5. Boolean timestamps must be ignored identically
        [
            {"type": "down", "key": "a", "t": True},
            {"type": "down", "key": "a", "t": 100.0},
            {"type": "up", "key": "a", "t": 180.0},
            {"key": "b", "t": False, "up": 250.0},
            {"key": "c", "t": 300.0, "up": True},
        ],
        # 6. Orphan 'up' with 'up' != 't' and duration_ms
        [
            {"type": "up", "key": "a", "t": 100.0, "up": 190.0, "duration_ms": 80.0},
            {"type": "up", "key": "b", "t": 260.0, "up": 360.0, "duration_ms": 90.0},
            {"type": "up", "key": "c", "t": 440.0, "up": 520.0, "duration_ms": 75.0},
        ],
    ],
    ids=[
        "mixed_typed_untyped",
        "orphan_up_with_down_and_up",
        "unknown_event_type_mixed",
        "non_string_keys",
        "bool_timestamps",
        "orphan_up_distinct_up_and_t",
    ],
)
def test_keystroke_pairing_rust_python_parity(keystrokes: list) -> None:
    _assert_keystroke_parity(keystrokes)
