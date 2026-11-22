"""
v0.12.0: Rust/Python Parse-Boundary Parity Test Suite
Validates strict parse-boundary parity between native Rust core and Python fallback
for missing/null/non-object browser fields, non-finite telemetry numeric values,
and coordinate bounds.
"""

import math
import random
import pytest

import synapse_shield.features as feat_mod
from synapse_shield.engine import analyze_behavior
from synapse_shield.features import extract_features


def _run_both(telemetry):
    """Run extract_features and analyze_behavior in both Rust and Python modes."""
    # Features
    feat_rs = extract_features(telemetry, force_python=False)
    feat_py = extract_features(telemetry, force_python=True)

    # Behavior
    orig_rust = feat_mod.HAS_RUST_CORE
    try:
        feat_mod.HAS_RUST_CORE = True
        score_rs, cls_rs, reasons_rs, _ = analyze_behavior(telemetry)
        feat_mod.HAS_RUST_CORE = False
        score_py, cls_py, reasons_py, _ = analyze_behavior(telemetry)
    finally:
        feat_mod.HAS_RUST_CORE = orig_rust

    return feat_rs, feat_py, (score_rs, cls_rs), (score_py, cls_py)


def _assert_features_parity(feat_rs, feat_py, tol=1e-5):
    """Assert all keys match, all values finite, and values within tolerance."""
    assert set(feat_rs.keys()) == set(feat_py.keys()), "Feature keys mismatch"
    for k, py_val in feat_py.items():
        rs_val = feat_rs[k]
        if isinstance(py_val, float):
            assert math.isfinite(py_val), f"Python feature '{k}' is non-finite: {py_val}"
            assert math.isfinite(rs_val), f"Rust feature '{k}' is non-finite: {rs_val}"
            assert math.isclose(py_val, rs_val, rel_tol=tol, abs_tol=tol), (
                f"Mismatch on float '{k}': py={py_val}, rs={rs_val}, diff={abs(py_val - rs_val)}"
            )
        else:
            assert py_val == rs_val, f"Mismatch on '{k}': py={py_val}, rs={rs_val}"


def _make_human_trace(n_points=80):
    """Generate realistic 80-point human-like trajectory."""
    moves = []
    for i in range(n_points):
        t = i * 16.0 + (i % 3) * 1.5
        x = 100.0 + i * 3.2 + ((i * 7) % 5) * 0.8
        y = 150.0 + i * 2.1 + ((i * 11) % 7) * 0.9
        moves.append({"x": x, "y": y, "t": t})
    clicks = [{"x": moves[-1]["x"], "y": moves[-1]["y"], "t": moves[-1]["t"] + 25.0}]
    return moves, clicks


@pytest.mark.skipif(not feat_mod.HAS_RUST_CORE, reason="Rust core required for parity verification")
def test_missing_browser_key():
    """Fact (a): telemetry without a 'browser' key must give identical (score, cls) and screen_valid=False."""
    moves, clicks = _make_human_trace(80)
    tel = {"mouse_movements": moves, "clicks": clicks}

    feat_rs, feat_py, dec_rs, dec_py = _run_both(tel)

    assert feat_rs["screen_valid"] is False, f"Rust screen_valid must be False for missing browser, got {feat_rs['screen_valid']}"
    assert feat_py["screen_valid"] is False, f"Python screen_valid must be False for missing browser, got {feat_py['screen_valid']}"
    assert feat_rs["screen_width"] == 0.0
    assert feat_py["screen_width"] == 0.0

    _assert_features_parity(feat_rs, feat_py)
    assert dec_rs == dec_py, f"Decision mismatch for missing browser: rs={dec_rs}, py={dec_py}"


@pytest.mark.skipif(not feat_mod.HAS_RUST_CORE, reason="Rust core required for parity verification")
@pytest.mark.parametrize("bad_browser", [None, [], "not_a_dict", 42, {}])
def test_null_or_non_object_browser(bad_browser):
    """Fact (b): null, empty, or non-object browser must behave as empty browser (screen invalid)."""
    moves, clicks = _make_human_trace(80)
    tel = {"mouse_movements": moves, "clicks": clicks, "browser": bad_browser}

    feat_rs, feat_py, dec_rs, dec_py = _run_both(tel)

    assert feat_rs["screen_valid"] is False
    assert feat_py["screen_valid"] is False
    assert feat_rs["screen_width"] == 0.0
    assert feat_py["screen_width"] == 0.0

    _assert_features_parity(feat_rs, feat_py)
    assert dec_rs == dec_py, f"Decision mismatch for browser={bad_browser}: rs={dec_rs}, py={dec_py}"


@pytest.mark.skipif(not feat_mod.HAS_RUST_CORE, reason="Rust core required for parity verification")
@pytest.mark.parametrize("inf_val", [float("inf"), float("-inf"), float("nan")])
def test_keystrokes_non_finite_up_duration(inf_val):
    """Fact (c): keystroke up/duration_ms with NaN/Inf must not diverge between Rust and Python."""
    tel = {
        "browser": {"screen_width": 1920, "screen_height": 1080},
        "keystrokes": [
            {"key": "a", "down": 100.0, "up": inf_val},
            {"key": "b", "down": 220.0, "up": inf_val},
            {"key": "c", "down": 340.0, "duration_ms": inf_val},
            {"key": "d", "down": 460.0, "up": 510.0},
            {"key": "e", "down": 580.0, "up": 630.0},
        ],
    }

    feat_rs, feat_py, dec_rs, dec_py = _run_both(tel)

    _assert_features_parity(feat_rs, feat_py)
    assert dec_rs == dec_py, f"Decision mismatch for inf_val={inf_val}: rs={dec_rs}, py={dec_py}"


@pytest.mark.skipif(not feat_mod.HAS_RUST_CORE, reason="Rust core required for parity verification")
@pytest.mark.parametrize("extreme_coord", [1e300, -1e300, 1e8, -1e8, float("inf"), float("-inf"), float("nan")])
def test_coordinates_extreme_and_non_finite(extreme_coord):
    """Fact (d): extreme (>1e7) or non-finite coordinates must not raise or produce NaN/Inf features."""
    moves, clicks = _make_human_trace(20)
    # Inject extreme coord in middle
    moves.append({"x": extreme_coord, "y": 200.0, "t": 400.0})
    moves.append({"x": 200.0, "y": extreme_coord, "t": 420.0})
    for i in range(10):
        moves.append({"x": 210.0 + i * 5.0, "y": 210.0 + i * 5.0, "t": 440.0 + i * 16.0})

    tel = {
        "browser": {"screen_width": 1920, "screen_height": 1080},
        "mouse_movements": moves,
        "clicks": clicks,
    }

    feat_rs, feat_py, dec_rs, dec_py = _run_both(tel)

    _assert_features_parity(feat_rs, feat_py)
    assert dec_rs == dec_py, f"Decision mismatch for extreme_coord={extreme_coord}: rs={dec_rs}, py={dec_py}"


@pytest.mark.skipif(not feat_mod.HAS_RUST_CORE, reason="Rust core required for parity verification")
def test_differential_fuzz_seeded_300():
    """Differential fuzz of >= 300 random payloads with corrupted / missing fields asserting parity."""
    rng = random.Random(42)

    browser_variants = [
        None,
        [],
        {},
        "invalid",
        42,
        {"screen_width": 1920, "screen_height": 1080},
        {"screen_width": 0, "screen_height": 0},
        {"screen_width": -100, "screen_height": 800},
        {"screen_width": float("nan"), "screen_height": 1080},
        {"screen_width": float("inf"), "screen_height": 1080},
        {"screen_width": 1920, "screen_height": 1080, "webdriver": True},
        {"screen_width": 1920, "screen_height": 1080, "webdriver": "false"},
        {"screen_width": 1920, "screen_height": 1080, "max_touch_points": float("nan")},
        {"screen_width": 1920, "screen_height": 1080, "device_pixel_ratio": float("inf")},
    ]

    corruptions = [float("nan"), float("inf"), float("-inf"), 1e300, -1e300, 1e8, -1e8, 1e7 + 1, -(1e7 + 1)]

    for iteration in range(320):
        n_points = rng.randint(5, 50)
        moves = []
        base_t = rng.uniform(100.0, 10000.0)
        base_x = rng.uniform(0.0, 1920.0)
        base_y = rng.uniform(0.0, 1080.0)

        for i in range(n_points):
            pt = {
                "x": base_x + i * rng.uniform(-10.0, 15.0),
                "y": base_y + i * rng.uniform(-10.0, 15.0),
                "t": base_t + i * rng.uniform(8.0, 32.0),
            }
            if rng.random() < 0.2:
                pt["r"] = rng.choice([rng.uniform(0.1, 50.0), rng.choice(corruptions)])
            if rng.random() < 0.2:
                pt["f"] = rng.choice([rng.uniform(0.1, 1.0), rng.choice(corruptions)])
            if rng.random() < 0.15:
                # Corrupt one field
                field = rng.choice(["x", "y", "t"])
                pt[field] = rng.choice(corruptions)
            moves.append(pt)

        # Keystrokes
        keystrokes = []
        n_keys = rng.randint(0, 15)
        for i in range(n_keys):
            k_down = base_t + i * rng.uniform(50.0, 200.0)
            k_dwell = rng.uniform(20.0, 120.0)
            k = {
                "key": rng.choice(["a", "b", "c", "d", "e", "enter", "space"]),
                "down": k_down,
                "up": k_down + k_dwell,
            }
            if rng.random() < 0.2:
                k["duration_ms"] = k_dwell
            if rng.random() < 0.2:
                field = rng.choice(["down", "up", "duration_ms", "t"])
                k[field] = rng.choice(corruptions)
            keystrokes.append(k)

        # Clicks
        clicks = []
        if rng.random() < 0.7:
            for _ in range(rng.randint(1, 4)):
                c = {
                    "x": base_x + rng.uniform(-50.0, 50.0),
                    "y": base_y + rng.uniform(-50.0, 50.0),
                    "t": base_t + rng.uniform(10.0, 500.0),
                }
                if rng.random() < 0.2:
                    c["tap_duration_ms"] = rng.choice([rng.uniform(10.0, 300.0), rng.choice(corruptions)])
                if rng.random() < 0.15:
                    c["r"] = rng.choice(corruptions)
                clicks.append(c)

        # Scrolls
        scrolls = []
        if rng.random() < 0.5:
            for _ in range(rng.randint(1, 5)):
                s = {"t": base_t + rng.uniform(10.0, 500.0), "y": rng.uniform(0.0, 500.0)}
                if rng.random() < 0.2:
                    s["y"] = rng.choice(corruptions)
                scrolls.append(s)

        tel = {
            "mouse_movements": moves,
            "keystrokes": keystrokes,
            "clicks": clicks,
            "scrolls": scrolls,
        }
        if rng.random() < 0.9:
            tel["browser"] = rng.choice(browser_variants)

        feat_rs, feat_py, dec_rs, dec_py = _run_both(tel)
        _assert_features_parity(feat_rs, feat_py, tol=1e-4)
        assert dec_rs == dec_py, f"Iteration {iteration} decision mismatch: rs={dec_rs}, py={dec_py}, tel_keys={list(tel.keys())}"
