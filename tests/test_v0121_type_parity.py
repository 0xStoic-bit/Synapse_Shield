"""
v0.12.1: Rust/Python Field-Type Parity Test Suite.
Validates that pure-Python feature extraction accepts and rejects the exact same
field types as the reference Rust parser (synapse_core_rs.extract_features_rs)
across mouse_movements, clicks, keystrokes, scrolls, and browser fields.
"""

import math
import pytest

import synapse_shield.features as feat_mod
from synapse_shield import synapse_core_rs
from synapse_shield.engine import analyze_behavior
from synapse_shield.features import extract_features

_MISSING = object()

_TYPE_VALUES = [
    ("int", 10),
    ("float", 10.5),
    ("str_num", "10"),
    ("str_alpha", "abc"),
    ("none", None),
    ("bool_true", True),
    ("missing", _MISSING),
    ("nan", float("nan")),
    ("inf", float("inf")),
    ("1e8", 1e8),
]


def _assert_full_parity(tel: dict, tol: float = 1e-5) -> tuple[dict, dict]:
    feat_rs = synapse_core_rs.extract_features_rs(tel)
    feat_py = extract_features(tel, force_python=True)

    assert feat_py["mouse_points"] == feat_rs["mouse_points"]
    assert feat_py["click_count"] == feat_rs["click_count"]
    assert feat_py["tap_count"] == feat_rs["tap_count"]
    assert math.isclose(feat_py["total_distance"], feat_rs["total_distance"], rel_tol=tol, abs_tol=tol)

    assert set(feat_py.keys()) == set(feat_rs.keys())
    for k, py_val in feat_py.items():
        rs_val = feat_rs[k]
        if isinstance(py_val, float):
            assert math.isfinite(py_val), f"Python '{k}' non-finite: {py_val}"
            assert math.isfinite(rs_val), f"Rust '{k}' non-finite: {rs_val}"
            assert math.isclose(py_val, rs_val, rel_tol=tol, abs_tol=tol), (
                f"Feature '{k}' mismatch: py={py_val} rs={rs_val}"
            )
        else:
            assert py_val == rs_val and type(py_val) is type(rs_val), (
                f"Feature '{k}' mismatch: py={py_val!r} rs={rs_val!r}"
            )
    return feat_rs, feat_py


@pytest.mark.skipif(not feat_mod.HAS_RUST_CORE, reason="Rust core required for parity verification")
@pytest.mark.parametrize("field", ["x", "y", "t", "r", "f", "source"])
@pytest.mark.parametrize("val_name,val", _TYPE_VALUES)
def test_mouse_movements_type_matrix(field, val_name, val):
    base = [
        {"x": 100.0, "y": 100.0, "t": 1000.0},
        {"x": 120.0, "y": 115.0, "t": 1020.0},
        {"x": 145.0, "y": 135.0, "t": 1045.0},
    ]
    probe = {"x": 180.0, "y": 160.0, "t": 1070.0, "r": 5.0, "f": 0.4, "source": "touch"}
    if val is _MISSING:
        probe.pop(field, None)
    else:
        probe[field] = val
    tel = {"mouse_movements": base + [probe], "browser": {"screen_width": 1920, "screen_height": 1080}}
    _assert_full_parity(tel)


@pytest.mark.skipif(not feat_mod.HAS_RUST_CORE, reason="Rust core required for parity verification")
@pytest.mark.parametrize("field", ["x", "y", "t", "r", "tap_duration_ms", "duration_ms", "source", "extra_num"])
@pytest.mark.parametrize("val_name,val", _TYPE_VALUES)
def test_clicks_type_matrix(field, val_name, val):
    click = {"x": 100.0, "y": 200.0, "t": 1000.0}
    if val is _MISSING:
        click.pop(field, None)
    else:
        click[field] = val
    tel = {"clicks": [click], "browser": {"screen_width": 1920, "screen_height": 1080}}
    _assert_full_parity(tel)


@pytest.mark.skipif(not feat_mod.HAS_RUST_CORE, reason="Rust core required for parity verification")
def test_clicks_tap_duration_precedence_and_extra_keys():
    # tap_duration_ms=None must invalidate the click even if duration_ms is valid
    _assert_full_parity({"clicks": [{"x": 10.0, "y": 20.0, "t": 100.0, "tap_duration_ms": None, "duration_ms": 50.0}]})
    # Valid tap_duration_ms short-circuits before duration_ms
    _assert_full_parity({"clicks": [{"x": 10.0, "y": 20.0, "t": 100.0, "tap_duration_ms": 50.0, "duration_ms": float("nan")}]})
    # Extra unknown non-finite key does not invalidate click in Rust
    _assert_full_parity({"clicks": [{"x": 10.0, "y": 20.0, "t": 100.0, "pressure": float("nan")}]})


@pytest.mark.skipif(not feat_mod.HAS_RUST_CORE, reason="Rust core required for parity verification")
@pytest.mark.parametrize("field", ["t", "down", "time", "up", "duration_ms", "key", "is_freq_digraph"])
@pytest.mark.parametrize("val_name,val", _TYPE_VALUES)
def test_keystrokes_type_matrix(field, val_name, val):
    k1 = {"key": "a", "t": 1000.0, "up": 1080.0}
    if val is _MISSING:
        k1.pop(field, None)
    else:
        k1[field] = val
    tel = {
        "keystrokes": [
            k1,
            {"key": "b", "t": 1200.0, "up": 1290.0},
            {"key": "c", "t": 1410.0, "up": 1500.0},
        ],
        "browser": {"screen_width": 1920, "screen_height": 1080},
    }
    _assert_full_parity(tel)


@pytest.mark.skipif(not feat_mod.HAS_RUST_CORE, reason="Rust core required for parity verification")
@pytest.mark.parametrize("field", ["x", "y", "t", "extra_num"])
@pytest.mark.parametrize("val_name,val", _TYPE_VALUES)
def test_scrolls_dict_type_matrix(field, val_name, val):
    s = {"x": 10.0, "y": 20.0, "t": 1000.0}
    if val is _MISSING:
        s.pop(field, None)
    else:
        s[field] = val
    _assert_full_parity({"scrolls": [s]})


@pytest.mark.skipif(not feat_mod.HAS_RUST_CORE, reason="Rust core required for parity verification")
@pytest.mark.parametrize("val_name,val", [item for item in _TYPE_VALUES if item[0] != "missing"])
def test_scrolls_scalar_type_matrix(val_name, val):
    _assert_full_parity({"scrolls": [val]})


@pytest.mark.skipif(not feat_mod.HAS_RUST_CORE, reason="Rust core required for parity verification")
@pytest.mark.parametrize(
    "field",
    [
        "screen_width",
        "screen_height",
        "max_touch_points",
        "plugins_length",
        "device_pixel_ratio",
        "motion_variance",
        "webdriver",
        "touch_supported",
    ],
)
@pytest.mark.parametrize("val_name,val", _TYPE_VALUES)
def test_browser_type_matrix(field, val_name, val):
    browser = {"screen_width": 1920, "screen_height": 1080, "touch_supported": False}
    if val is _MISSING:
        browser.pop(field, None)
    else:
        browser[field] = val
    _assert_full_parity({"browser": browser, "mouse_movements": [{"x": 1.0, "y": 2.0, "t": 10.0}]})


@pytest.mark.skipif(not feat_mod.HAS_RUST_CORE, reason="Rust core required for parity verification")
def test_linear_bot_string_radius_end_to_end():
    """Linear bot with string radius r='0.0' must yield identical score and classification."""
    moves_str_r = [
        {"x": 100.0 + i * 10.0, "y": 100.0 + i * 10.0, "t": 1000.0 + i * 20.0, "r": "0.0"}
        for i in range(15)
    ]
    tel = {
        "browser": {
            "webdriver": False,
            "screen_width": 1920,
            "screen_height": 1080,
            "plugins_length": 3,
            "touch_supported": False,
        },
        "mouse_movements": moves_str_r,
        "clicks": [],
        "keystrokes": [
            {"key": "a", "down": 1000.0, "up": 1080.0},
            {"key": "b", "down": 1200.0, "up": 1310.0},
            {"key": "c", "down": 1450.0, "up": 1540.0},
        ],
        "scrolls": [],
    }
    _assert_full_parity(tel)

    orig_rust = feat_mod.HAS_RUST_CORE
    try:
        feat_mod.HAS_RUST_CORE = True
        score_rs, cls_rs, _, _ = analyze_behavior(tel)
        feat_mod.HAS_RUST_CORE = False
        score_py, cls_py, _, _ = analyze_behavior(tel)
    finally:
        feat_mod.HAS_RUST_CORE = orig_rust

    assert score_rs == score_py
    assert cls_rs == cls_py
