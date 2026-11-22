"""v0.12.0: Short-trace degenerate variance and derivative sample count tests.

Verifies that on short traces (below derivative sample threshold), rules whose
statistics are degenerate (4.C acceleration_var at N=3, 4.J curvature_rate_var at N=4,
and 4.D jerk at N<11) route their contribution to weak_trace_risk instead of hard blocking,
so the total risk is capped at 45.0 and details['short_trace_gated'] is set.
"""
import math

from synapse_shield.engine import (
    SHORT_TRACE_WEAK_RISK_CAP,
    analyze_behavior,
)

BROWSER = {
    "webdriver": False,
    "screen_width": 1920,
    "screen_height": 1080,
    "plugins_length": 5,
    "touch_supported": False,
}


def _trace_3pt():
    """3-point curved trace: distance ~45.6px > 30px, straightness ~0.9039 < 0.985.
    Single acceleration sample -> acceleration_var == 0.0 unconditionally.
    """
    return {
        "browser": dict(BROWSER),
        "mouse_movements": [
            {"x": 100.0, "y": 100.0, "t": 0.0},
            {"x": 120.0, "y": 115.0, "t": 18.0},
            {"x": 140.0, "y": 110.0, "t": 45.0},
        ],
        "clicks": [],
        "keystrokes": [],
        "scrolls": [],
    }


def _trace_4pt():
    """4-point gentle arc trace: distance ~45.9px > 30px, straightness ~0.9812 < 0.985.
    Single curvature rate sample (len(d_k) == 1) -> curvature_rate_var == 0.0,
    which triggers curvature_score = 0.90 (analytic Bezier) and rule 4.J.
    """
    r = 90.0
    angles = [0.0, 0.17, 0.34, 0.51]
    times = [0.0, 14.0, 31.0, 44.0]
    return {
        "browser": dict(BROWSER),
        "mouse_movements": [
            {"x": 100.0 + r * math.cos(a), "y": 100.0 + r * math.sin(a), "t": t}
            for a, t in zip(angles, times)
        ],
        "clicks": [],
        "keystrokes": [],
        "scrolls": [],
    }


def _trace_3pt_long_dist():
    """3-point curved trace with total_distance > 50px (e.g. 55px).
    Jerks has 0 samples -> avg_jerk == 0.0 < 0.00008, triggering rule 4.D in addition to 4.C.
    """
    return {
        "browser": dict(BROWSER),
        "mouse_movements": [
            {"x": 100.0, "y": 100.0, "t": 0.0},
            {"x": 125.0, "y": 120.0, "t": 20.0},
            {"x": 150.0, "y": 110.0, "t": 50.0},
        ],
        "clicks": [],
        "keystrokes": [],
        "scrolls": [],
    }


def test_3pt_degenerate_acceleration_variance_is_gated():
    """3-point human-like trace must NOT be hard-blocked by degenerate Rule 4.C."""
    tel = _trace_3pt()
    score, cls, reasons, details = analyze_behavior(tel)
    assert cls == "Human", f"Expected Human but got {cls} (score={score})"
    assert score <= SHORT_TRACE_WEAK_RISK_CAP
    assert details.get("short_trace_gated") is True
    assert any("Insufficient trajectory evidence" in r for r in reasons)


def test_4pt_degenerate_curvature_rate_variance_is_gated():
    """4-point human-like trace must NOT be hard-blocked by degenerate Rule 4.J."""
    tel = _trace_4pt()
    score, cls, reasons, details = analyze_behavior(tel)
    assert cls == "Human", f"Expected Human but got {cls} (score={score})"
    assert score <= SHORT_TRACE_WEAK_RISK_CAP
    assert details.get("short_trace_gated") is True
    assert any("Insufficient trajectory evidence" in r for r in reasons)


def test_3pt_missing_jerk_samples_is_gated():
    """3-point trace with distance > 50px must NOT be hard-blocked by 0-sample Rule 4.D."""
    tel = _trace_3pt_long_dist()
    score, cls, reasons, details = analyze_behavior(tel)
    assert cls == "Human", f"Expected Human but got {cls} (score={score})"
    assert score <= SHORT_TRACE_WEAK_RISK_CAP
    assert details.get("short_trace_gated") is True


def test_short_trace_exact_line_is_still_blocked():
    """Demir Kural: Mathematical exact straight line (straightness >= 0.9999) must NOT be gated."""
    tel = {
        "browser": dict(BROWSER),
        "mouse_movements": [
            {"x": 100.0 + i * 15.0, "y": 100.0 + i * 15.0, "t": i * 20.0}
            for i in range(4)
        ],
        "clicks": [],
        "keystrokes": [],
        "scrolls": [],
    }
    score, cls, _, details = analyze_behavior(tel)
    assert cls == "Bot"
    assert score >= 50.0


def test_hard_violation_webdriver_still_blocks():
    """Hard violation (webdriver=True) is never capped by short-trace gate."""
    tel = _trace_3pt()
    tel["browser"]["webdriver"] = True
    score, cls, reasons, details = analyze_behavior(tel)
    assert cls == "Bot"
    assert score >= 100.0
    assert any("navigator.webdriver" in r for r in reasons)
