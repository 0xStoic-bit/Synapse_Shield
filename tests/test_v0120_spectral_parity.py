"""
v0.12.0: Spectral features optimization verification.
Tests:
  1. Equality between optimized Rust twiddle DFT and direct DFT within 1e-9 on 200 seeded random traces.
  2. Mathematical parity between Rust core and Python fallback (np.fft based) within 1e-5.
  3. Spectral metrics remain strictly finite under all conditions.
"""

import math
import random
import pytest

from synapse_shield.features import extract_features

try:
    from synapse_shield import synapse_core_rs
    HAS_RUST = synapse_core_rs is not None
except ImportError:
    HAS_RUST = False


def _direct_dft_spectral(velocities: list[float], avg_vel: float) -> tuple[float, float]:
    """Reference direct DFT implementation (the unoptimized mathematical baseline)."""
    n = len(velocities)
    if n < 8:
        return 0.0, 1.0

    num_freqs = n // 2 + 1
    v_centered = [v - avg_vel for v in velocities]

    psd = []
    for k in range(num_freqs):
        re = 0.0
        im = 0.0
        angle_factor = 2.0 * math.pi * k / n
        for t, val in enumerate(v_centered):
            angle = angle_factor * t
            re += val * math.cos(angle)
            im -= val * math.sin(angle)
        psd.append(re * re + im * im)

    ac_psd = psd[1:] if len(psd) > 1 else psd
    total_power = sum(ac_psd)

    if total_power > 1e-9:
        max_power = max(ac_psd)
        purity = max_power / total_power

        entropy = 0.0
        for val in ac_psd:
            p = val / total_power
            if p > 1e-12:
                entropy -= p * math.log2(p)

        max_entropy = math.log2(len(ac_psd)) if len(ac_psd) > 1 else 1.0
        spectral_entropy = entropy / max_entropy if max_entropy > 0.0 else 0.0
        return purity, spectral_entropy
    else:
        return 0.0, 1.0


@pytest.mark.skipif(not HAS_RUST, reason="Rust core required for the spectral parity check")
def test_spectral_direct_dft_equality_200_seeded_traces():
    """Verify spectral_purity and spectral_entropy match direct DFT within 1e-9 on 200 seeded traces."""
    rng = random.Random(20261122)

    for iteration in range(200):
        n_points = rng.randint(4, 300)
        t_base = rng.uniform(100.0, 10000.0)
        x_base = rng.uniform(10.0, 1000.0)
        y_base = rng.uniform(10.0, 1000.0)

        moves = []
        t_curr = t_base
        x_curr = x_base
        y_curr = y_base

        for i in range(n_points):
            dt = rng.uniform(8.0, 40.0)
            dx = rng.uniform(-15.0, 25.0)
            dy = rng.uniform(-15.0, 25.0)
            t_curr += dt
            x_curr += dx
            y_curr += dy
            moves.append({"x": x_curr, "y": y_curr, "t": t_curr})

        tel = {
            "mouse_movements": moves,
            "clicks": [],
            "keystrokes": [],
            "scrolls": [],
            "browser": {"screen_width": 1920, "screen_height": 1080},
        }

        # 1. Rust optimized feature extraction
        feat_rs = synapse_core_rs.extract_features_rs(tel)

        # Compute velocities as kinematics.rs does
        velocities = []
        for i in range(1, len(moves)):
            dt = moves[i]["t"] - moves[i - 1]["t"]
            if dt > 0.0:
                dx = moves[i]["x"] - moves[i - 1]["x"]
                dy = moves[i]["y"] - moves[i - 1]["y"]
                dist = math.hypot(dx, dy)
                velocities.append(dist / dt)

        avg_vel = sum(velocities) / len(velocities) if velocities else 0.0
        ref_purity, ref_entropy = _direct_dft_spectral(velocities, avg_vel)

        rs_purity = feat_rs["spectral_purity"]
        rs_entropy = feat_rs["spectral_entropy"]

        assert math.isfinite(rs_purity), f"Rust spectral_purity is non-finite: {rs_purity}"
        assert math.isfinite(rs_entropy), f"Rust spectral_entropy is non-finite: {rs_entropy}"

        # Bound requirement: <= 1e-9
        diff_purity = abs(rs_purity - ref_purity)
        diff_entropy = abs(rs_entropy - ref_entropy)

        assert diff_purity <= 1e-9, (
            f"Iteration {iteration} ({n_points} pts): spectral_purity diff {diff_purity:.2e} > 1e-9 (rs={rs_purity}, ref={ref_purity})"
        )
        assert diff_entropy <= 1e-9, (
            f"Iteration {iteration} ({n_points} pts): spectral_entropy diff {diff_entropy:.2e} > 1e-9 (rs={rs_entropy}, ref={ref_entropy})"
        )


@pytest.mark.skipif(not HAS_RUST, reason="Rust core required for the spectral parity check")
def test_spectral_python_fallback_parity_200_seeded_traces():
    """Verify spectral_purity and spectral_entropy match Python fallback within 1e-5 on 200 seeded traces."""
    rng = random.Random(133742)

    for iteration in range(200):
        n_points = rng.randint(4, 300)
        t_base = rng.uniform(500.0, 50000.0)
        x_base = rng.uniform(0.0, 1920.0)
        y_base = rng.uniform(0.0, 1080.0)

        moves = []
        t_curr = t_base
        x_curr = x_base
        y_curr = y_base

        for i in range(n_points):
            t_curr += rng.uniform(10.0, 32.0)
            x_curr += rng.uniform(-12.0, 18.0)
            y_curr += rng.uniform(-10.0, 16.0)
            moves.append({"x": x_curr, "y": y_curr, "t": t_curr})

        tel = {
            "mouse_movements": moves,
            "clicks": [],
            "keystrokes": [],
            "scrolls": [],
            "browser": {"screen_width": 1920, "screen_height": 1080},
        }

        feat_rs = synapse_core_rs.extract_features_rs(tel)
        feat_py = extract_features(tel, force_python=True)

        rs_purity = feat_rs["spectral_purity"]
        py_purity = feat_py["spectral_purity"]
        rs_entropy = feat_rs["spectral_entropy"]
        py_entropy = feat_py["spectral_entropy"]

        assert math.isclose(rs_purity, py_purity, rel_tol=1e-5, abs_tol=1e-5), (
            f"Iteration {iteration}: spectral_purity mismatch rs={rs_purity}, py={py_purity}"
        )
        assert math.isclose(rs_entropy, py_entropy, rel_tol=1e-5, abs_tol=1e-5), (
            f"Iteration {iteration}: spectral_entropy mismatch rs={rs_entropy}, py={py_entropy}"
        )


def test_spectral_edge_cases():
    """Verify edge cases: empty moves, single move, straight lines."""
    for n in [0, 1, 2, 3]:
        moves = [{"x": float(i * 10), "y": 0.0, "t": float(i * 10)} for i in range(n)]
        tel = {"mouse_movements": moves, "clicks": [], "keystrokes": [], "scrolls": [], "browser": {}}
        feat_py = extract_features(tel, force_python=True)
        assert feat_py["spectral_purity"] == 0.0
        assert feat_py["spectral_entropy"] == 1.0

        if HAS_RUST:
            feat_rs = synapse_core_rs.extract_features_rs(tel)
            assert feat_rs["spectral_purity"] == 0.0
            assert feat_rs["spectral_entropy"] == 1.0
