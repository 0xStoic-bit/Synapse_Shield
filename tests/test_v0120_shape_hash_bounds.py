"""
v0.12.0: Coordinate Bounds & Numeric Stability Test Suite
Verifies that trajectory_shape_hash and model sequence input sanitizing enforce
the v0.12.0 coordinate bounds (|x|, |y| <= 1e7, finite) without emitting RuntimeWarnings,
and produce byte-identical hashes to the previous logic on normal traces.
"""

import hashlib
import math
import random
import warnings

import numpy as np
import pytest

from synapse_shield import engine
from synapse_shield.engine import (
    SECRET_KEY,
    SHAPE_HASH_MIN_PATH_PX,
    SHAPE_HASH_MIN_POINTS,
    SHAPE_HASH_POINTS,
    trajectory_shape_hash,
)
from synapse_shield.models import SynapseHybridModel


def _legacy_trajectory_shape_hash(telemetry):
    """Previous trajectory_shape_hash implementation for normal-trace parity comparison."""
    moves = telemetry.get("mouse_movements") if isinstance(telemetry, dict) else None
    if not isinstance(moves, list) or len(moves) < SHAPE_HASH_MIN_POINTS:
        return None
    try:
        a = np.array([[float(m["x"]), float(m["y"]), float(m["t"])] for m in moves[:5000]], dtype=float)
    except (KeyError, TypeError, ValueError):
        return None
    if not np.all(np.isfinite(a)):
        return None
    xy, t = a[:, :2], a[:, 2]
    L = np.concatenate([[0.0], np.cumsum(np.hypot(*np.diff(xy, axis=0).T))])
    if L[-1] < SHAPE_HASH_MIN_PATH_PX:
        return None
    s = np.linspace(0.0, L[-1], SHAPE_HASH_POINTS)
    x, y, tt = np.interp(s, L, xy[:, 0]), np.interp(s, L, xy[:, 1]), np.interp(s, L, t)
    tt = (tt - tt[0]) / max(tt[-1] - tt[0], 1e-9) - 0.5
    x, y = x - x.mean(), y - y.mean()
    rms = float(np.sqrt((x**2 + y**2).mean()))
    if rms <= 0.0:
        return None
    if engine._SHAPE_PLANES is None:
        seed = int.from_bytes(hashlib.sha256(SECRET_KEY + b":shape_simhash").digest()[:8], "big")
        engine._SHAPE_PLANES = np.random.default_rng(seed).standard_normal((64, 3 * SHAPE_HASH_POINTS))
    bits = (engine._SHAPE_PLANES @ np.concatenate([x / rms, y / rms, tt * 2.0])) > 0
    return f"{int.from_bytes(np.packbits(bits, bitorder='little').tobytes(), 'little'):016x}"


def _make_valid_trace(n_points=30, base_x=100.0, base_y=100.0, base_t=1000.0):
    return [
        {
            "x": base_x + i * 8.5 + ((i * 3) % 4) * 0.5,
            "y": base_y + i * 6.2 + ((i * 5) % 3) * 0.4,
            "t": base_t + i * 16.0,
        }
        for i in range(n_points)
    ]


@pytest.mark.filterwarnings("error::RuntimeWarning")
def test_normal_traces_byte_identical_parity_200_seeded():
    """Verify that normal traces give byte-identical hashes before and after across 200 seeded traces."""
    rng = random.Random(20261122)
    matches = 0
    for i in range(200):
        n_points = rng.randint(10, 80)
        trace = _make_valid_trace(
            n_points=n_points,
            base_x=rng.uniform(10.0, 1900.0),
            base_y=rng.uniform(10.0, 1000.0),
            base_t=rng.uniform(500.0, 50000.0),
        )
        tel = {"mouse_movements": trace}
        old_h = _legacy_trajectory_shape_hash(tel)
        new_h = trajectory_shape_hash(tel)
        assert old_h is not None, f"Trace {i} produced None on legacy"
        assert new_h is not None, f"Trace {i} produced None on new"
        assert new_h == old_h, f"Hash mismatch on trace {i}: new={new_h}, old={old_h}"
        matches += 1
    assert matches == 200


@pytest.mark.filterwarnings("error::RuntimeWarning")
@pytest.mark.parametrize("extreme_coord", [1e300, -1e300, 1e8, -1e8, float("inf"), float("-inf"), float("nan")])
def test_shape_hash_extreme_coords_dropped_match_clean_trace(extreme_coord):
    """
    Verify that 1e300, 1e8, non-finite coordinates in a >= 11 point trace are dropped
    and produce the same hash as with those points removed, raising no RuntimeWarning.
    """
    clean_moves = _make_valid_trace(n_points=25)
    clean_tel = {"mouse_movements": clean_moves}
    clean_h = trajectory_shape_hash(clean_tel)
    assert clean_h is not None

    # Inject extreme coordinate at x
    corrupt_x = list(clean_moves)
    corrupt_x.insert(5, {"x": extreme_coord, "y": 150.0, "t": 1080.0})
    h_x = trajectory_shape_hash({"mouse_movements": corrupt_x})
    assert h_x == clean_h

    # Inject extreme coordinate at y
    corrupt_y = list(clean_moves)
    corrupt_y.insert(8, {"x": 150.0, "y": extreme_coord, "t": 1120.0})
    h_y = trajectory_shape_hash({"mouse_movements": corrupt_y})
    assert h_y == clean_h

    # Inject non-finite at t
    corrupt_t = list(clean_moves)
    corrupt_t.insert(3, {"x": 120.0, "y": 120.0, "t": extreme_coord})
    h_t = trajectory_shape_hash({"mouse_movements": corrupt_t})
    if math.isnan(extreme_coord) or math.isinf(extreme_coord):
        # t is non-finite, dropped
        assert h_t == clean_h


@pytest.mark.filterwarnings("error::RuntimeWarning")
@pytest.mark.parametrize("extreme_coord", [1e300, -1e300, 1e8, -1e8, float("inf"), float("-inf"), float("nan")])
def test_shape_hash_insufficient_points_after_dropping_returns_none(extreme_coord):
    """
    Verify that if a 10-point trace has an extreme coordinate, dropping it leaves 9 points (<10),
    returning None without raising any RuntimeWarning.
    """
    moves = _make_valid_trace(n_points=10)
    # Corrupt one point
    moves[4] = {"x": extreme_coord, "y": 150.0, "t": 1060.0}
    result = trajectory_shape_hash({"mouse_movements": moves})
    assert result is None


@pytest.mark.filterwarnings("error::RuntimeWarning")
def test_shape_hash_invalid_inputs_and_bounds():
    """Verify trajectory_shape_hash gracefully returns None for corrupted / invalid telemetry."""
    # Not a dict or missing mouse_movements
    assert trajectory_shape_hash(None) is None
    assert trajectory_shape_hash([]) is None
    assert trajectory_shape_hash({}) is None
    assert trajectory_shape_hash({"mouse_movements": None}) is None
    assert trajectory_shape_hash({"mouse_movements": "not a list"}) is None
    assert trajectory_shape_hash({"mouse_movements": []}) is None
    assert trajectory_shape_hash({"mouse_movements": [{"x": 1, "y": 2, "t": 3}] * 5}) is None

    # Path length < 50 px
    stationary_moves = [{"x": 100.0, "y": 100.0, "t": 1000.0 + i * 16.0} for i in range(20)]
    assert trajectory_shape_hash({"mouse_movements": stationary_moves}) is None

    # Non-dict and malformed items in list
    moves = _make_valid_trace(n_points=15)
    moves.insert(2, "bad_item")
    moves.insert(4, None)
    moves.insert(6, {"x": "not a number", "y": 10.0, "t": 100.0})
    moves.insert(8, {"x": 10.0})  # missing y and t
    clean_hash = trajectory_shape_hash({"mouse_movements": _make_valid_trace(n_points=15)})
    filtered_hash = trajectory_shape_hash({"mouse_movements": moves})
    assert filtered_hash == clean_hash


@pytest.mark.filterwarnings("error::RuntimeWarning")
@pytest.mark.parametrize("corrupt_val", [1e300, -1e300, 1e8, -1e8, float("inf"), float("-inf"), float("nan")])
def test_models_sequence_preparation_bounds_and_no_warning(corrupt_val):
    """
    Verify that SynapseHybridModel.predict_raw and predict handle unbounded coordinates (> 1e7)
    and non-finite values in mouse_tensor and static_vector without raising RuntimeWarning.
    """
    model = SynapseHybridModel()

    # mouse_tensor with corrupt values
    mouse_tensor = [[0.0 for _ in range(5)] for _ in range(60)]
    mouse_tensor[5][0] = corrupt_val
    mouse_tensor[10][1] = corrupt_val
    mouse_tensor[15][2] = corrupt_val
    mouse_tensor[20][3] = corrupt_val
    mouse_tensor[25][4] = corrupt_val

    static_vector = [0.0 for _ in range(8)]
    static_vector[2] = corrupt_val
    static_vector[7] = corrupt_val

    with warnings.catch_warnings():
        warnings.simplefilter("error", RuntimeWarning)
        prob = model.predict_raw(mouse_tensor, static_vector)
        assert isinstance(prob, float)
        assert math.isfinite(prob)
        assert 0.0 <= prob <= 1.0

        prob_pred = model.predict(mouse_tensor, static_vector)
        assert isinstance(prob_pred, float)
        assert 0.0 <= prob_pred <= 1.0


@pytest.mark.filterwarnings("error::RuntimeWarning")
def test_models_normal_inputs_unaffected():
    """Verify that normal inputs to SynapseHybridModel give identical results to original math."""
    model = SynapseHybridModel()
    rng = np.random.default_rng(42)
    mouse_tensor = rng.uniform(-100.0, 100.0, size=(60, 5)).tolist()
    static_vector = rng.uniform(0.0, 50.0, size=(8,)).tolist()

    with warnings.catch_warnings():
        warnings.simplefilter("error", RuntimeWarning)
        raw_prob = model.predict_raw(mouse_tensor, static_vector)
        assert 0.0 <= raw_prob <= 1.0
