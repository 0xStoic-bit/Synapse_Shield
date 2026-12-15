"""Edge-case and mode tests for the vectorised MultimodalTokenizer and SynapseHybridModel."""

from __future__ import annotations

import math
import warnings

import numpy as np
import pytest

from synapse_shield.features import MultimodalTokenizer
from synapse_shield.models import SynapseHybridModel


def test_tokenizer_fuse_shapes_and_resilience():
    """Verify MultimodalTokenizer.fuse output shapes, finiteness, and non-list resilience."""
    tokenizer = MultimodalTokenizer(max_mouse_steps=60)
    samples = [
        {},
        {"mouse_movements": 123, "keystrokes": "not-a-list", "scrolls": None},
        {
            "mouse_movements": [{"x": i * 3.5, "y": i * 2.1, "t": 1000.0 + i * 16.0} for i in range(90)],
            "keystrokes": [
                {"type": "down", "code": "KeyA", "t": 1100.0},
                {"type": "up", "code": "KeyA", "t": 1180.0},
                {"type": "down", "code": "KeyB", "t": 1280.0},
                {"type": "up", "code": "KeyB", "t": 1350.0},
            ],
            "scrolls": [{"dy": 120.0, "t": 1200.0}, {"dy": -40.0, "t": 1320.0}],
            "browser": {"webdriver": False, "plugins_length": 3, "screen_width": 1920, "screen_height": 1080},
        },
    ]
    for tel in samples:
        fused = tokenizer.fuse(tel)
        assert isinstance(fused["mouse_tensor"], list) and len(fused["mouse_tensor"]) == 60
        assert isinstance(fused["static_vector"], list) and len(fused["static_vector"]) == 8
        assert all(len(row) == 5 and all(math.isfinite(v) for v in row) for row in fused["mouse_tensor"])
        assert all(math.isfinite(v) for v in fused["static_vector"])


def test_predict_raw_input_variants_and_bounds():
    """Verify predict_raw handles ndarray/list, 3D (1,60,5), and corrupt bounds without RuntimeWarning."""
    model = SynapseHybridModel()
    rng = np.random.default_rng(999)

    m3d = rng.normal(0.0, 50.0, size=(1, 60, 5))
    s_arr = rng.normal(0.0, 20.0, size=(8,))
    p_nd = model.predict_raw(m3d, s_arr)
    p_list = model.predict_raw(m3d[0].tolist(), s_arr.tolist())
    assert 0.0 <= p_nd <= 1.0
    assert abs(p_nd - p_list) <= 1e-9

    for bad in (1e300, -1e300, 1e8, -1e8, float("inf"), float("-inf"), float("nan")):
        m = np.zeros((60, 5), dtype=np.float64)
        m[3, 1] = bad
        m[59, 4] = bad
        s = np.zeros(8, dtype=np.float64)
        s[0] = bad
        with warnings.catch_warnings():
            warnings.simplefilter("error", RuntimeWarning)
            p_new = model.predict_raw(m.tolist(), s.tolist())
        assert math.isfinite(p_new) and 0.0 <= p_new <= 1.0


@pytest.mark.parametrize("cnn_mode", ["shadow", "enforce"])
def test_cnn_mode_semantics_preserved(cnn_mode):
    model = SynapseHybridModel(cnn_mode=cnn_mode)
    rng = np.random.default_rng(7)
    m = rng.normal(0.0, 10.0, size=(60, 5)).tolist()
    s = rng.normal(0.0, 5.0, size=(8,)).tolist()
    raw = model.predict_raw(m, s)
    assert 0.0 <= raw <= 1.0
    if cnn_mode == "shadow":
        assert model.predict(m, s) == 0.0
    else:
        assert model.predict(m, s) == raw
