"""Equality and edge-case tests for the v0.12.2 vectorised MultimodalTokenizer and SynapseHybridModel."""

from __future__ import annotations

from collections import defaultdict, deque
import math
import warnings

import numpy as np
import pytest

from synapse_shield.features import MultimodalTokenizer
from synapse_shield.models import SynapseHybridModel


def _reference_tokenize_mouse(telemetry: dict, max_mouse_steps: int = 60) -> list:
    """Exact v0.12.1 reference implementation of MultimodalTokenizer.tokenize_mouse."""
    mouse_movements = telemetry.get("mouse_movements", [])
    if not isinstance(mouse_movements, list):
        mouse_movements = []

    valid_moves = []
    for m in mouse_movements:
        if isinstance(m, dict) and "x" in m and "y" in m and "t" in m:
            try:
                x = float(m["x"])
                y = float(m["y"])
                t = float(m["t"])
                valid_moves.append({"x": x, "y": y, "t": t})
            except (ValueError, TypeError):
                pass

    valid_moves = sorted(valid_moves, key=lambda m: m["t"])

    if len(valid_moves) > max_mouse_steps + 2:
        valid_moves = valid_moves[-(max_mouse_steps + 2) :]

    tensor = []
    if len(valid_moves) >= 3:
        distances, dts, velocities, accelerations = [], [], [], []
        for i in range(1, len(valid_moves)):
            dx = valid_moves[i]["x"] - valid_moves[i - 1]["x"]
            dy = valid_moves[i]["y"] - valid_moves[i - 1]["y"]
            dt = max(0.1, valid_moves[i]["t"] - valid_moves[i - 1]["t"])
            dist = math.sqrt(dx**2 + dy**2)
            vel = dist / dt
            distances.append((dx, dy, dt, vel))
            dts.append(dt)
            velocities.append(vel)

        for i in range(1, len(velocities)):
            acc = (velocities[i] - velocities[i - 1]) / dts[i]
            accelerations.append(acc)

        jerks = []
        for i in range(1, len(accelerations)):
            jerk = (accelerations[i] - accelerations[i - 1]) / dts[i + 1]
            jerks.append(jerk)

        for i in range(len(jerks)):
            dx, dy, dt, vel = distances[i + 2]
            tensor.append([dx, dy, dt, vel, jerks[i]])

    if len(tensor) > max_mouse_steps:
        tensor = tensor[-max_mouse_steps:]

    while len(tensor) < max_mouse_steps:
        tensor.append([0.0, 0.0, 0.0, 0.0, 0.0])

    return tensor


def _reference_tokenize_static(telemetry: dict) -> list:
    """Exact v0.12.1 reference implementation of MultimodalTokenizer.tokenize_static."""
    keystrokes = telemetry.get("keystrokes", [])
    if not isinstance(keystrokes, list):
        keystrokes = []
    else:
        keystrokes = keystrokes[:150]

    valid_keys = [k for k in keystrokes if isinstance(k, dict) and "t" in k and "type" in k]
    sorted_keys = sorted(valid_keys, key=lambda k: k["t"])

    key_count = len([k for k in sorted_keys if k["type"] == "down"])
    downs = [k for k in sorted_keys if k["type"] == "down"]

    intervals = []
    for i in range(1, len(downs)):
        intervals.append(max(0.0, downs[i]["t"] - downs[i - 1]["t"]))

    avg_interval = sum(intervals) / len(intervals) if intervals else 0.0
    interval_var = sum((x - avg_interval) ** 2 for x in intervals) / len(intervals) if intervals else 0.0

    pending_downs = defaultdict(deque)
    hold_times = []

    for k in sorted_keys:
        k_type = k.get("type")
        t_val = k.get("t", 0.0)
        k_code = k.get("code") or k.get("key") or "default"
        if k_type == "down":
            pending_downs[k_code].append(t_val)
        elif k_type == "up":
            if pending_downs[k_code]:
                down_t = pending_downs[k_code].popleft()
                if t_val >= down_t:
                    hold_times.append(t_val - down_t)
            elif pending_downs["default"]:
                down_t = pending_downs["default"].popleft()
                if t_val >= down_t:
                    hold_times.append(t_val - down_t)

    hold_time_avg = sum(hold_times) / len(hold_times) if hold_times else 0.0
    hold_time_var = sum((x - hold_time_avg) ** 2 for x in hold_times) / len(hold_times) if hold_times else 0.0

    scrolls = telemetry.get("scrolls", [])
    if not isinstance(scrolls, list):
        scrolls = []
    else:
        scrolls = scrolls[:150]

    valid_scrolls = [s for s in scrolls if isinstance(s, dict) and "t" in s and "y" in s]
    valid_scrolls = sorted(valid_scrolls, key=lambda s: s["t"])

    scroll_count = len(valid_scrolls)
    scroll_speeds = []
    for i in range(1, len(valid_scrolls)):
        dy = abs(valid_scrolls[i]["y"] - valid_scrolls[i - 1]["y"])
        dt = max(0.1, valid_scrolls[i]["t"] - valid_scrolls[i - 1]["t"])
        scroll_speeds.append(dy / dt)

    avg_scroll_speed = sum(scroll_speeds) / len(scroll_speeds) if scroll_speeds else 0.0

    scroll_accels = []
    for i in range(1, len(scroll_speeds)):
        dt = max(0.1, valid_scrolls[i + 1]["t"] - valid_scrolls[i]["t"])
        scroll_accels.append((scroll_speeds[i] - scroll_speeds[i - 1]) / dt)

    scroll_accel_var = (
        sum((a - (sum(scroll_accels) / len(scroll_accels))) ** 2 for a in scroll_accels) / len(scroll_accels)
        if scroll_accels
        else 0.0
    )

    return [
        float(key_count),
        float(avg_interval),
        float(interval_var),
        float(hold_time_avg),
        float(hold_time_var),
        float(scroll_count),
        float(avg_scroll_speed),
        float(scroll_accel_var),
    ]


def _reference_predict_raw(model: SynapseHybridModel, mouse_tensor, static_vector) -> float:
    """Exact v0.12.1 reference implementation of SynapseHybridModel.predict_raw."""
    with np.errstate(all="ignore"):
        mouse = np.asarray(mouse_tensor, dtype=np.float64)
        if mouse.ndim == 3 and mouse.shape[0] == 1:
            mouse = mouse[0]
        invalid_mouse = ~np.isfinite(mouse) | (np.abs(mouse) > 1e7)
        if np.any(invalid_mouse):
            mouse = np.where(invalid_mouse, 0.0, mouse)
        mouse = mouse.astype(np.float32).T

        static = np.asarray(static_vector, dtype=np.float64).ravel()
        invalid_static = ~np.isfinite(static) | (np.abs(static) > 1e7)
        if np.any(invalid_static):
            static = np.where(invalid_static, 0.0, static)
        static = static.astype(np.float32)

        padded_mouse = np.pad(mouse, ((0, 0), (1, 1)), mode="constant", constant_values=0.0)
        windows = np.lib.stride_tricks.sliding_window_view(padded_mouse, window_shape=3, axis=1)
        windows_flat = windows.transpose(1, 0, 2).reshape(60, 15)
        c_out = np.dot(model.conv_w_flat, windows_flat.T) + model.conv_b_col

        c_out = np.maximum(0, c_out)
        pool_out = np.max(c_out, axis=1)
        merged = np.concatenate((pool_out, static))

        x = np.dot(merged, model.fc1_w) + model.fc1_b
        x = np.maximum(0, x)

        x = np.dot(x, model.fc2_w) + model.fc2_b
        x = np.clip(x, -50.0, 50.0)
        prob = 1.0 / (1.0 + np.exp(-x[0]))
        return float(prob)


def _build_seeded_traces(total: int = 3200, seed: int = 20261130) -> list[dict]:
    """Generate >= 3000 deterministic traces across length buckets and modality mixes."""
    rng = np.random.default_rng(seed)
    length_buckets = [0, 1, 2, 3, 4, 5, 7, 10, 60, 62, 150, 300, 1000]
    traces: list[dict] = []

    for idx in range(total):
        n_pts = length_buckets[idx % len(length_buckets)]
        mode = idx % 8  # 0: mouse, 1: +keys, 2: +scrolls, 3: +keys+scrolls, 4: touch, 5: unsorted, 6: malformed, 7: mixed

        t_vals = np.cumsum(rng.uniform(0.0, 45.0, size=n_pts)) + 1000.0 if n_pts > 0 else np.empty(0)
        if n_pts > 4 and idx % 11 == 0:
            # Duplicate timestamps to test dt=max(0.1, ...) and sort stability
            t_vals[2] = t_vals[1]
            if n_pts > 5:
                t_vals[4] = t_vals[3]

        xs = 200.0 + np.cumsum(rng.normal(2.5, 6.0, size=n_pts)) if n_pts > 0 else np.empty(0)
        ys = 300.0 + np.cumsum(rng.normal(1.5, 5.0, size=n_pts)) if n_pts > 0 else np.empty(0)

        moves = [{"x": float(xs[i]), "y": float(ys[i]), "t": float(t_vals[i])} for i in range(n_pts)]
        if mode in (5, 7) and n_pts >= 3:
            perm = rng.permutation(n_pts)
            moves = [moves[p] for p in perm]
        if mode == 6 and n_pts >= 1:
            # Mix malformed and non-numeric items + numeric strings
            moves.insert(0, "bad_entry")
            moves.append({"x": "123.5", "y": "45.25", "t": "1500.0"})
            moves.append({"x": "nan_str", "y": 10.0, "t": 1600.0})
            moves.append({"x": 10.0, "y": None, "t": 1700.0})
            moves.append({"x": 10.0, "y": 20.0})  # missing t

        keystrokes = []
        if mode in (1, 3, 6, 7):
            n_keys = int(rng.choice([0, 1, 2, 12, 60, 170]))
            kt = 1000.0
            codes = ["KeyA", "KeyB", "KeyC", None]
            for j in range(n_keys):
                kt += float(rng.uniform(5.0, 90.0))
                code = codes[int(rng.integers(0, len(codes)))]
                k_type = "down" if (j % 2 == 0 or rng.random() < 0.35) else "up"
                ev: dict = {"t": kt, "type": k_type}
                if code is not None:
                    if j % 3 == 0:
                        ev["key"] = code
                    else:
                        ev["code"] = code
                keystrokes.append(ev)
            if mode in (5, 7) and len(keystrokes) >= 3:
                perm_k = rng.permutation(len(keystrokes))
                keystrokes = [keystrokes[p] for p in perm_k]

        scrolls = []
        if mode in (2, 3, 7):
            n_scrolls = int(rng.choice([0, 1, 2, 8, 50, 180]))
            st = 1000.0
            sy = 0.0
            for _ in range(n_scrolls):
                st += float(rng.uniform(0.0, 60.0))
                sy += float(rng.normal(40.0, 30.0))
                scrolls.append({"t": st, "y": sy})
            if mode == 7 and len(scrolls) >= 3:
                perm_s = rng.permutation(len(scrolls))
                scrolls = [scrolls[p] for p in perm_s]

        is_touch = mode in (4, 7)
        telemetry: dict = {
            "mouse_movements": moves,
            "keystrokes": keystrokes,
            "scrolls": scrolls,
            "browser": {"touch_supported": is_touch},
        }
        if is_touch and n_pts > 0:
            telemetry["touch_events"] = [
                {"x": m["x"], "y": m["y"], "t": m["t"], "radiusX": 12.0}
                for m in moves[: min(10, len(moves))]
                if isinstance(m, dict) and "x" in m
            ]
        if mode == 6 and idx % 16 == 6:
            # Non-list types for resilience
            telemetry["keystrokes"] = "not-a-list"
            telemetry["scrolls"] = None
            if n_pts == 0:
                telemetry["mouse_movements"] = 123

        traces.append(telemetry)

    return traces


_SEEDED_TRACES = _build_seeded_traces(total=3200)


def test_seeded_traces_equality_tokenizer_and_cnn():
    """Tokens equal within 1e-9 relative (summation order differs between NumPy builds); CNN output within 1e-9."""
    assert len(_SEEDED_TRACES) >= 3000
    tokenizer = MultimodalTokenizer(max_mouse_steps=60)
    model = SynapseHybridModel()

    max_mouse_diff = 0.0
    max_static_diff = 0.0
    max_cnn_diff = 0.0

    for idx, tel in enumerate(_SEEDED_TRACES):
        ref_mouse = _reference_tokenize_mouse(tel, max_mouse_steps=60)
        ref_static = _reference_tokenize_static(tel)

        fused = tokenizer.fuse(tel)
        new_mouse = fused["mouse_tensor"]
        new_static = fused["static_vector"]

        assert isinstance(new_mouse, list), f"trace {idx}: mouse_tensor must be list"
        assert isinstance(new_static, list), f"trace {idx}: static_vector must be list"
        assert len(new_mouse) == 60
        assert len(new_static) == 8

        ref_m_arr = np.asarray(ref_mouse, dtype=np.float64)
        new_m_arr = np.asarray(new_mouse, dtype=np.float64)
        if not np.array_equal(new_m_arr, ref_m_arr):
            diff_m = float(np.max(np.abs(new_m_arr - ref_m_arr) / np.maximum(1.0, np.abs(ref_m_arr))))
            max_mouse_diff = max(max_mouse_diff, diff_m)
            assert diff_m <= 1e-9, f"trace {idx}: mouse relative diff {diff_m} > 1e-9"

        ref_s_arr = np.asarray(ref_static, dtype=np.float64)
        new_s_arr = np.asarray(new_static, dtype=np.float64)
        if not np.array_equal(new_s_arr, ref_s_arr):
            diff_s = float(np.max(np.abs(new_s_arr - ref_s_arr) / np.maximum(1.0, np.abs(ref_s_arr))))
            max_static_diff = max(max_static_diff, diff_s)
            assert diff_s <= 1e-9, f"trace {idx}: static relative diff {diff_s} > 1e-9"

        ref_prob = _reference_predict_raw(model, ref_mouse, ref_static)
        new_prob = model.predict_raw(new_mouse, new_static)
        assert isinstance(new_prob, float)
        diff_p = abs(new_prob - ref_prob)
        max_cnn_diff = max(max_cnn_diff, diff_p)
        assert diff_p <= 1e-9, f"trace {idx}: predict_raw diff {diff_p} > 1e-9"

    assert max_mouse_diff <= 1e-9
    assert max_static_diff <= 1e-9
    assert max_cnn_diff <= 1e-9


def test_predict_raw_input_variants_and_bounds():
    """Verify predict_raw parity for ndarray/list, 3D (1,60,5), corrupt bounds, and custom weights."""
    model = SynapseHybridModel()
    rng = np.random.default_rng(999)

    # 3D shape (1, 60, 5) + ndarray inputs
    m3d = rng.normal(0.0, 50.0, size=(1, 60, 5))
    s_arr = rng.normal(0.0, 20.0, size=(8,))
    assert abs(model.predict_raw(m3d, s_arr) - _reference_predict_raw(model, m3d, s_arr)) <= 1e-9

    # Corrupt values without RuntimeWarning
    for bad in (1e300, -1e300, 1e8, -1e8, float("inf"), float("-inf"), float("nan")):
        m = np.zeros((60, 5), dtype=np.float64)
        m[3, 1] = bad
        m[59, 4] = bad
        s = np.zeros(8, dtype=np.float64)
        s[0] = bad
        with warnings.catch_warnings():
            warnings.simplefilter("error", RuntimeWarning)
            p_new = model.predict_raw(m.tolist(), s.tolist())
            p_ref = _reference_predict_raw(model, m.tolist(), s.tolist())
        assert math.isfinite(p_new)
        assert abs(p_new - p_ref) <= 1e-9


@pytest.mark.parametrize("cnn_mode", ["shadow", "enforce"])
def test_cnn_mode_semantics_preserved(cnn_mode):
    model = SynapseHybridModel(cnn_mode=cnn_mode)
    rng = np.random.default_rng(7)
    m = rng.normal(0.0, 10.0, size=(60, 5)).tolist()
    s = rng.normal(0.0, 5.0, size=(8,)).tolist()
    raw = model.predict_raw(m, s)
    ref_raw = _reference_predict_raw(model, m, s)
    assert abs(raw - ref_raw) <= 1e-9
    if cnn_mode == "shadow":
        assert model.predict(m, s) == 0.0
    else:
        assert model.predict(m, s) == raw
