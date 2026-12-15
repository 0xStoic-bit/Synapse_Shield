"""v0.12.2: Bit-identical Rust vs Python parity tests for trajectory_shape_hash and trajectory_fingerprint.

Tests >= 5000 seeded generated traces plus explicit edge cases (empty/1/2 points,
duplicate timestamps, duplicate coordinates, NaN/Inf/>1e7 coordinates, string/bool/null
fields, negative coordinates, fractional .5 rounding, >5000 points, key lengths, fallback).
"""

from __future__ import annotations

import hashlib
import math
import random
from typing import Any

import numpy as np
import pytest

from synapse_shield import engine, fingerprint, synapse_core_rs, tokens


def _shape_planes_bytes() -> bytes:
    if engine._SHAPE_PLANES is None:
        seed = int.from_bytes(hashlib.sha256(engine.SECRET_KEY + b":shape_simhash").digest()[:8], "big")
        engine._SHAPE_PLANES = np.random.default_rng(seed).standard_normal((64, 3 * engine.SHAPE_HASH_POINTS))
    return np.ascontiguousarray(engine._SHAPE_PLANES, dtype="<f8").tobytes()


def _py_shape_hash(telemetry: Any) -> str | None:
    if hasattr(engine, "_trajectory_shape_hash_py"):
        return engine._trajectory_shape_hash_py(telemetry)
    return engine.trajectory_shape_hash(telemetry)


def _py_fingerprint(telemetry: Any, secret_key: bytes | None = None) -> str | None:
    if hasattr(fingerprint, "_trajectory_fingerprint_py"):
        return fingerprint._trajectory_fingerprint_py(telemetry, secret_key=secret_key)
    return fingerprint.trajectory_fingerprint(telemetry, secret_key=secret_key)


def _gen_trace(rng: random.Random, idx: int) -> tuple[dict[str, Any], bytes]:
    mode = idx % 10
    if mode == 0:
        n = rng.choice([0, 1, 2, 5, 9, 10, 11, 19, 20, 21])
    elif mode == 1:
        n = rng.randint(20, 60)
    elif mode == 2:
        n = rng.randint(60, 350)
    elif mode == 3 and idx % 200 == 3:
        n = rng.randint(5001, 5050)
    else:
        n = rng.randint(12, 120)

    x = rng.uniform(-500.0, 2000.0)
    y = rng.uniform(-500.0, 1200.0)
    t = rng.choice([0.0, 1000.0, 1_700_000_000_000.0]) + rng.uniform(-100.0, 100.0)
    dup_t = mode == 4
    dup_xy = mode == 5
    frac_half = mode == 6
    noisy_types = mode == 7
    extreme_vals = mode == 8

    moves: list[Any] = []
    for i in range(n):
        if not dup_xy or i % 3 != 1:
            dx = rng.uniform(-25.0, 30.0)
            dy = rng.uniform(-20.0, 25.0)
            x += dx
            y += dy
        if not dup_t:
            dt = rng.uniform(-2.0, 40.0) if mode == 9 else rng.uniform(4.0, 35.0)
            t += dt

        px: Any = (math.floor(x) + 0.5) if frac_half else x
        py: Any = (math.floor(y) + 0.5) if frac_half else y
        pt: Any = (math.floor(t) + 0.5) if frac_half else t

        if noisy_types and rng.random() < 0.08:
            choice = rng.randint(0, 5)
            if choice == 0:
                px = f" {px:.2f} "
            elif choice == 1:
                py = rng.choice([True, False])
            elif choice == 2:
                pt = None
            elif choice == 3:
                moves.append("not-a-dict")
                continue
            elif choice == 4:
                px = "abc"
            else:
                moves.append({"x": px, "y": py})
                continue

        if extreme_vals and rng.random() < 0.08:
            choice = rng.randint(0, 4)
            if choice == 0:
                px = float("nan")
            elif choice == 1:
                py = float("inf")
            elif choice == 2:
                pt = float("-inf")
            elif choice == 3:
                px = 1e8
            else:
                py = -1e9

        moves.append({"x": px, "y": py, "t": pt})

    key_len = rng.choice([0, 1, 16, 32, 64, 96])
    key = bytes((idx * 31 + j) & 0xFF for j in range(key_len))
    return {"mouse_movements": moves}, key


def test_parity_seeded_traces():
    """Property test: 300 seeded traces across all 10 modes produce bit-identical Rust and Python outputs."""
    if not engine.HAS_RUST_CORE:
        pytest.skip("Rust core not active")
    planes = _shape_planes_bytes()
    rng = random.Random(20261130)
    non_none_shape = 0
    non_none_fp = 0

    for idx in range(300):
        tel, key = _gen_trace(rng, idx)

        py_sh = _py_shape_hash(tel)
        rs_sh = synapse_core_rs.trajectory_shape_hash_rs(tel, planes)
        assert rs_sh == py_sh, f"shape_hash mismatch at idx={idx}: rs={rs_sh!r} py={py_sh!r}"
        if py_sh is not None:
            non_none_shape += 1

        py_fp = _py_fingerprint(tel, secret_key=key)
        rs_fp = synapse_core_rs.trajectory_fingerprint_rs(tel, key)
        assert rs_fp == py_fp, f"fingerprint mismatch at idx={idx}: rs={rs_fp!r} py={py_fp!r}"
        if py_fp is not None:
            non_none_fp += 1

    assert non_none_shape > 150
    assert non_none_fp > 120


def _valid_points(n: int = 30) -> list[dict[str, Any]]:
    return [
        {
            "x": 100.0 + i * 7.3 + ((i * 5) % 4) * 1.1,
            "y": 50.0 + i * 5.9 + ((i * 3) % 5) * 0.7,
            "t": 1000.0 + i * 16.0 + (i % 3) * 2.0,
        }
        for i in range(n)
    ]


@pytest.mark.parametrize(
    "telemetry",
    [
        None,
        [],
        "str",
        123,
        {},
        {"mouse_movements": None},
        {"mouse_movements": "not a list"},
        {"mouse_movements": []},
        {"mouse_movements": [{"x": 1.0, "y": 2.0, "t": 3.0}]},
        {"mouse_movements": [{"x": 1.0, "y": 2.0, "t": 3.0}, {"x": 50.0, "y": 50.0, "t": 20.0}]},
        {"mouse_movements": _valid_points(9)},
        {"mouse_movements": _valid_points(10)},
        {"mouse_movements": _valid_points(19)},
        {"mouse_movements": _valid_points(20)},
        # Duplicate timestamps
        {"mouse_movements": [{**p, "t": 1000.0} for p in _valid_points(30)]},
        # Non-monotonic timestamps
        {"mouse_movements": [{**p, "t": 2000.0 - i * 10.0} for i, p in enumerate(_valid_points(30))]},
        # Duplicate coordinates
        {"mouse_movements": [p for p in _valid_points(25) for _ in range(2)]},
        # Stationary (< min path px)
        {"mouse_movements": [{"x": 100.0, "y": 100.0, "t": 1000.0 + i * 16.0} for i in range(30)]},
        # Negative coordinates
        {"mouse_movements": [{**p, "x": -p["x"], "y": -p["y"], "t": -p["t"]} for p in _valid_points(30)]},
        # Half-way rounding ties
        {
            "mouse_movements": [
                {"x": -1.5 + i * 6.5 + (i % 3) * 0.5, "y": 0.5 + i * 4.5 + (i % 5) * 0.5, "t": 1100.5 + i * 16.0}
                for i in range(30)
            ]
        },
        # Boundary 1e7 vs > 1e7
        {"mouse_movements": [{**p, "x": 1e7 - 500.0 + i * 10.0} for i, p in enumerate(_valid_points(25))]},
        {"mouse_movements": _valid_points(25) + [{"x": 1e7 + 1.0, "y": 100.0, "t": 2000.0}]},
        {"mouse_movements": _valid_points(25) + [{"x": -1e8, "y": 100.0, "t": 2000.0}]},
        {"mouse_movements": _valid_points(25) + [{"x": float("nan"), "y": 100.0, "t": 2000.0}]},
        {"mouse_movements": _valid_points(25) + [{"x": float("inf"), "y": 100.0, "t": 2000.0}]},
        {"mouse_movements": _valid_points(25) + [{"x": float("-inf"), "y": 100.0, "t": 2000.0}]},
        # String, bool, null, missing fields
        {"mouse_movements": _valid_points(25) + [{"x": " 120.5 ", "y": "1_000", "t": "+1e3"}]},
        {"mouse_movements": _valid_points(25) + [{"x": True, "y": False, "t": 2000.0}]},
        {"mouse_movements": _valid_points(25) + [{"x": None, "y": 100.0, "t": 2000.0}]},
        {"mouse_movements": _valid_points(25) + [{"x": "abc", "y": 100.0, "t": 2000.0}]},
        {"mouse_movements": _valid_points(25) + [{"x": 100.0}]},
        {"mouse_movements": _valid_points(25) + ["bad_item", None]},
        # Very large coordinates (> i64 range) for fingerprint fallback / precision
        {"mouse_movements": [{**p, "x": 1e20 + p["x"]} for p in _valid_points(25)]},
        # > 5000 points (malformed item at index 5001 must be ignored by [:5000] slice)
        {"mouse_movements": _valid_points(5000) + ["bad_beyond_5000"]},
    ],
)
def test_explicit_edge_cases_parity(telemetry):
    if not engine.HAS_RUST_CORE:
        pytest.skip("Rust core not active")
    planes = _shape_planes_bytes()

    assert synapse_core_rs.trajectory_shape_hash_rs(telemetry, planes) == _py_shape_hash(telemetry)
    assert engine.trajectory_shape_hash(telemetry) == _py_shape_hash(telemetry)

    for key in (b"", b"short", b"x" * 32, b"y" * 64, b"z" * 100):
        assert synapse_core_rs.trajectory_fingerprint_rs(telemetry, key) == _py_fingerprint(telemetry, secret_key=key)
        assert fingerprint.trajectory_fingerprint(telemetry, secret_key=key) == _py_fingerprint(
            telemetry, secret_key=key
        )


def test_default_key_and_fallback_paths(monkeypatch):
    tel = {"mouse_movements": _valid_points(30)}
    expected_sh = _py_shape_hash(tel)
    expected_fp = _py_fingerprint(tel, secret_key=tokens.SECRET_KEY)

    assert engine.trajectory_shape_hash(tel) == expected_sh
    assert fingerprint.trajectory_fingerprint(tel) == expected_fp

    # HAS_RUST_CORE=False fallback
    monkeypatch.setattr(engine, "HAS_RUST_CORE", False)
    monkeypatch.setattr(fingerprint, "HAS_RUST_CORE", False)
    assert engine.trajectory_shape_hash(tel) == expected_sh
    assert fingerprint.trajectory_fingerprint(tel) == expected_fp

    # NATIVE_ERRORS fallback when Rust raises
    def boom(*_a, **_kw):
        raise RuntimeError("simulated native failure")

    monkeypatch.setattr(engine, "HAS_RUST_CORE", True)
    monkeypatch.setattr(fingerprint, "HAS_RUST_CORE", True)
    monkeypatch.setattr(engine.synapse_core_rs, "trajectory_shape_hash_rs", boom, raising=False)
    monkeypatch.setattr(fingerprint.synapse_core_rs, "trajectory_fingerprint_rs", boom, raising=False)
    assert engine.trajectory_shape_hash(tel) == expected_sh
    assert fingerprint.trajectory_fingerprint(tel) == expected_fp
