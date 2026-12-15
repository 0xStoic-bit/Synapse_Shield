"""Unit tests for synthetic human generator and micro-benchmark suite."""

import json
import os

from synapse_shield.adversarial import (
    generate_synthetic_human_batch,
    generate_synthetic_human_telemetry,
)
from synapse_shield.benchmark import run_micro_benchmarks
from synapse_shield.engine import analyze_behavior


def test_synthetic_human_telemetry_generation():
    telemetry = generate_synthetic_human_telemetry()

    assert "mouse_movements" in telemetry
    assert "clicks" in telemetry
    assert "browser" in telemetry
    assert len(telemetry["mouse_movements"]) >= 40
    assert telemetry["browser"]["webdriver"] is False
    assert telemetry["browser"]["plugins_length"] >= 3

    score, cls, reasons, _ = analyze_behavior(telemetry)
    assert cls == "Human", f"Synthetic human flagged as {cls} with reasons: {reasons}"
    assert score <= 30.0


def test_synthetic_human_batch():
    batch = generate_synthetic_human_batch(count=5)
    assert len(batch) == 5
    for item in batch:
        assert len(item["mouse_movements"]) >= 40


def test_benchmark_suite_execution(tmp_path):
    export_file = str(tmp_path / "bench_test.json")
    report = run_micro_benchmarks(iterations=10, export_path=export_file)

    assert "system_info" in report
    assert "benchmarks" in report
    assert "19D Kinematic Feature Extraction" in report["benchmarks"]
    assert "1D-CNN Pure NumPy Inference" in report["benchmarks"]
    assert "Crypto Token & Atomic Nonce" in report["benchmarks"]
    assert "Full End-to-End Pipeline" in report["benchmarks"]

    assert os.path.exists(export_file)
    with open(export_file, "r", encoding="utf-8") as f:
        data = json.load(f)
    assert "benchmarks" in data
