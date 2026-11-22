"""Engine latency: p50/p95 of the Rust feature extraction and of analyze_behavior at 60, 150 and 300 points.

Run: python scripts/measure_engine_latency.py   (needs the native Rust core; prints microseconds)
Used for the "Engine latency" table in docs/BENCHMARKS.md.
"""

import time
import numpy as np
from synapse_shield import synapse_core_rs
from synapse_shield.engine import analyze_behavior


def generate_trace(n_points: int):
    # Realistic human-like trajectory
    t_base = 1000.0
    x_base = 200.0
    y_base = 200.0
    moves = []
    for i in range(n_points):
        moves.append({
            "x": x_base + i * 3.2 + ((i * 7) % 5) * 0.8,
            "y": y_base + i * 2.1 + ((i * 11) % 7) * 0.9,
            "t": t_base + i * 16.0 + ((i % 3) * 1.5),
        })
    return {
        "mouse_movements": moves,
        "clicks": [{"x": moves[-1]["x"], "y": moves[-1]["y"], "t": moves[-1]["t"] + 50.0}],
        "keystrokes": [],
        "scrolls": [],
        "browser": {"screen_width": 1920, "screen_height": 1080},
    }


def benchmark():
    point_counts = [60, 150, 300]
    iterations = 500
    warmup = 50

    results = {}

    for n in point_counts:
        tel = generate_trace(n)

        # Warmup extract_features_rs
        for _ in range(warmup):
            _ = synapse_core_rs.extract_features_rs(tel)

        # Measure extract_features_rs
        times_feat = []
        for _ in range(iterations):
            t0 = time.perf_counter_ns()
            _ = synapse_core_rs.extract_features_rs(tel)
            t1 = time.perf_counter_ns()
            times_feat.append((t1 - t0) / 1000.0)  # microseconds

        # Warmup analyze_behavior
        for _ in range(warmup):
            _ = analyze_behavior(tel)

        # Measure analyze_behavior
        times_engine = []
        for _ in range(iterations):
            t0 = time.perf_counter_ns()
            _ = analyze_behavior(tel)
            t1 = time.perf_counter_ns()
            times_engine.append((t1 - t0) / 1000.0)  # microseconds

        feat_p50 = float(np.percentile(times_feat, 50))
        feat_p95 = float(np.percentile(times_feat, 95))
        eng_p50 = float(np.percentile(times_engine, 50))
        eng_p95 = float(np.percentile(times_engine, 95))

        results[n] = {
            "extract_features_rs": {"p50": feat_p50, "p95": feat_p95},
            "analyze_behavior": {"p50": eng_p50, "p95": eng_p95},
        }

        print(f"[{n} points]")
        print(f"  extract_features_rs: p50={feat_p50:.1f} us, p95={feat_p95:.1f} us")
        print(f"  analyze_behavior:    p50={eng_p50:.1f} us, p95={eng_p95:.1f} us")

    return results


if __name__ == "__main__":
    benchmark()
