"""Engine latency: p50/p95/p99 of feature extraction, analyze_behavior, breakdown stages, and full request path.

Run: python scripts/measure_engine_latency.py   (needs the native Rust core; prints microseconds)
Full path & stage breakdown:
  python scripts/measure_engine_latency.py --full-path --breakdown --json latency.json
Used for the "Engine latency" table in docs/BENCHMARKS.md.
"""

from __future__ import annotations

import argparse
import base64
import gc
import hashlib
import hmac
import json
import os
from pathlib import Path
import secrets
import sys
import tempfile
import time
from typing import Any, Callable

import numpy as np

REPO_ROOT = Path(__file__).resolve().parent.parent
SRC_DIR = REPO_ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))


def generate_trace(n_points: int, variant: int = 0) -> dict[str, Any]:
    """Generate a realistic human-like trajectory; non-zero variant gives a unique trajectory fingerprint."""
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
    if variant > 0:
        max_bits = min(24, max(0, n_points - 2))
        for bit in range(max_bits):
            if (variant >> bit) & 1:
                moves[bit + 1]["x"] += 1.0
    return {
        "mouse_movements": moves,
        "clicks": [{"x": moves[-1]["x"], "y": moves[-1]["y"], "t": moves[-1]["t"] + 50.0}],
        "keystrokes": [],
        "scrolls": [],
        "browser": {"screen_width": 1920, "screen_height": 1080},
    }


def _percentiles(times_us: list[float]) -> dict[str, float]:
    p50, p95, p99 = np.percentile(times_us, [50, 95, 99])
    return {"p50": float(p50), "p95": float(p95), "p99": float(p99)}


def _time_samples(
    warmup_fn: Callable[[int], Any],
    timed_fn: Callable[[int], Any],
    warmup: int,
    iterations: int,
) -> dict[str, float]:
    for i in range(warmup):
        warmup_fn(i)

    times_us: list[float] = []
    gc_was_enabled = gc.isenabled()
    gc.disable()
    try:
        for i in range(iterations):
            t0 = time.perf_counter_ns()
            timed_fn(i)
            t1 = time.perf_counter_ns()
            times_us.append((t1 - t0) / 1000.0)
    finally:
        if gc_was_enabled:
            gc.enable()
    return _percentiles(times_us)


def _mint_signed_token(
    telemetry: dict[str, Any],
    client_ip: str,
    user_agent: str,
    secret_key: bytes,
    compute_binding: Callable[[str | None, str | None], str],
    ts_ms: int,
) -> str:
    nonce = secrets.token_hex(16)
    bind_hash = compute_binding(client_ip, user_agent)
    sig_data = f"{nonce}:{ts_ms}:{bind_hash}".encode("utf-8")
    signature = hmac.HMAC(secret_key, sig_data, digestmod=hashlib.sha256).hexdigest()
    challenge = f"{nonce}.{ts_ms}.{bind_hash}.{signature}"
    envelope = {"challenge": challenge, "telemetry": telemetry, "created_at": ts_ms}
    return base64.b64encode(json.dumps(envelope).encode("utf-8")).decode("ascii")


def _next_ip(counter: int) -> str:
    return f"10.{(counter >> 16) & 255}.{(counter >> 8) & 255}.{counter & 255}"


def _prepare_request_batch(
    n_points: int,
    count: int,
    ip_offset: int,
    user_agent: str,
    secret_key: bytes,
    compute_binding: Callable[[str | None, str | None], str],
) -> list[tuple[str, str, dict[str, Any]]]:
    ts_ms = int(time.time() * 1000) - 15_000
    batch: list[tuple[str, str, dict[str, Any]]] = []
    for k in range(count):
        seq = ip_offset + k
        ip = _next_ip(seq)
        tel = generate_trace(n_points, variant=seq)
        tok = _mint_signed_token(tel, ip, user_agent, secret_key, compute_binding, ts_ms)
        batch.append((ip, tok, tel))
    return batch


def _configure_runtime(cnn_mode: str, use_python: bool, db_path: str) -> dict[str, Any]:
    """Configure isolated DB and runtime flags BEFORE importing synapse_shield."""
    os.environ["SYNAPSE_DB_PATH"] = db_path
    os.environ["SYNAPSE_CNN_MODE"] = cnn_mode if cnn_mode != "off" else "shadow"
    os.environ.setdefault("SYNAPSE_SECRET_KEY", "latency-benchmark-ephemeral-secret-key-0123456789abcdef")

    from synapse_shield import core, engine, features, fingerprint, storage, tokens

    if use_python:
        features.HAS_RUST_CORE = False
        storage.HAS_RUST_CORE = False

    if cnn_mode == "off":
        engine._ai_model = None

    return {
        "core": core,
        "engine": engine,
        "features": features,
        "fingerprint": fingerprint,
        "storage": storage,
        "tokens": tokens,
    }


def _print_stage(label: str, stats: dict[str, float] | None, width: int = 24) -> None:
    padded = f"{label}:".ljust(width)
    if stats is None:
        print(f"  {padded} skipped (cnn=off)")
        return
    print(f"  {padded} p50={stats['p50']:.1f} us, p95={stats['p95']:.1f} us, p99={stats['p99']:.1f} us")


def benchmark(
    full_path: bool = False,
    breakdown: bool = False,
    cnn_mode: str = "shadow",
    use_python: bool = False,
    json_path: str | None = None,
    iterations: int = 500,
    warmup: int = 50,
) -> dict[Any, Any]:
    point_counts = [60, 150, 300]
    user_agent = "SynapseLatencyBench/1.0"
    results: dict[Any, Any] = {}

    with tempfile.TemporaryDirectory(prefix="synapse_latency_") as tmpdir:
        db_path = os.path.join(tmpdir, "latency.db")
        mods = _configure_runtime(cnn_mode=cnn_mode, use_python=use_python, db_path=db_path)
        core = mods["core"]
        engine = mods["engine"]
        features = mods["features"]
        fingerprint = mods["fingerprint"]
        storage_mod = mods["storage"]
        tokens = mods["tokens"]

        store = storage_mod.get_storage()
        ip_seq = 1

        try:
            for n in point_counts:
                tel = generate_trace(n)
                entry: dict[str, Any] = {}

                if not full_path and not breakdown:
                    feat_label = "extract_features_py" if use_python else "extract_features_rs"
                    feat_stats = _time_samples(
                        lambda _i: features.extract_features(tel, force_python=use_python),
                        lambda _i: features.extract_features(tel, force_python=use_python),
                        warmup,
                        iterations,
                    )
                    eng_stats = _time_samples(
                        lambda _i: engine.analyze_behavior(tel),
                        lambda _i: engine.analyze_behavior(tel),
                        warmup,
                        iterations,
                    )
                    entry[feat_label] = feat_stats
                    entry["analyze_behavior"] = eng_stats
                    results[n] = entry

                    print(f"[{n} points]")
                    _print_stage(feat_label, feat_stats, width=21)
                    _print_stage("analyze_behavior", eng_stats, width=21)
                    continue

                print(f"[{n} points]")

                if full_path:
                    store.clear_all()
                    w_batch = _prepare_request_batch(
                        n, warmup, ip_seq, user_agent, tokens.SECRET_KEY, tokens.compute_client_binding_hash
                    )
                    ip_seq += warmup
                    t_batch = _prepare_request_batch(
                        n, iterations, ip_seq, user_agent, tokens.SECRET_KEY, tokens.compute_client_binding_hash
                    )
                    ip_seq += iterations

                    def _run_full(batch: list[tuple[str, str, dict[str, Any]]], idx: int, verify: bool = False) -> None:
                        ip, tok, _ = batch[idx]
                        dec = core.evaluate_synapse_request_sync(
                            client_ip=ip,
                            user_agent=user_agent,
                            token=tok,
                        )
                        if verify and dec.action != "allow":
                            raise RuntimeError(
                                f"Expected allow in full-path benchmark, got {dec.action!r} ({dec.reasons})"
                            )

                    full_stats = _time_samples(
                        lambda i: _run_full(w_batch, i, verify=False),
                        lambda i: _run_full(t_batch, i, verify=True),
                        warmup,
                        iterations,
                    )
                    entry["full_path"] = full_stats
                    _print_stage("full_path", full_stats)

                if breakdown:
                    store.clear_all()
                    total = warmup + iterations
                    batch = _prepare_request_batch(
                        n, total, ip_seq, user_agent, tokens.SECRET_KEY, tokens.compute_client_binding_hash
                    )
                    ip_seq += total

                    # Pre-generate separate signed tokens for token_verify_nonce so full_path and breakdown stay isolated.
                    tok_stats = _time_samples(
                        lambda i: tokens.verify_and_consume_token(
                            batch[i][1], client_ip=batch[i][0], user_agent=user_agent
                        ),
                        lambda i: tokens.verify_and_consume_token(
                            batch[warmup + i][1], client_ip=batch[warmup + i][0], user_agent=user_agent
                        ),
                        warmup,
                        iterations,
                    )
                    entry["token_verify_nonce"] = tok_stats
                    _print_stage("token_verify_nonce", tok_stats)

                    feat_stats = _time_samples(
                        lambda i: features.extract_features(batch[i][2], force_python=use_python),
                        lambda i: features.extract_features(batch[warmup + i][2], force_python=use_python),
                        warmup,
                        iterations,
                    )
                    entry["extract_features"] = feat_stats
                    _print_stage("extract_features", feat_stats)

                    eng_stats = _time_samples(
                        lambda i: engine.analyze_behavior(
                            batch[i][2],
                            recent_request_count=1,
                            is_ip_penalized=False,
                            accessibility_mode=False,
                            session_history=[],
                            ip_history=[],
                        ),
                        lambda i: engine.analyze_behavior(
                            batch[warmup + i][2],
                            recent_request_count=1,
                            is_ip_penalized=False,
                            accessibility_mode=False,
                            session_history=[],
                            ip_history=[],
                        ),
                        warmup,
                        iterations,
                    )
                    entry["analyze_behavior"] = eng_stats
                    _print_stage("analyze_behavior", eng_stats)

                    shape_stats = _time_samples(
                        lambda i: engine.trajectory_shape_hash(batch[i][2]),
                        lambda i: engine.trajectory_shape_hash(batch[warmup + i][2]),
                        warmup,
                        iterations,
                    )
                    entry["trajectory_shape_hash"] = shape_stats
                    _print_stage("  trajectory_shape_hash", shape_stats)

                    if cnn_mode != "off" and engine._tokenizer is not None and engine._ai_model is not None:
                        fuse_stats = _time_samples(
                            lambda i: engine._tokenizer.fuse(batch[i][2]),
                            lambda i: engine._tokenizer.fuse(batch[warmup + i][2]),
                            warmup,
                            iterations,
                        )
                        fused_inputs = [engine._tokenizer.fuse(item[2]) for item in batch]
                        cnn_stats = _time_samples(
                            lambda i: engine._ai_model.predict_raw(
                                fused_inputs[i]["mouse_tensor"], fused_inputs[i]["static_vector"]
                            ),
                            lambda i: engine._ai_model.predict_raw(
                                fused_inputs[warmup + i]["mouse_tensor"], fused_inputs[warmup + i]["static_vector"]
                            ),
                            warmup,
                            iterations,
                        )
                    else:
                        fuse_stats = None
                        cnn_stats = None
                    entry["tokenizer_fuse"] = fuse_stats
                    entry["cnn_predict"] = cnn_stats
                    _print_stage("  tokenizer_fuse", fuse_stats)
                    _print_stage("  cnn_predict", cnn_stats)

                    fp_stats = _time_samples(
                        lambda i: fingerprint.trajectory_fingerprint(batch[i][2]),
                        lambda i: fingerprint.trajectory_fingerprint(batch[warmup + i][2]),
                        warmup,
                        iterations,
                    )
                    entry["trajectory_fingerprint"] = fp_stats
                    _print_stage("trajectory_fingerprint", fp_stats)

                    # Precompute details and fingerprints for storage_writes isolation.
                    write_inputs: list[tuple[str, str, str, str, dict[str, Any]]] = []
                    for k in range(total):
                        ip, _, item_tel = batch[k]
                        _, _, _, det = engine.analyze_behavior(item_tel)
                        fp = fingerprint.trajectory_fingerprint(item_tel)
                        assert fp is not None
                        ua_hash = hashlib.sha256(user_agent.encode("utf-8")).hexdigest()[:16]
                        sid = f"ip_{ip}_{ua_hash}"
                        ipid = core.ip_shape_session_id(ip)
                        write_inputs.append((ip, fp, sid, ipid, det))

                    def _do_storage_writes(idx: int) -> None:
                        ip, fp, sid, ipid, det = write_inputs[idx]
                        store.record_and_get_request_count(ip, window_sec=10)
                        store.consume_trajectory_fp(fp, ttl_sec=3600)
                        core.record_session_history(store, sid, det, allowed=True)
                        core.record_ip_shape_history(store, ipid, det)

                    writes_stats = _time_samples(
                        lambda i: _do_storage_writes(i),
                        lambda i: _do_storage_writes(warmup + i),
                        warmup,
                        iterations,
                    )
                    entry["storage_writes"] = writes_stats
                    _print_stage("storage_writes", writes_stats)

                results[n] = entry
        finally:
            try:
                store.close()
            except Exception:
                pass
            storage_mod.set_storage(None)

    if json_path:
        out_path = Path(json_path)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "config": {
                "full_path": full_path,
                "breakdown": breakdown,
                "cnn_mode": cnn_mode,
                "python_only": use_python,
                "iterations": iterations,
                "warmup": warmup,
                "point_counts": point_counts,
            },
            "results": {str(k): v for k, v in results.items()},
        }
        out_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")

    return results


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Measure Synapse Shield latency across stages and full request path.")
    parser.add_argument("--full-path", action="store_true", help="Measure core.evaluate_synapse_request_sync end to end.")
    parser.add_argument("--breakdown", action="store_true", help="Measure individual pipeline stages on the same inputs.")
    parser.add_argument("--cnn", choices=("off", "shadow"), default="shadow", help="CNN mode (default: shadow).")
    parser.add_argument("--python", dest="use_python", action="store_true", help="Force the pure-Python feature/storage path.")
    parser.add_argument("--json", dest="json_path", metavar="PATH", help="Write results as JSON to PATH.")
    parser.add_argument("--iterations", type=int, default=500, help="Timed iterations per point count (default: 500).")
    parser.add_argument("--warmup", type=int, default=50, help="Warm-up iterations per point count (default: 50).")
    return parser.parse_args(argv)


if __name__ == "__main__":
    args = parse_args()
    benchmark(
        full_path=args.full_path,
        breakdown=args.breakdown,
        cnn_mode=args.cnn,
        use_python=args.use_python,
        json_path=args.json_path,
        iterations=args.iterations,
        warmup=args.warmup,
    )
