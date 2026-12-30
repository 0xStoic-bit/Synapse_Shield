"""
Synapse Shield Doctor - System Diagnostics & Security Health Audit Engine
Command: synapse-shield doctor
Audits environment, native Rust SIMD core acceleration, AI weights integrity,
cryptographic entropy, SQLite WAL health, and reverse proxy defenses.
"""

import os
import platform
import sys
import time
from typing import Any

from synapse_shield._version import __version__


def check_python_environment() -> dict[str, Any]:
    ver = sys.version_info
    py_ver_str = f"{ver.major}.{ver.minor}.{ver.micro}"
    passed = ver >= (3, 10)
    details = f"Python {py_ver_str} on {platform.system()} {platform.machine()}"
    return {
        "name": "Python Environment",
        "passed": passed,
        "warning": False,
        "message": details if passed else f"Python >= 3.10 required (Found {py_ver_str})",
    }


def _native_core_path(module: Any) -> str:
    """File the native core was loaded from (the standalone wheel re-exports it from a package)."""
    path = getattr(module, "__file__", None) or "<unknown>"
    if path.endswith("__init__.py"):
        inner = getattr(module, "synapse_core_rs", None)
        path = getattr(inner, "__file__", None) or path
    return path


def rust_core_version_status() -> dict[str, Any] | None:
    """
    Compares the Rust core that features.py actually uses with the Python package version.
    A stale, gitignored .pyd left in the package (0.10.5 inside a 0.10.8 tree) once produced
    "known" test failures instead of an explicit error. Returns None when no core is loaded.
    """
    from synapse_shield import features

    module = getattr(features, "synapse_core_rs", None)
    if module is None:
        return None
    core_version = str(module.get_core_version())
    return {
        "core_version": core_version,
        "package_version": __version__,
        "matches": core_version.split("-", 1)[0] == __version__,
        "path": _native_core_path(module),
    }


def check_rust_simd_core() -> dict[str, Any]:
    try:
        from synapse_shield import _native, synapse_core_rs

        if synapse_core_rs and synapse_core_rs.is_rust_core_active():
            status = rust_core_version_status()
            if status is not None and not status["matches"]:
                return {
                    "name": "Native Rust SIMD Core",
                    "passed": False,
                    "warning": False,
                    "message": (
                        f"Version mismatch: Rust core {status['core_version']} != package "
                        f"{status['package_version']} (loaded from {status['path']}). Delete the stale "
                        "binary or rebuild with `maturin develop --release`."
                    ),
                }
            loaded_from = f", {status['core_version']} from {status['path']}" if status else ""
            return {
                "name": "Native Rust SIMD Core",
                "passed": True,
                "warning": False,
                "message": f"PyO3 AVX2/NEON SIMD extension is active & accelerated{loaded_from}",
            }
    except _native.NATIVE_ERRORS:
        pass
    return {
        "name": "Native Rust SIMD Core",
        "passed": True,
        "warning": True,
        "message": "Rust core not compiled; running pure Python/NumPy fallback (~5x slower)",
    }


def check_ai_model_weights() -> dict[str, Any]:
    from synapse_shield.models import SynapseHybridModel

    try:
        t0 = time.perf_counter_ns()
        model = SynapseHybridModel()
        dummy_mouse = [[0.0] * 5 for _ in range(60)]
        dummy_static = [0.0] * 8
        model.predict(dummy_mouse, dummy_static)
        t_us = (time.perf_counter_ns() - t0) / 1000.0
        return {
            "name": "1D-CNN AI Micro-Brain",
            "passed": True,
            "warning": False,
            "message": f"Weights verified ({model.weights_path}, cnn_mode={model.cnn_mode}, warmup: {t_us:.1f}µs)",
        }
    except Exception as e:
        return {
            "name": "1D-CNN AI Micro-Brain",
            "passed": False,
            "warning": False,
            "message": f"Failed to load AI model weights: {e}",
        }


def check_cryptographic_engine() -> dict[str, Any]:
    from synapse_shield.tokens import (
        generate_challenge,
        get_previous_secret_key,
    )

    env_key = os.environ.get("SYNAPSE_SECRET_KEY")
    is_env_set = bool(env_key and len(env_key) >= 32)

    ch = generate_challenge(expires_in_sec=60, client_ip="192.168.1.100", user_agent="Mozilla/5.0 DoctorAudit")
    parts = ch["challenge"].split(".")
    has_binding = len(parts) == 4

    warning = not is_env_set
    msg = "HMAC-SHA256 active, Client Binding enabled"
    if warning:
        msg += " (Warning: SYNAPSE_SECRET_KEY not in env; using persistent file fallback)"
    else:
        msg += " (Production SYNAPSE_SECRET_KEY configured)"
    if get_previous_secret_key() is not None:
        msg += ", dual-key rotation active (SYNAPSE_SECRET_KEY_PREVIOUS)"

    return {
        "name": "Cryptographic Token & Binding",
        "passed": has_binding,
        "warning": warning,
        "message": msg,
    }


def check_storage_wal() -> dict[str, Any]:
    from synapse_shield.storage import NonceResult, get_storage, normalize_nonce_result

    server_missing = None
    try:
        from synapse_shield.main import DB_FILE, get_connection
    except ImportError as e:
        # A bare `pip install synapse-shield` has no FastAPI/uvicorn. Audit storage anyway
        # instead of crashing the whole doctor run with a traceback.
        import sqlite3

        from synapse_shield.storage import DB_FILE

        server_missing = getattr(e, "name", None) or str(e)

        def get_connection():
            return sqlite3.connect(DB_FILE, timeout=10)

    conn = None
    try:
        conn = get_connection()
        cursor = conn.cursor()
        cursor.execute("PRAGMA journal_mode;")
        row = cursor.fetchone()
        journal_mode = row[0].lower() if row else "unknown"
        if server_missing:
            conn.close()
            conn = None

        storage = get_storage()
        test_nonce = f"doctor_audit_{int(time.time() * 1000)}"
        c1 = normalize_nonce_result(storage.consume_nonce(test_nonce, ttl_sec=10))
        c2 = normalize_nonce_result(storage.consume_nonce(test_nonce, ttl_sec=10))
        unavailable = c1 is NonceResult.UNAVAILABLE or c2 is NonceResult.UNAVAILABLE
        replay_ok = c1 is NonceResult.FRESH and c2 is NonceResult.REPLAY

        is_wal = journal_mode == "wal"
        if unavailable:
            msg = f"Nonce store unavailable ({DB_FILE}, journal: {journal_mode}, atomic nonce: unavailable)"
        elif replay_ok:
            msg = f"SQLite DB ok ({DB_FILE}, journal: {journal_mode}, atomic nonce: ok)"
        else:
            msg = (
                f"Replay defense check failed ({DB_FILE}, journal: {journal_mode}, "
                f"atomic nonce: {c1.value}/{c2.value})"
            )
        if server_missing:
            msg += (
                f" | Server extras missing ({server_missing}): "
                "`synapse-shield run` needs pip install \"synapse-shield[server]\""
            )
        return {
            "name": "Storage & WAL Replay Defense",
            "passed": replay_ok,
            "warning": (not is_wal) or bool(server_missing),
            "message": msg,
        }
    except Exception as e:
        return {
            "name": "Storage & WAL Replay Defense",
            "passed": False,
            "warning": False,
            "message": f"Storage engine error: {e}",
        }


def check_network_proxy() -> dict[str, Any]:
    from synapse_shield.core import get_proxy_header_setting, get_trusted_proxies, resolve_client_ip

    trusted = get_trusted_proxies()
    proxy_header, is_valid = get_proxy_header_setting()
    raw_env = os.environ.get("SYNAPSE_PROXY_HEADER")
    spoofed = resolve_client_ip("203.0.113.1", {"x-forwarded-for": "8.8.8.8"}, trusted_proxies=trusted)
    spoof_prevented = spoofed == "203.0.113.1"
    warning = not is_valid
    if not is_valid:
        msg = f"SYNAPSE_PROXY_HEADER='{raw_env}' is invalid (falling back to '{proxy_header}'). Trusted proxies: {len(trusted)} configured"
    else:
        msg = f"SYNAPSE_PROXY_HEADER='{proxy_header}', Trusted proxies: {len(trusted)} configured, IP spoofing defense verified"
    return {
        "name": "Reverse Proxy & IP Shield",
        "passed": spoof_prevented,
        "warning": warning,
        "message": msg,
    }


def run_doctor() -> int:
    """
    Executes the full diagnostic test suite and prints results.
    Returns 0 on all pass, 1 on critical failure.
    """
    print(f"\n🛡️  Synapse Shield v{__version__} - System Diagnostics & Security Health Audit")
    print("=" * 76)

    checks = [
        check_python_environment(),
        check_rust_simd_core(),
        check_ai_model_weights(),
        check_cryptographic_engine(),
        check_storage_wal(),
        check_network_proxy(),
    ]

    all_passed = True
    has_warnings = False

    for c in checks:
        if not c["passed"]:
            all_passed = False
            status_tag = "[\033[91mFAIL\033[0m]"
        elif c.get("warning"):
            has_warnings = True
            status_tag = "[\033[93mWARN\033[0m]"
        else:
            status_tag = "[\033[92mPASS\033[0m]"

        print(f" {status_tag} {c['name']:<30} : {c['message']}")

    print("=" * 76)
    if not all_passed:
        print("❌ Critical issues detected. Please fix the failed items above.\n")
        return 1
    elif has_warnings:
        print("⚠️  System is healthy and operational, but some optimizations/warnings were noted.\n")
        return 0
    else:
        print("✅ All systems optimal! Synapse Shield is fully hardened and ready for production.\n")
        return 0
