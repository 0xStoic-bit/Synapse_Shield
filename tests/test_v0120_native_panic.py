"""
v0.12.0: Iron Rule 3 - Rust panic / FFI error must never crash the Python process.
Tests:
  1. crates/synapse_core_rs/Cargo.toml asserts release profile panic is not 'abort' (panic = 'unwind').
  2. REAL PyO3 PanicException is exported from synapse_core_rs and resolved by _native.py.
  3. Real Rust panic (_panic_for_tests_rs) raises PanicException, which derives from BaseException
     and NOT from Exception (documenting why NATIVE_ERRORS = (Exception, PanicException) is mandatory).
  4. Real Rust panic triggered via monkeypatch on native call sites (e.g. extract_features_rs, consume_nonce_rs)
     is caught by NATIVE_ERRORS, falls back gracefully to pure-Python or backend storage, and the process survives.
  5. KeyboardInterrupt and SystemExit still propagate cleanly (bare BaseException is never caught).
"""

from pathlib import Path
import pytest

from synapse_shield import _native, features
from synapse_shield.storage import NonceResult, SQLiteStorageBackend

try:
    from synapse_shield import synapse_core_rs
    HAS_RUST = synapse_core_rs is not None
except ImportError:
    HAS_RUST = False


def test_cargo_release_profile_not_abort():
    """Assert crates/synapse_core_rs/Cargo.toml does not use panic = 'abort' in [profile.release]."""
    cargo_path = Path(__file__).resolve().parent.parent / "crates" / "synapse_core_rs" / "Cargo.toml"
    assert cargo_path.exists(), f"Cargo.toml not found at {cargo_path}"

    content = cargo_path.read_text(encoding="utf-8")
    in_release = False
    panic_val = None

    for line in content.splitlines():
        trimmed = line.strip()
        if trimmed == "[profile.release]":
            in_release = True
            continue
        elif trimmed.startswith("[") and in_release:
            break
        if in_release and trimmed.startswith("panic"):
            panic_val = trimmed.split("=", 1)[1].strip().strip('"').strip("'")

    assert panic_val != "abort", f"Cargo.toml release profile must not be panic = 'abort', found: {panic_val}"
    assert panic_val == "unwind", f"Cargo.toml release profile should be panic = 'unwind', found: {panic_val}"


def test_real_pyo3_panic_exception_type():
    """Verify that _native.PanicException is the real PyO3 PanicException exported by synapse_core_rs."""
    if not HAS_RUST:
        pytest.skip("Rust core required for real PyO3 PanicException test")

    assert hasattr(synapse_core_rs, "PanicException"), "synapse_core_rs must export PanicException"
    assert _native.PanicException is synapse_core_rs.PanicException
    assert issubclass(_native.PanicException, BaseException)
    assert not issubclass(_native.PanicException, Exception), (
        "PanicException must NOT be a subclass of Exception (proves why NATIVE_ERRORS tuple is needed)"
    )


def test_real_rust_panic_raises_panic_exception():
    """Calling synapse_core_rs._panic_for_tests_rs() must raise real PyO3 PanicException."""
    if not HAS_RUST:
        pytest.skip("Rust core required for real Rust panic test")

    assert hasattr(synapse_core_rs, "_panic_for_tests_rs")

    with pytest.raises(_native.PanicException) as excinfo:
        synapse_core_rs._panic_for_tests_rs()

    assert "synapse test panic" in str(excinfo.value)


def test_features_extract_features_catches_real_rust_panic(monkeypatch):
    """When extract_features_rs panics in Rust, extract_features catches it and falls back to Python."""
    if not HAS_RUST:
        pytest.skip("Rust core required for real Rust panic test")

    telemetry = {
        "mouse_movements": [
            {"x": 100.0, "y": 200.0, "t": 1000.0},
            {"x": 110.0, "y": 205.0, "t": 1016.0},
            {"x": 120.0, "y": 210.0, "t": 1032.0},
            {"x": 130.0, "y": 215.0, "t": 1048.0},
        ],
        "clicks": [],
        "keystrokes": [],
        "scrolls": [],
        "browser": {"screen_width": 1920, "screen_height": 1080},
    }

    expected_feat = features.extract_features(telemetry, force_python=True)

    # Monkeypatch extract_features_rs to invoke the real Rust panic function
    def panic_wrapper(tel):
        synapse_core_rs._panic_for_tests_rs()

    monkeypatch.setattr(synapse_core_rs, "extract_features_rs", panic_wrapper)

    # Must survive the panic and match the Python fallback
    result_feat = features.extract_features(telemetry, force_python=False)
    assert result_feat == expected_feat
    assert result_feat["mouse_points"] == 4


def test_features_zerocopy_curvature_catches_real_rust_panic(monkeypatch):
    """When evaluate_curvature_zerocopy_rs panics in Rust, evaluate_curvature_zerocopy falls back to NumPy."""
    if not HAS_RUST:
        pytest.skip("Rust core required for real Rust panic test")

    x = [0.0, 10.0, 20.0, 30.0]
    y = [0.0, 1.0, 0.0, -1.0]
    t = [0.0, 16.0, 32.0, 48.0]

    def panic_wrapper(xv, yv, tv):
        synapse_core_rs._panic_for_tests_rs()

    monkeypatch.setattr(synapse_core_rs, "evaluate_curvature_zerocopy_rs", panic_wrapper)

    result = features.evaluate_curvature_zerocopy(x, y, t)
    assert isinstance(result, dict)
    assert "curvature_score" in result


def test_storage_consume_nonce_catches_real_rust_panic(monkeypatch, tmp_path):
    """When consume_nonce_rs panics in Rust, storage falls through to SQLite without crashing."""
    if not HAS_RUST:
        pytest.skip("Rust core required for real Rust panic test")

    db_path = str(tmp_path / "native_panic_storage.db")
    store = SQLiteStorageBackend(db_path=db_path)

    def panic_wrapper(nonce):
        synapse_core_rs._panic_for_tests_rs()

    monkeypatch.setattr(synapse_core_rs, "consume_nonce_rs", panic_wrapper)

    # First consumption: fresh via SQLite disk
    res1 = store.consume_nonce("test-real-panic-nonce", ttl_sec=60)
    assert res1 == NonceResult.FRESH

    # Second consumption: replayed via SQLite disk
    res2 = store.consume_nonce("test-real-panic-nonce", ttl_sec=60)
    assert res2 == NonceResult.REPLAY


def test_storage_is_ip_banned_catches_real_rust_panic(monkeypatch, tmp_path):
    """When is_ip_banned_rs panics in Rust, storage falls through to SQLite."""
    if not HAS_RUST:
        pytest.skip("Rust core required for real Rust panic test")

    db_path = str(tmp_path / "native_panic_storage.db")
    store = SQLiteStorageBackend(db_path=db_path)
    store.ban_ip("192.168.1.100", duration_sec=60)

    def panic_wrapper(ip):
        synapse_core_rs._panic_for_tests_rs()

    monkeypatch.setattr(synapse_core_rs, "is_ip_banned_rs", panic_wrapper)

    assert store.is_ip_banned("192.168.1.100") is True
    assert store.is_ip_banned("192.168.1.200") is False


def test_keyboard_interrupt_still_propagates(monkeypatch):
    """Verify that KeyboardInterrupt (BaseException) is NOT caught by NATIVE_ERRORS."""
    if not HAS_RUST:
        pytest.skip("Rust core required for native panic test")

    def mock_interrupt(*args, **kwargs):
        raise KeyboardInterrupt("simulated user interrupt")

    monkeypatch.setattr(synapse_core_rs, "extract_features_rs", mock_interrupt)

    with pytest.raises(KeyboardInterrupt):
        features.extract_features({"mouse_movements": []})
