"""Tests for scripts/bump_version.py line-ending preservation and version validation."""

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPT_PATH = REPO_ROOT / "scripts" / "bump_version.py"

VERSIONED_FILES = [
    "pyproject.toml",
    "crates/synapse_core_rs/Cargo.toml",
    "src/synapse_shield/_version.py",
    "synapse-shield-react/package.json",
    "synapse-shield-vue/package.json",
    "src/synapse_shield/static/synapse-sdk.js",
    "tests/test_sdk.py",
    "tests/test_v097_hardening.py",
    "README.md",
    "README_ZH.md",
    "synapse-shield-react/README.md",
    "synapse-shield-vue/README.md",
    "src/synapse_shield/static/index.html",
    "crates/synapse_core_rs/src/lib.rs",
    "src/synapse_shield/live_attacker.py",
    "site/index.html",
    "site/docs.html",
    "site/benchmarks.html",
    "site/pro.html",
]


def _copy_version_tree(dst_root: Path) -> dict[str, bytes]:
    snapshots: dict[str, bytes] = {}
    for rel in VERSIONED_FILES:
        src = REPO_ROOT / rel
        if not src.exists():
            continue
        raw = src.read_bytes()
        dst = dst_root / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_bytes(raw)
        snapshots[rel] = raw
    return snapshots


def _current_repo_version() -> str:
    content = (REPO_ROOT / "src/synapse_shield/_version.py").read_text(encoding="utf-8")
    m = re.search(r'__version__ = "([^"]+)"', content)
    assert m is not None
    return m.group(1)


def _run_bump(cwd: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(SCRIPT_PATH), *args],
        cwd=cwd,
        capture_output=True,
        text=True,
        encoding="utf-8",
    )


def test_bump_version_preserves_lf_and_crlf_and_only_changes_version(tmp_path: Path) -> None:
    before = _copy_version_tree(tmp_path)
    # Make the fixture deterministic on every OS (git checks files out with LF on Linux and may use CRLF on
    # Windows): force one LF file and one CRLF file in the temporary tree.
    lf_rel, crlf_rel = "src/synapse_shield/static/synapse-sdk.js", "pyproject.toml"
    lf_bytes = before[lf_rel].replace(b"\r\n", b"\n")
    crlf_bytes = before[crlf_rel].replace(b"\r\n", b"\n").replace(b"\n", b"\r\n")
    (tmp_path / lf_rel).write_bytes(lf_bytes)
    (tmp_path / crlf_rel).write_bytes(crlf_bytes)
    before[lf_rel] = lf_bytes
    before[crlf_rel] = crlf_bytes
    old_ver = _current_repo_version()
    new_ver = "0.99.9"

    # Sanity-check our fixture has both LF and CRLF files.
    assert b"\r\n" not in before["src/synapse_shield/static/synapse-sdk.js"]
    assert b"\n" in before["src/synapse_shield/static/synapse-sdk.js"]
    assert b"\r\n" in before["pyproject.toml"]

    proc = _run_bump(tmp_path, new_ver)
    assert proc.returncode == 0, f"stderr={proc.stderr!r}\nstdout={proc.stdout!r}"

    # LF file stays LF (zero CRLF introduced).
    sdk_after = (tmp_path / "src/synapse_shield/static/synapse-sdk.js").read_bytes()
    assert b"\r\n" not in sdk_after
    assert b"\n" in sdk_after
    assert new_ver.encode("ascii") in sdk_after

    # CRLF files stay CRLF (zero bare LF introduced).
    for rel, old_bytes in before.items():
        new_bytes = (tmp_path / rel).read_bytes()
        if b"\r\n" in old_bytes and b"\n" not in old_bytes.replace(b"\r\n", b""):
            assert b"\n" not in new_bytes.replace(b"\r\n", b""), f"{rel} lost CRLF line endings"

        # Byte-level diff: only the version substring changed.
        reverted = new_bytes.replace(new_ver.encode("ascii"), old_ver.encode("ascii"))
        assert reverted == old_bytes, f"{rel} had unexpected byte changes beyond the version string"


@pytest.mark.parametrize("bad_arg", ["--help", "-h", "abc", "0.12", "", "0.12.2/bad"])
def test_bump_version_rejects_invalid_versions_without_writing(tmp_path: Path, bad_arg: str) -> None:
    before = _copy_version_tree(tmp_path)

    proc = _run_bump(tmp_path, bad_arg)
    assert proc.returncode == 1
    combined = (proc.stdout + proc.stderr).lower()
    assert "usage" in combined or "kullanım" in combined

    for rel, old_bytes in before.items():
        assert (tmp_path / rel).read_bytes() == old_bytes, f"{rel} was modified on invalid input {bad_arg!r}"


def test_bump_version_accepts_prerelease_suffix(tmp_path: Path) -> None:
    _copy_version_tree(tmp_path)
    proc = _run_bump(tmp_path, "0.12.2-rc.1")
    assert proc.returncode == 0, proc.stderr
    ver_bytes = (tmp_path / "src/synapse_shield/_version.py").read_bytes()
    assert b'__version__ = "0.12.2-rc.1"' in ver_bytes
