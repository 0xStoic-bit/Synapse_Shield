"""
Synapse Shield - Automated Version Synchronization Script
Usage:
    python scripts/bump_version.py 0.12.2
"""

from pathlib import Path
import re
import sys

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8")

VERSION_RE = re.compile(r"^\d+\.\d+\.\d+([.-]?[0-9A-Za-z.]+)?\Z")


def _update_file(path: Path, transform) -> bool:
    """Read and write with newline='' so existing LF/CRLF bytes are preserved verbatim."""
    with open(path, "r", encoding="utf-8", newline="") as f:
        content = f.read()
    updated = transform(content)
    if updated != content:
        with open(path, "w", encoding="utf-8", newline="") as f:
            f.write(updated)
    return True


def bump_version(new_version: str, root: Path | str = ".") -> int:
    root_path = Path(root)

    # 1. pyproject.toml güncelle
    pyproject_path = root_path / "pyproject.toml"
    _update_file(
        pyproject_path,
        lambda c: re.sub(r'version = "[^"]+"', f'version = "{new_version}"', c),
    )
    print(f"✔ pyproject.toml -> {new_version}")

    # 1.1 crates/synapse_core_rs/Cargo.toml güncelle
    cargo_rel = "crates/synapse_core_rs/Cargo.toml"
    try:
        _update_file(
            root_path / cargo_rel,
            lambda c: re.sub(r'version = "[^"]+"', f'version = "{new_version}"', c, count=1),
        )
        print(f"✔ {cargo_rel} -> {new_version}")
    except FileNotFoundError:
        pass

    # 2. _version.py güncelle (__init__.py sürümü buradan içe aktarır: `from ._version import __version__`)
    init_rel = "src/synapse_shield/_version.py"
    try:
        with open(root_path / init_rel, "r", encoding="utf-8", newline="") as f:
            content = f.read()
        updated, n_sub = re.subn(r'__version__ = "[^"]+"', f'__version__ = "{new_version}"', content)
        if n_sub != 1:
            sys.exit(f"✘ {init_rel}: __version__ satırı bulunamadı, sürüm senkronize edilemedi")
        if updated != content:
            with open(root_path / init_rel, "w", encoding="utf-8", newline="") as f:
                f.write(updated)
        print(f"✔ {init_rel} -> {new_version}")
    except FileNotFoundError:
        sys.exit(f"✘ {init_rel} bulunamadı, sürüm senkronize edilemedi")

    # 3. synapse-shield-react package.json & README.md
    for pkg_rel in ["synapse-shield-react/package.json", "synapse-shield-vue/package.json"]:
        try:
            _update_file(
                root_path / pkg_rel,
                lambda c: re.sub(r'"version": "[^"]+"', f'"version": "{new_version}"', c),
            )
            print(f"✔ {pkg_rel} -> {new_version}")
        except FileNotFoundError:
            pass

    # 4. synapse-sdk.js header
    sdk_rel = "src/synapse_shield/static/synapse-sdk.js"
    try:
        _update_file(
            root_path / sdk_rel,
            lambda c: re.sub(r"Synapse Shield SDK v[0-9\.]+", f"Synapse Shield SDK v{new_version}", c),
        )
        print(f"✔ {sdk_rel} -> {new_version}")
    except FileNotFoundError:
        pass

    # 5. test_sdk.py & test_v097_hardening.py assertions
    test_sdk_rel = "tests/test_sdk.py"
    try:
        _update_file(
            root_path / test_sdk_rel,
            lambda c: re.sub(r"Synapse Shield SDK v[0-9\.]+", f"Synapse Shield SDK v{new_version}", c),
        )
        print(f"✔ {test_sdk_rel} -> {new_version}")
    except FileNotFoundError:
        pass

    test_v097_rel = "tests/test_v097_hardening.py"
    try:
        _update_file(
            root_path / test_v097_rel,
            lambda c: re.sub(r'assert __version__ == "[^"]+"', f'assert __version__ == "{new_version}"', c),
        )
        print(f"✔ {test_v097_rel} -> {new_version}")
    except FileNotFoundError:
        pass

    # 6. README.md files & Chinese README
    nodots = new_version.replace(".", "")

    def _update_readme(c: str) -> str:
        c = re.sub(r"Features \(v[0-9\.]+\)", f"Features (v{new_version})", c)
        c = re.sub(
            r"Key Features & Security Architecture \(v[0-9\.]+\)",
            f"Key Features & Security Architecture (v{new_version})",
            c,
        )
        c = re.sub(r"核心特性与安全架构 \(v[0-9\.]+\)", f"核心特性与安全架构 (v{new_version})", c)
        c = re.sub(
            r"#\-key\-features\-\-security\-architecture\-v[0-9]+",
            f"#-key-features--security-architecture-v{nodots}",
            c,
        )
        c = re.sub(r"#\-核心特性与安全架构\-v[0-9]+", f"#-核心特性与安全架构-v{nodots}", c)
        return c

    for r_rel in ["README.md", "README_ZH.md", "synapse-shield-react/README.md", "synapse-shield-vue/README.md"]:
        try:
            _update_file(root_path / r_rel, _update_readme)
            print(f"✔ {r_rel} -> {new_version}")
        except FileNotFoundError:
            pass

    # 7. static/index.html
    index_html_rel = "src/synapse_shield/static/index.html"
    try:
        _update_file(
            root_path / index_html_rel,
            lambda c: re.sub(r"\(v0\.[0-9\.]+\)", f"(v{new_version})", c),
        )
        print(f"✔ {index_html_rel} -> {new_version}")
    except FileNotFoundError:
        pass

    # 8. crates/synapse_core_rs/src/lib.rs version string
    rust_lib_rel = "crates/synapse_core_rs/src/lib.rs"
    try:
        _update_file(
            root_path / rust_lib_rel,
            lambda c: re.sub(r'"[0-9\.]+-native-rust"', f'"{new_version}-native-rust"', c),
        )
        print(f"✔ {rust_lib_rel} -> {new_version}-native-rust")
    except FileNotFoundError:
        pass

    # 9. live_attacker.py
    live_attacker_rel = "src/synapse_shield/live_attacker.py"
    try:
        _update_file(
            root_path / live_attacker_rel,
            lambda c: re.sub(r"SYNAPSE SHIELD v[0-9\.]+", f"SYNAPSE SHIELD v{new_version}", c),
        )
        print(f"✔ {live_attacker_rel} -> {new_version}")
    except FileNotFoundError:
        pass

    # 10. site/*.html (GitHub Pages)
    def _update_site_html(c: str) -> str:
        c = re.sub(r'(<span class="brand-badge">v)[0-9\.]+(</span>)', rf"\g<1>{new_version}\2", c)
        c = re.sub(r"(Synapse Shield v)[0-9\.]+", rf"\g<1>{new_version}", c)
        c = re.sub(r"(v0\.12\.2 – v)[0-9\.]+", rf"\g<1>{new_version}", c)
        return c

    for site_rel in ["site/index.html", "site/docs.html", "site/benchmarks.html", "site/pro.html"]:
        try:
            _update_file(root_path / site_rel, _update_site_html)
            print(f"✔ {site_rel} -> {new_version}")
        except FileNotFoundError:
            pass

    print(f"\n🚀 Sürüm senkronizasyonu tamamlandı: v{new_version}")
    return 0


def main(argv: list[str] | None = None, root: Path | str = ".") -> int:
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 1 or not VERSION_RE.fullmatch(args[0].strip()):
        print("Usage: python scripts/bump_version.py <version> (e.g. 0.12.2)")
        return 1
    return bump_version(args[0].strip(), root=root)


if __name__ == "__main__":
    raise SystemExit(main())
