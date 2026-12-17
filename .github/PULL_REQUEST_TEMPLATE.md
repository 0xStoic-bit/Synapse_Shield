## Summary

<!-- Describe what this PR changes and why. -->

Fixes #

## Type of Change

- [ ] Bug fix (non-breaking change that fixes an issue)
- [ ] Security hardening (if reporting an unpatched vulnerability, use [SECURITY.md](../SECURITY.md) instead of a public PR)
- [ ] New feature (non-breaking change that adds functionality)
- [ ] Breaking change (fix or feature that would cause existing functionality to change)
- [ ] Performance / Rust–Python parity improvement
- [ ] Documentation / tests / CI only

## How Has This Been Tested?

<!-- Paste the exact commands you ran and their results. -->

- [ ] `pytest tests/ -q`
- [ ] `ruff check src tests`
- [ ] `cargo test --locked` (if `crates/synapse_core_rs/` changed)
- [ ] `npm test` in `sdk-tests/` + `tsc --noEmit` (if SDKs changed)

## Checklist

- [ ] My changes preserve Zero-PII guarantees (no raw keystrokes or form text logged, stored, or transmitted).
- [ ] If Rust or Python feature extraction changed, Rust ↔ Python parity tests pass (`< 1e-5` tolerance).
- [ ] If adapter behavior changed, framework contract tests pass across all 6 adapters.
- [ ] I have added tests covering the new behavior or regression.
- [ ] I have updated relevant docs (`docs/`, `README.md`) if public behavior or env vars changed.
