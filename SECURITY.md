# Security Policy

## Supported Versions

Synapse Shield is currently in active production development. We strongly recommend always deploying the latest release to ensure you have the latest behavioral biometrics models, anomaly detection heuristics, cryptographic safeguards, and DoS mitigations.

| Version | Supported          | Status |
| ------- | ------------------ | ------ |
| 0.12.x  | :white_check_mark: | **Current Stable** |
| 0.11.x  | :x:                | Upgrade to 0.12.x: the security fixes below are not backported |
| < 0.11.0 | :x:               | End of Life (Unsupported) |

> **0.12.3 – 0.12.4 hardening:** the RFC 7239 `Forwarded` parser now splits outside quoted strings, fails closed back to the socket peer on unclosed double quotes or dangling backslash escapes (preventing attacker input from swallowing trailing trusted proxy hops), and halts right-to-left hop walking on `for=unknown` or obfuscated `for=_...` hops; Python and Rust keystroke event-pairing and boolean/numeric filtering now match on crafted event mixes; `RedisStorageBackend` adds a configurable circuit breaker (`SYNAPSE_REDIS_CB_THRESHOLD`, `SYNAPSE_REDIS_CB_COOLDOWN_SEC`) with a single-flight half-open probe so concurrent requests stay on the local SQLite fallback instead of stampeding an unhealthy Redis. No breaking changes.

> **0.12.2 hardening:** short constant-timer bots that previously passed without a challenge are now challenged; Litestar guards return the real `503 NONCE_STORE_UNAVAILABLE` instead of a 403; the in-memory IP-ban table no longer does a full scan under its lock on every new ban when it is full (a slowdown an attacker could trigger with many banned addresses); native trajectory hashing uses the audited RustCrypto `sha2` / `hmac` crates; release wheels are built from a committed `Cargo.lock` with `--locked`. No breaking changes.

> **0.12.1 security fixes (upgrade recommended):** with `SYNAPSE_DEV_MODE=1` behind a local reverse proxy, the dashboard console WebSocket (`/ws/terminal`) still opened without the admin secret (the HTTP admin endpoints were fixed in 0.12.0); the Rust core and the Python fallback disagreed on string or `null` numeric fields; during a nonce-store outage a solved proof-of-work got a 429 instead of a 503, a legitimate retry could be counted as a replay, and 503 responses skipped the 10-second request limit. Also fixes `synapse-shield doctor` reporting a false storage failure on 0.12.0. No breaking changes.

> **0.12.0 security fixes (upgrade recommended):** a behavioural-layer bypass on phone-width screens with a spoofed touch flag; client IP spoofing through forwarding headers behind a reverse proxy (and a `SYNAPSE_DEV_MODE` admin bypass through a local proxy); verdict differences between the native Rust core and the Python fallback for malformed telemetry; storage errors being treated as replays. **Breaking:** the client IP is now read only from the header named in `SYNAPSE_PROXY_HEADER` (default `x-forwarded-for`); Cloudflare deployments must set `SYNAPSE_PROXY_HEADER=cf-connecting-ip`. See [docs/CONFIGURATION.md](docs/CONFIGURATION.md).

> **Browser SDK note:** SDK builds up to and including 0.10.4 can send typed characters in clear text for multi-unit keys (emoji, Turkish `İ`, ligature keys). Starting with 0.10.5, the server masks every key that is not on a closed allow-list of control keys (`Enter`, `ArrowLeft`, `F1`–`F24`, …) after token verification, so older clients no longer leak text past the gateway. Upgrading the SDK is still recommended.

## Reporting a Vulnerability

If you discover any security-related vulnerabilities (such as cryptographic flaws in HMAC/token evaluation, bypasses for the 1D-CNN or Rust SIMD differential curvature engine, memory/resource exhaustion vectors, or rate-anomaly bypasses), please do NOT report them via public GitHub issues.

Instead, please submit a responsible disclosure report privately via:
- **GitHub Security Advisory (Recommended):** Submit privately via [Security Advisories](https://github.com/0xStoic-bit/Synapse_Shield/security/advisories)

We adhere to the following coordinated disclosure protocol:
1. We will acknowledge receipt of your report as soon as feasible (typically within **3–5 business days**).
2. We will investigate the issue, reproduce the vector, and assess its severity (CVSS).
3. If confirmed, we will develop a mitigation, provide a target release timeline, and offer you early access to validate the patch.
4. For confirmed vulnerabilities with a working Proof-of-Concept (PoC), a CVE identifier may be requested, and you will be prominently credited in our release notes (unless you prefer to remain anonymous).

> **Notice:** Synapse Shield is a community-driven open-source project and does **not** offer a monetary bug bounty program. Automated scanner outputs (e.g., header lints, TLS informational notes) without a functional, demonstrated exploit vector will be closed as invalid.

### Scope & Priority Threat Vectors
The following areas are of critical interest during security audits:
- **Cryptographic Protocols:** HMAC-SHA256 signature forgery, nonce consumption order, and replay attack vectors.
- **Biometric & Kinematic Bypasses:** Novel adversarial curve synthesis evading differential curvature ($\kappa(t)$) or keystroke dynamics.
- **Algorithmic Complexity & DoS:** Resource exhaustion vectors in FastAPI, Event Loop blocking, or unbounded mathematical loops.
- **ASGI & Async Stream Safety:** Channel starvation, request body desync, or memory exhaustion vectors in raw ASGI 3.0, Litestar, and Sanic middleware pipelines.
- **Browser Anti-Tampering & Stealth:** Evasions bypassing WebGL, Canvas, and V8 native prototype integrity checks.
- **Native Memory & FFI Safety:** Buffer boundaries, unaligned access, or memory safety in the Rust PyO3 core (`synapse_core_rs`).

*Note: Minor theoretical issues requiring impossible human reaction speeds (< 100ms full trajectory completion) or unattainable sub-millisecond local network conditions may be evaluated as Accepted Risk.*

> Operators: see [docs/PRIVACY_OPERATOR_NOTES.md](docs/PRIVACY_OPERATOR_NOTES.md) for what data is processed, stored and for how long.
