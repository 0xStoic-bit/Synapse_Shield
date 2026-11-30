# Benchmarks and attack tests

Back to the [documentation index](README.md).

## Where the numbers come from

- **Human false positives** are measured on the public **SapiMouse** dataset (120 people, real mouse recordings) and the **CMU keystroke** dataset, replayed through the engine (`research/` tooling, not shipped).
- **Bot detection** is measured with synthetic attack generators (`synapse_shield.adversarial`, the red-team suite). No real bot traffic has been labelled yet, so treat bot numbers as "detects these generators", not as a production detection rate.

## Real-human false positives and short bots (v0.12.2)

| Measurement | v0.12.1 | v0.12.2 |
| :--- | :--- | :--- |
| Synthetic short bots (3–10 points, n = 1,000) allowed without a challenge | 8.5% | **0%** |
| SapiMouse single movements of 3–10 points blocked (n = 2,628) | 1.67% | **1.18%** |
| SapiMouse single movements of 3–10 points sent a proof-of-work challenge | 61.0% | 61.8% |
| SapiMouse single movements, all lengths, blocked (n = 21,351) | 2.64% | 2.58% |
| SapiMouse 2 / 6 / 20-second windows blocked | 2.3% / 0.97% / 0.46% | unchanged |
| CMU keystroke sessions blocked (n = 20,400) | 0.034% | unchanged |
| Synthetic bot detection (float and integer generators, n = 2,400) | 100% | 100% |

All the short bots that used to get through came from one generator that sends events at a perfectly constant interval. Below 11 points, the constant-timer and terminal-deceleration rules now feed the short-trace path (capped at 45, proof-of-work challenge) instead of adding risk that stayed under the challenge threshold. The cost is a slightly higher challenge rate for real short movements (+0.8 points); fewer real people are blocked. Same data, isolated database per run and one process per metric for both columns.

## Real-human false positives (v0.12.0)

| Measurement (real people) | v0.11.0 | v0.12.0 |
| :--- | :--- | :--- |
| SapiMouse single movements of 3–10 points blocked (n = 2,628) | 12.1% | **1.7%** |
| SapiMouse single movements, all lengths, blocked (n = 21,351) | 3.9% | 2.6% |
| SapiMouse 2 / 6 / 20-second windows blocked | 2.3% / 0.97% / 0.46% | 2.3% / 0.97% / 0.46% (unchanged) |
| CMU keystroke sessions blocked (n = 20,400) | 0.034% | 0.034% (unchanged) |
| Synthetic bot detection (float and integer generators, n = 2,400) | 100% | 100% |

The short-movement improvement comes from no longer letting rules whose statistic is undefined on very short traces (one acceleration value at 3 points, one curvature-rate value at 4 points) add a hard +65; under 11 points their contribution goes to the short-trace path (capped at 45, background proof-of-work). Both columns were measured on the same data with an isolated database per run and one process per window size; the window figures differ from the v0.11.0 table below because that table was measured with a shared database, where session history from earlier windows leaked into later ones.

Known gap at the time: about 8.5% of short (3–10 point) synthetic bots still got a clean allow without a challenge (closed in v0.12.2).

## Real-human false positives (v0.11.0)

| Measurement (SapiMouse, real people) | Before v0.11.0 | v0.11.0 |
| :--- | :--- | :--- |
| 6-second windows blocked, production weights | 19.0% | 1.4% |
| 20-second windows blocked, production weights | 19.2% | 0.5% |
| Single short cursor movements blocked | 50.0% | 4.9% |
| 2-second windows blocked | 18.0% | 2.4% |

"Production weights" means the 1D-CNN weights bundled in the package, which are what a Docker deployment loads; v0.11.0 runs that model in shadow mode. Measured before and after on the same seeds; details in the release notes.

## Attack simulation suite

```bash
synapse-shield run --port 8000   # in one terminal
synapse-shield test              # in another
```

`synapse-shield test` is a **smoke test**: the human controls are synthetic, and an HTTP error that carries no Synapse verdict counts as `Error`, never as a block. Vector #10 (humanised Bézier) is printed as a separate measurement row and does not affect the exit code. The exit code is non-zero if a verdict is wrong (1) or the server cannot be reached (2).

Measured on 2026-11-22 (v0.12.0). Reproduce with `python scripts/measure_readme_benchmarks.py`, which needs no server and sends nothing off the machine. Decision and risk come from a real `POST /api/score`. Latency is the median engine time (`analyze_behavior`) over 200 runs.

| Attack vector | Simulated signature | Detection mechanism | Decision | Risk | Latency |
| --- | --- | --- | --- | --- | --- |
| **Selenium crawler** | `navigator.webdriver = true` | WebDriver API detection | 🔴 BLOCK | 100.0% | 0.14 ms |
| **Linear bot** | Straightness = 1.000 & zero jerk | Straightness + velocity variance | 🔴 BLOCK | 100.0% | 0.36 ms |
| **Bézier stealth bot** | Quadratic Bézier, fixed 20 ms timer | Fixed-interval timer + synthetic tremor | 🔴 BLOCK | 100.0% | 0.37 ms |
| **Robotic auto-typer** | Fixed 50 ms key injections, no mouse | Keystroke biometrics + missing mouse telemetry | 🔴 BLOCK | 100.0% | 0.19 ms |
| **Burst flooder** | 8 human-looking requests in ~330 ms | Session behavioral invariance (shape hash) & IP strike ban | 🔴 BLOCK (6/8 blocked) | 100.0% | 0.40 ms |
| **Replay attack** | Re-sending a captured valid token | Single-use HMAC nonce | 🔴 BLOCK | 100.0% | — |
| **Natural human** | Ease-out curve, tremor, jittered timing | Biologic jerk & deceleration | 🟢 ALLOW (50/50 seeds) | 0.0% (max) | 0.61 ms |

> **Why the burst flooder is now blocked (6/8 blocked):** The benchmark generator sends repeated requests perturbed from a single trajectory template: requests 1–2 pass, request 3 is blocked by **Session Behavioral Invariance** (`SESSION_INVARIANCE_BOT`), requests 4–6 trigger an accumulating IP penalty, and request 7 onwards triggers a temporary IP ban (`"IP address temporarily banned due to suspicious activity"`). In line with our honest "detects these generators" framing, organic human traffic with diverse, unrepeated trajectories is not blocked by frequency alone without exceeding hard rate limits.

## Known limits

- Short humanised bots pass more often when proof-of-work is off; keep the short-trace challenge on.
- A bot that replays recorded human traces, each once and with small changes, looks human to the behavioural layer. Exact replays are blocked (trajectory fingerprint) and repeated shapes within a session are blocked (shape hash); the rest is the job of rate limits, proof-of-work cost and account-level protections.
- There is no real touchpad, pathological-tremor or real-bot dataset yet.

## Request latency (v0.12.2)

**Correction:** the v0.12.0 table below measured only `analyze_behavior`. The budget is per request, and a request also verifies the signed token, burns its nonce, computes the replay fingerprint and writes to the database. From v0.12.2 the table measures the whole decision (`core.evaluate_synapse_request_sync` with a valid token, isolated SQLite database, a fresh client IP per run), native Rust core loaded, CNN in its default shadow mode, 800 runs after 100 warm-up runs on one development machine (Windows, Python 3.12). Reproduce with `python scripts/measure_engine_latency.py --full-path --breakdown`; production histograms: `synapse_request_duration_seconds`.

| Cursor points | Whole request p50 / p95, v0.12.1 | Whole request p50 / p95, v0.12.2 |
| :--- | :--- | :--- |
| 60 | 1.15 / 1.87 ms | **0.65 / 1.11 ms** |
| 150 | 1.68 / 2.48 ms | **0.85 / 1.38 ms** |
| 300 (SDK maximum) | 2.46 / 3.39 ms | **1.19 / 1.88 ms** |

What changed: the trajectory shape hash and the replay fingerprint moved to the Rust core (bit-identical output; about 240 + 460 µs → 30 + 35 µs at 300 points), the tokenizer and shadow CNN were vectorised (identical CNN output), token verification parses its timestamps in one pass, and a few storage writes were merged.

Where it stands: the median is under 1 ms up to 150 points; the 95th percentile is still above 1 ms at every size, and the median is above it at 300 points. At 300 points the remaining time is mostly token decoding and verification (~0.38 ms, it grows with the payload), behavioural scoring (~0.39 ms, of which Rust feature extraction ~0.15 ms) and the durable nonce / storage writes (~0.13 ms).

## Engine latency (v0.12.0)

Median and 95th percentile of `analyze_behavior` only (see the correction above), with the native Rust core loaded, CNN in its default shadow mode, 500 runs after warm-up on one development machine (Windows, Python 3.12).

| Cursor points | Rust feature extraction (p50) | `analyze_behavior` p50 / p95 |
| :--- | :--- | :--- |
| 60 | 18 µs (v0.11.0: 33 µs) | 0.40 / 0.63 ms |
| 150 | 50 µs (v0.11.0: 154 µs) | 0.55 / 0.98 ms |
| 300 (SDK maximum) | 136 µs (v0.11.0: 592 µs) | 0.79 / 1.22 ms |

## Engine micro-benchmarks

```bash
synapse-shield benchmark
```

Profiles the kinematic feature extraction, the 1D-CNN and the end-to-end evaluation on your machine (ASCII or JSON report). Timings depend on the hardware and on whether the native Rust core is loaded (`synapse-shield doctor`).
