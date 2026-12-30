# Monitoring assets

Ready-made Grafana and Prometheus files for [shadow mode](../../docs/SHADOW_MODE.md).

| File | What it is |
| :--- | :--- |
| `grafana-shadow-cohorts.json` | Grafana dashboard: would-block rate per cohort, completed-but-would-block sessions, top rules, rule × cohort |
| `grafana-operational-health.json` | Grafana dashboard: full request under-1ms budget share & duration (by `outcome`, including `outcome!="error"`), per-stage p95 breakdown (`synapse_stage_duration_seconds{stage}`), `analyze_behavior` latency, 503 nonce-store unavailability, native fallbacks, proxy config warnings, and Redis circuit breaker state & SQLite fallbacks |
| `shadow-alerts.yml` | Prometheus alert rules that compare cohorts with each other and need at least 200 sessions before firing |
| `recording-rules.yml` | Prometheus recording rules for under-1ms request duration share (all outcomes & `outcome!="error"`), request/stage/`analyze_behavior` quantiles, operational health counters, and Redis circuit breaker metrics |

The server must expose Prometheus metrics (`pip install "synapse-shield[metrics]"`, scrape `GET /metrics/prometheus` with `Authorization: Bearer $SYNAPSE_ADMIN_SECRET`); see [Configuration](../../docs/CONFIGURATION.md#prometheus-metrics).

The PromQL is checked against the metric and label names in CI, but not executed. Load it in a test Prometheus before relying on it.
