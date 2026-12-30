import os

REQUEST_OUTCOMES = ("allow", "challenge", "block", "error")
REQUEST_STAGES = ("token_verify", "analyze_behavior", "fingerprint", "storage_writes")

try:
    from prometheus_client import CollectorRegistry, Counter, Gauge, Histogram, multiprocess

    if "PROMETHEUS_MULTIPROC_DIR" in os.environ:
        registry = CollectorRegistry()
        multiprocess.MultiProcessCollector(registry)
    else:
        from prometheus_client import REGISTRY as registry

    synapse_requests_total = Counter(
        "synapse_requests_total",
        "Total number of requests analyzed by Synapse Shield",
        ["status", "classification"],
        registry=registry,
    )

    LATENCY_BUCKETS = (0.0001, 0.00025, 0.0005, 0.00075, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.075, 0.1, 0.25, 0.5, 1.0)

    synapse_inference_latency_seconds = Histogram(
        "synapse_inference_latency_seconds",
        "Time spent running analyze_behavior (inference only; excludes token, fingerprint, and storage overhead)",
        registry=registry,
        buckets=LATENCY_BUCKETS,
    )

    synapse_request_duration_seconds = Histogram(
        "synapse_request_duration_seconds",
        "End-to-end Synapse Shield request decision duration (token, fingerprint, storage, and inference)",
        ["outcome"],
        registry=registry,
        buckets=LATENCY_BUCKETS,
    )
    for _outcome in REQUEST_OUTCOMES:
        synapse_request_duration_seconds.labels(outcome=_outcome)

    synapse_stage_duration_seconds = Histogram(
        "synapse_stage_duration_seconds",
        "Per-stage Synapse Shield request decision duration (token_verify, analyze_behavior, fingerprint, storage_writes)",
        ["stage"],
        registry=registry,
        buckets=LATENCY_BUCKETS,
    )
    for _stage in REQUEST_STAGES:
        synapse_stage_duration_seconds.labels(stage=_stage)

    synapse_replays_detected_total = Counter(
        "synapse_replays_detected_total",
        "Total replay attacks prevented by Synapse Shield",
        registry=registry,
    )

    synapse_trajectory_replay_total = Counter(
        "synapse_trajectory_replay_total",
        "Requests whose pointer trajectory fingerprint was already accepted within its TTL (single-request replay)",
        ["mode"],
        registry=registry,
    )

    synapse_active_bans = Gauge(
        "synapse_active_bans",
        "Current number of actively quarantined IP addresses",
        registry=registry,
    )

    synapse_pow_solved_total = Counter(
        "synapse_pow_solved_total",
        "Total Proof of Work puzzles successfully verified",
        registry=registry,
    )

    synapse_shadow_requests_total = Counter(
        "synapse_shadow_requests_total",
        "Total requests evaluated under Shadow Mode",
        ["action", "classification"],
        registry=registry,
    )

    synapse_shadow_cohort_total = Counter(
        "synapse_shadow_cohort_total",
        "Shadow Mode verdicts per coarse input cohort (input class x devicePixelRatio bucket)",
        ["action", "input", "dpr"],
        registry=registry,
    )

    synapse_shadow_rules_total = Counter(
        "synapse_shadow_rules_total",
        "Rules behind Shadow Mode block verdicts, per coarse input cohort (stable rule codes)",
        ["input", "dpr", "rule"],
        registry=registry,
    )

    synapse_shadow_outcomes_total = Counter(
        "synapse_shadow_outcomes_total",
        "Host-reported session outcomes joined with the Shadow Mode verdict and cohort (no traces stored)",
        ["simulated_action", "input", "dpr", "outcome"],
        registry=registry,
    )

    synapse_nonce_store_unavailable_total = Counter(
        "synapse_nonce_store_unavailable_total",
        "Total 503 responses caused by nonce storage unavailability",
        ["path"],
        registry=registry,
    )

    synapse_native_fallback_total = Counter(
        "synapse_native_fallback_total",
        "Total native Rust PyO3 exceptions or panics that fell back to Python or SQLite",
        ["site"],
        registry=registry,
    )

    synapse_proxy_config_warnings_total = Counter(
        "synapse_proxy_config_warnings_total",
        "Reverse proxy header configuration warnings detected on trusted proxy requests",
        ["kind"],
        registry=registry,
    )

    synapse_redis_circuit_open = Gauge(
        "synapse_redis_circuit_open",
        "Whether the Redis storage circuit breaker is currently open (1) or closed (0)",
        registry=registry,
    )

    synapse_redis_fallback_total = Counter(
        "synapse_redis_fallback_total",
        "Total Redis storage operations that fell back to local SQLite",
        ["op", "reason"],
        registry=registry,
    )

    METRICS_ENABLED = True
except ImportError:
    METRICS_ENABLED = False
    synapse_requests_total = None
    synapse_inference_latency_seconds = None
    synapse_request_duration_seconds = None
    synapse_stage_duration_seconds = None
    synapse_replays_detected_total = None
    synapse_trajectory_replay_total = None
    synapse_active_bans = None
    synapse_pow_solved_total = None
    synapse_shadow_requests_total = None
    synapse_shadow_cohort_total = None
    synapse_shadow_outcomes_total = None
    synapse_shadow_rules_total = None
    synapse_nonce_store_unavailable_total = None
    synapse_native_fallback_total = None
    synapse_proxy_config_warnings_total = None
    synapse_redis_circuit_open = None
    synapse_redis_fallback_total = None
