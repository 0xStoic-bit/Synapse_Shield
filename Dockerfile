# Stage 1: Build the native Rust PyO3 (abi3-py310) wheel from local source
FROM rust:1-slim-bookworm AS builder

RUN apt-get update && apt-get install -y --no-install-recommends \
    python3 \
    python3-venv \
    && rm -rf /var/lib/apt/lists/*

RUN python3 -m venv /opt/venv \
    && /opt/venv/bin/pip install --no-cache-dir "maturin>=1.5,<2.0"

WORKDIR /build

COPY pyproject.toml README.md LICENSE /build/
COPY crates/ /build/crates/
COPY src/ /build/src/

RUN /opt/venv/bin/maturin build --release --locked --out /wheels -i /opt/venv/bin/python

# Stage 2: Minimal Python runtime image (no Rust compiler toolchain)
FROM python:3.12-slim-bookworm

WORKDIR /app

COPY requirements.txt /app/
COPY --from=builder /wheels/*.whl /wheels/

RUN pip install --no-cache-dir -r requirements.txt \
    && pip install --no-cache-dir /wheels/*.whl \
    && rm -rf /wheels

ENV PYTHONUNBUFFERED=1 \
    SYNAPSE_DB_PATH=/app/data/synapse_shield.db \
    SYNAPSE_DATASET_PATH=/app/data/synapse_dataset.db

RUN groupadd -r synapse \
    && useradd -r -g synapse -d /app -s /sbin/nologin synapse \
    && mkdir -p /app/data \
    && chown -R synapse:synapse /app

USER synapse

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=3s --start-period=10s --retries=3 \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=2)"]

CMD ["uvicorn", "synapse_shield.main:app", "--host", "0.0.0.0", "--port", "8000"]
