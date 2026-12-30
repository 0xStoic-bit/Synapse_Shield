import asyncio
import atexit
import functools
import json
import os
import sqlite3
import tempfile
import threading
from datetime import datetime, timedelta, timezone
from typing import Any
import urllib.request
import urllib.error
import urllib.parse
import hashlib
import hmac
import logging

# pyrefly: ignore [missing-import]
import uvicorn
from fastapi import BackgroundTasks, FastAPI, HTTPException, Query, Request, WebSocket, WebSocketDisconnect, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
import time
from collections import OrderedDict

from synapse_shield._version import __version__
from synapse_shield.core import (
    SECRET_KEY,
    _evaluate_synapse_request_sync_inner,
    anonymize_ip,
    get_trusted_proxies,
    resolve_client_ip,
)
from synapse_shield.engine import analyze_behavior
from synapse_shield import metrics as prom
from synapse_shield.privacy import sanitize_keystrokes
from synapse_shield.storage import get_storage
from synapse_shield.tokens import generate_challenge

logger = logging.getLogger("synapse_shield.main")

_get_trusted_proxies = get_trusted_proxies
TRUSTED_PROXIES = _get_trusted_proxies()

DB_FILE = os.environ.get("SYNAPSE_DB_PATH", os.path.join(tempfile.gettempdir(), "synapse_shield.db"))
DATASET_DB_FILE = os.environ.get("SYNAPSE_DATASET_PATH", os.path.join(tempfile.gettempdir(), "synapse_dataset.db"))

# Thread-local SQLite bağlantı yönetimi
# NOT: asyncio.to_thread ile kullanıldığında, ThreadPoolExecutor'dan farklı thread'ler
# gelebilir. Küçük ölçekte (default pool_size=min(32, os.cpu_count()+4)) sorun olmaz,
# ancak yüksek ölçekte connection sayısı pool_size kadar olabilir.
_thread_local = threading.local()
_dataset_thread_local = threading.local()
_open_connections: set[sqlite3.Connection] = set()
_connections_lock = threading.Lock()


def get_connection() -> sqlite3.Connection:
    """Thread-local SQLite bağlantısı döndürür. Açılan tüm bağlantılar havuzda güvenle izlenir."""
    conn = getattr(_thread_local, "connection", None)
    if conn is None:
        conn = sqlite3.connect(DB_FILE, check_same_thread=False, timeout=10.0)
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        conn.execute("PRAGMA wal_autocheckpoint=1000;")
        _thread_local.connection = conn
        with _connections_lock:
            _open_connections.add(conn)
    return conn


def get_dataset_connection() -> sqlite3.Connection:
    conn = getattr(_dataset_thread_local, "connection", None)
    if conn is None:
        conn = sqlite3.connect(DATASET_DB_FILE, check_same_thread=False, timeout=10.0)
        conn.execute("PRAGMA journal_mode=WAL;")
        _dataset_thread_local.connection = conn
        with _connections_lock:
            _open_connections.add(conn)
    return conn


def _cleanup_connections():
    """atexit hook: Thread-local ve worker havuzundaki tüm açık SQLite bağlantılarını güvenle kapatır."""
    with _connections_lock:
        for conn in list(_open_connections):
            try:
                conn.close()
            except Exception:
                pass
        _open_connections.clear()
    _thread_local.connection = None
    _dataset_thread_local.connection = None


atexit.register(_cleanup_connections)
close_all_connections = _cleanup_connections


def init_db():
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT,
            ip TEXT,
            user_agent TEXT,
            bot_score REAL,
            classification TEXT,
            threat_type TEXT DEFAULT 'UNKNOWN',
            reasons TEXT,
            features TEXT,
            telemetry TEXT
        )
    """)
    # Migration check: eğer logs tablosu önceden varsa ve threat_type kolonu yoksa ekle
    cursor.execute("PRAGMA table_info(logs)")
    columns = [col[1] for col in cursor.fetchall()]
    if "threat_type" not in columns:
        cursor.execute("ALTER TABLE logs ADD COLUMN threat_type TEXT DEFAULT 'UNKNOWN'")

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS banned_ips (
            ip TEXT PRIMARY KEY,
            banned_until TEXT,
            reason TEXT
        )
    """)
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS used_nonces (
            nonce TEXT PRIMARY KEY,
            expires_at INTEGER
        )
    """)
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS webhook_settings (
            id INTEGER PRIMARY KEY,
            discord_url TEXT,
            telegram_token TEXT,
            telegram_chat_id TEXT
        )
    """)
    cursor.execute(
        "INSERT OR IGNORE INTO webhook_settings (id, discord_url, telegram_token, telegram_chat_id) VALUES (1, '', '', '')"
    )
    conn.commit()


init_db()




def init_dataset_db():
    conn = get_dataset_connection()
    cursor = conn.cursor()
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS raw_telemetry (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT,
            mouse_movements TEXT,
            keystrokes TEXT,
            clicks TEXT,
            scrolls TEXT,
            browser TEXT
        )
    """)
    conn.commit()


init_dataset_db()


def prune_old_records(retention_days: int | None = None) -> dict[str, int]:
    """
    Automatic Data Retention / TTL cleanup for logs and raw_telemetry tables.
    Prunes records older than SYNAPSE_LOG_RETENTION_DAYS (default: 14 days).
    """
    if retention_days is None:
        try:
            retention_days = int(os.environ.get("SYNAPSE_LOG_RETENTION_DAYS", "14"))
        except ValueError:
            retention_days = 14

    cutoff = (datetime.now(timezone.utc) - timedelta(days=retention_days)).isoformat()
    pruned = {"logs": 0, "raw_telemetry": 0}

    try:
        conn = get_connection()
        cursor = conn.cursor()
        cursor.execute("DELETE FROM logs WHERE timestamp < ?", (cutoff,))
        pruned["logs"] = cursor.rowcount
        conn.commit()
    except Exception:
        pass

    try:
        conn_ds = get_dataset_connection()
        cursor_ds = conn_ds.cursor()
        cursor_ds.execute("DELETE FROM raw_telemetry WHERE timestamp < ?", (cutoff,))
        pruned["raw_telemetry"] = cursor_ds.rowcount
        conn_ds.commit()
    except Exception:
        pass

    return pruned


prune_old_records()

app = FastAPI(title="Synapse Shield - Behavioral Bot Detection Engine")


class ConnectionManager:
    def __init__(self):
        self.active_connections: list[WebSocket] = []

    async def connect(self, websocket: WebSocket):
        await websocket.accept()
        self.active_connections.append(websocket)

    def disconnect(self, websocket: WebSocket):
        if websocket in self.active_connections:
            self.active_connections.remove(websocket)

    async def broadcast(self, message: str):
        for connection in self.active_connections:
            try:
                await connection.send_text(message)
            except Exception:
                pass


manager = ConnectionManager()


def _get_cors_origins() -> list:
    """
    CORS origin listesini belirler:
    1. SYNAPSE_CORS_ORIGINS env variable'ı (virgülle ayrılmış origin'ler)
    2. SYNAPSE_DEV_MODE=1 ise yaygın localhost port'ları otomatik eklenir
    3. Hiçbiri yoksa CORS middleware eklenmez
    """
    env_origins = os.environ.get("SYNAPSE_CORS_ORIGINS", "")
    if env_origins:
        return [o.strip() for o in env_origins.split(",") if o.strip()]
    if os.environ.get("SYNAPSE_DEV_MODE", "").lower() in ("1", "true", "yes"):
        return [
            "http://localhost:3000",
            "http://localhost:5173",
            "http://localhost:8080",
            "http://127.0.0.1:3000",
            "http://127.0.0.1:5173",
            "http://127.0.0.1:8080",
        ]
    return []


_cors_origins = _get_cors_origins()

if _cors_origins:
    app.add_middleware(
        CORSMiddleware,
        allow_origins=_cors_origins,
        allow_credentials=True,
        allow_methods=["GET", "POST"],
        allow_headers=["Content-Type", "Authorization"],
    )

def get_client_ip(request: Request | WebSocket) -> str:
    raw_ip = request.client.host if request.client else "127.0.0.1"
    return resolve_client_ip(raw_ip, request.headers)


def mask_ip(ip_str: str) -> str:
    return anonymize_ip(ip_str)

_UA_BROWSERS = (
    ("Edg/", "Edge"), ("OPR/", "Opera"), ("SamsungBrowser/", "SamsungBrowser"), ("Firefox/", "Firefox"),
    ("CriOS/", "Chrome"), ("FxiOS/", "Firefox"), ("Chrome/", "Chrome"), ("Version/", "Safari"),
)
_UA_OSES = (
    ("Windows", "Windows"), ("Android", "Android"), ("iPhone", "iOS"), ("iPad", "iOS"),
    ("Mac OS X", "macOS"), ("CrOS", "ChromeOS"), ("Linux", "Linux"),
)


def privacy_user_agent(user_agent: str | None) -> str:
    """User-Agent value persisted in the `logs` table, according to SYNAPSE_PRIVACY_MODE.

    - 'strict' (default): coarse family only, e.g. "Chrome/131 Windows" (browser + major version + OS);
      unknown agents (curl, scripts) become their first product token's name, capped at 32 chars.
    - 'hash': "ua_" + HMAC-SHA256(SECRET_KEY, UA) truncated to 16 hex chars (correlatable, not readable).
    - 'off': the raw string, capped at 512 chars (operator's explicit choice).
    Token binding and the device penalty key use the raw UA in memory; this only governs persistence.
    """
    ua = (user_agent or "").strip()
    mode = os.environ.get("SYNAPSE_PRIVACY_MODE", "strict").lower()
    if mode == "off":
        return ua[:512] or "Unknown"
    if not ua:
        return "Unknown"
    if mode == "hash":
        return "ua_" + hmac.new(SECRET_KEY, ua.encode("utf-8"), hashlib.sha256).hexdigest()[:16]
    browser = None
    for marker, name in _UA_BROWSERS:
        idx = ua.find(marker)
        if idx >= 0:
            ver = ua[idx + len(marker):].split(".", 1)[0].split(" ", 1)[0]
            browser = f"{name}/{ver}" if ver.isdigit() else name
            break
    os_name = next((name for marker, name in _UA_OSES if marker in ua), None)
    if browser is None:
        token = ua.split(" ", 1)[0].split("/", 1)[0]
        browser = "".join(c for c in token if c.isalnum() or c in "-_.")[:32] or "Unknown"
        if browser == "Mozilla":
            browser = "Other"
    return f"{browser} {os_name}" if os_name else browser


_LOG_PRUNE_LOCK = threading.Lock()
_last_log_prune = time.monotonic()  # prune_old_records() runs once at import, below


def _log_prune_interval_sec() -> float:
    try:
        return max(1.0, float(os.environ.get("SYNAPSE_LOG_PRUNE_INTERVAL_SEC", "600")))
    except ValueError:
        return 600.0


def maybe_prune_old_records() -> bool:
    """Run the retention TTL prune at most once per SYNAPSE_LOG_PRUNE_INTERVAL_SEC (default 600 s).

    Called on the log-write path; the common case is a single monotonic-clock comparison.
    """
    global _last_log_prune
    now = time.monotonic()
    if now - _last_log_prune < _log_prune_interval_sec():
        return False
    if not _LOG_PRUNE_LOCK.acquire(blocking=False):
        return False
    try:
        if now - _last_log_prune < _log_prune_interval_sec():
            return False
        _last_log_prune = now
    finally:
        _LOG_PRUNE_LOCK.release()
    prune_old_records()
    return True


def is_ip_banned(ip: str) -> bool:
    return get_storage().is_ip_banned(ip)


def record_ip_decision(ip: str, is_bot: bool, client_key: str | None = None, ip_strike: bool = True):
    """
    Sliding Window (Kayan Pencere) Tabanlı Dinamik IP Karantina Takibi:
    Son 60 saniye içerisinde 4 veya daha fazla IP vuruşu (strike) olursa IP 1 dakika banlanır.

    ip_strike=False: the verdict is a Bot but not a "hard" one (see core.counts_as_ip_strike), so it does
    not feed the IP-wide ban counter that every device behind a CGNAT shares.
    client_key (IP+UA hash, see storage.client_strike_key) additionally records the verdict for the
    short per-device "+50 penalized" signal, so other devices behind the same NAT are not penalised.
    """
    if is_bot:
        if ip_strike:
            get_storage().record_bot_strike(
                ip,
                threshold=4,
                window_sec=60,
                ban_duration_sec=60,
                reason="High bot density in sliding time window (4 hard bot verdicts in last 60 seconds)",
            )
        if client_key:
            get_storage().record_client_strike(client_key, window_sec=60)


def ban_ip(ip: str, minutes: int, reason: str):
    get_storage().ban_ip(ip, duration_sec=minutes * 60, reason=reason)


def store_raw_telemetry_enabled() -> bool:
    """Raw telemetry (mouse coordinates, timings) is NOT persisted unless explicitly opted in.

    Default is zero-raw-storage: the log row keeps the verdict, reasons and the aggregate feature
    vector only. Set SYNAPSE_STORE_RAW_TELEMETRY=1 to keep full traces for `retrain` (active
    learning); `synapse-shield retrain --bootstrap` works without it.
    """
    return os.environ.get("SYNAPSE_STORE_RAW_TELEMETRY", "0").lower() in ("1", "true", "yes")


def save_log(
    ip: str,
    user_agent: str,
    bot_score: float,
    classification: str,
    threat_type: str,
    reasons: list[str],
    features: dict[str, Any],
    telemetry: dict[str, Any],
):
    ip = mask_ip(ip)  # honour SYNAPSE_PRIVACY_MODE: raw client IPs are never persisted in the log table
    conn = get_connection()
    cursor = conn.cursor()
    now = datetime.now(timezone.utc).isoformat()
    cursor.execute(
        """
        INSERT INTO logs (timestamp, ip, user_agent, bot_score, classification, threat_type, reasons, features, telemetry)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            now,
            ip,
            privacy_user_agent(user_agent),
            bot_score,
            classification,
            threat_type,
            json.dumps(reasons),
            json.dumps(features),
            json.dumps(telemetry if store_raw_telemetry_enabled() else {}),
        ),
    )
    # Otomatik temizlik: sadece son 5000 logu tut
    cursor.execute("""
        DELETE FROM logs 
        WHERE id NOT IN (
            SELECT id FROM logs 
            ORDER BY id DESC 
            LIMIT 5000
        )
    """)
    conn.commit()
    maybe_prune_old_records()


def send_webhook_notification(ip: str, threat_type: str, risk_score: float, reasons: list[str]):
    ip = mask_ip(ip)  # outbound to Discord/Telegram: never send the raw client IP
    try:
        conn = get_connection()
        cursor = conn.cursor()
        cursor.execute("SELECT discord_url, telegram_token, telegram_chat_id FROM webhook_settings WHERE id = 1")
        row = cursor.fetchone()
        if not row:
            return
        discord_url, telegram_token, telegram_chat_id = row

        # Don't do anything if no webhooks are configured
        if not discord_url and not (telegram_token and telegram_chat_id):
            return

        reason_str = reasons[0] if reasons else "Unknown anomaly"
        now_str = datetime.now(timezone.utc).strftime("%d.%m.%Y %H:%M:%S UTC")

        if discord_url and discord_url.startswith("http"):
            discord_payload = {
                "embeds": [
                    {
                        "title": "🚨 [SYNAPSE SHIELD] KRİTİK TEHDİT ENGELLENDİ",
                        "color": 16711680,
                        "description": (
                            f"**• Hedef IP:** `{ip}` (Banned)\n"
                            f"**• Tehdit Türü:** `{threat_type}`\n"
                            f"**• Risk Skoru:** `%{(risk_score):.1f}` (BLOCK)\n"
                            f"**• Tetiklenen:** {reason_str}\n"
                            f"**• Zaman:** {now_str}"
                        ),
                    }
                ]
            }
            req = urllib.request.Request(
                discord_url,
                data=json.dumps(discord_payload).encode("utf-8"),
                headers={"Content-Type": "application/json", "User-Agent": "SynapseShield/1.0"},
            )
            try:
                urllib.request.urlopen(req, timeout=5)
            except Exception:
                pass

        if telegram_token and telegram_chat_id:
            msg = (
                "🚨 *[SYNAPSE SHIELD] KRİTİK TEHDİT ENGELLENDİ*\n"
                "─────────────────────────────\n"
                f"• *Hedef IP:* `{ip}` (Banned)\n"
                f"• *Tehdit Türü:* `{threat_type}`\n"
                f"• *Risk Skoru:* `%{(risk_score):.1f}` (BLOCK)\n"
                f"• *Tetiklenen:* {reason_str}\n"
                f"• *Zaman:* {now_str}"
            )
            tg_url = f"https://api.telegram.org/bot{telegram_token}/sendMessage"
            tg_payload = {"chat_id": telegram_chat_id, "text": msg, "parse_mode": "Markdown"}
            req = urllib.request.Request(
                tg_url,
                data=json.dumps(tg_payload).encode("utf-8"),
                headers={"Content-Type": "application/json", "User-Agent": "SynapseShield/1.0"},
            )
            try:
                urllib.request.urlopen(req, timeout=5)
            except Exception:
                pass
    except Exception as e:
        print(f"Webhook Notification Error: {e}")


def _admin_secret_matches(provided: Any, expected: str | None) -> bool:
    """Constant-time admin secret check that never raises.

    hmac.compare_digest() raises TypeError for a str with non-ASCII characters (Starlette decodes header
    values as latin-1, so any byte >= 0x80 does that), which used to surface as HTTP 500. Both sides are
    compared as UTF-8 bytes instead.
    """
    if not expected or not provided or not isinstance(provided, str):
        return False
    return hmac.compare_digest(provided.encode("utf-8"), expected.encode("utf-8"))


_admin_not_configured_logged = False


def _log_admin_auth_failure(reason: str, path: str, client_ip: str) -> None:
    """Server-side detail for a rejected admin request; the HTTP response stays a generic 401."""
    global _admin_not_configured_logged
    if reason.startswith("SYNAPSE_ADMIN_SECRET not configured"):
        # Unauthenticated callers can trigger this at will: say it loudly once, then at debug level.
        level = logging.DEBUG if _admin_not_configured_logged else logging.WARNING
        _admin_not_configured_logged = True
    else:
        level = logging.WARNING
    logger.log(level, "Admin auth rejected on %s from %s: %s", path, anonymize_ip(client_ip), reason)


def _dev_mode_loopback_bypass(conn: Request | WebSocket) -> bool:
    """Return True only when DEV_MODE=1, raw socket peer is loopback, and no forwarding header is present."""
    import ipaddress

    if os.environ.get("SYNAPSE_DEV_MODE", "0") != "1":
        return False

    raw_host = conn.client.host if conn.client else None
    is_raw_loopback = False
    if raw_host:
        if raw_host in ("localhost", "testclient"):
            is_raw_loopback = True
        else:
            try:
                is_raw_loopback = ipaddress.ip_address(raw_host).is_loopback
            except ValueError:
                is_raw_loopback = False
    if not is_raw_loopback:
        return False

    forwarding_names = {"x-forwarded-for", "forwarded", "x-real-ip", "cf-connecting-ip"}
    if hasattr(conn, "headers"):
        for k in conn.headers.keys():
            k_clean = k.lower().replace("_", "-")
            if k_clean.startswith("http-"):
                k_clean = k_clean[5:]
            if k_clean in forwarding_names:
                return False

    return True


def verify_admin(request: Request):
    """Admin endpoint'leri için yetkilendirme doğrulaması."""
    # Sadece yerel geliştirme modunda temiz localhost raw socket'e şifresiz izin ver.
    if _dev_mode_loopback_bypass(request):
        raw_host = request.client.host if request.client else None
        print(f"WARNING: DEV_MODE is active. Bypassing auth for local IP: {raw_host}")
        return True

    # Üretimde (veya dev_mode olmayan durumlarda) IP'ye bakma, sadece secret doğrula.
    client_ip = get_client_ip(request)
    admin_secret = os.environ.get("SYNAPSE_ADMIN_SECRET")
    provided_secret = request.headers.get("X-Admin-Secret")
    if not provided_secret:
        auth_header = request.headers.get("Authorization", "")
        if auth_header.startswith("Bearer "):
            provided_secret = auth_header[len("Bearer "):]

    # The response body is identical for every failure (no oracle telling a scanner whether admin auth
    # is configured or which header it reached); the operator gets the real cause in the server log.
    if not admin_secret:
        _log_admin_auth_failure("SYNAPSE_ADMIN_SECRET not configured: admin endpoints are disabled", request.url.path, client_ip)
        raise HTTPException(status_code=401, detail="Unauthorized: Invalid admin secret")
    if not _admin_secret_matches(provided_secret, admin_secret):
        reason = "missing admin secret" if not provided_secret else "invalid admin secret"
        _log_admin_auth_failure(reason, request.url.path, client_ip)
        raise HTTPException(status_code=401, detail="Unauthorized: Invalid admin secret")


ALLOWED_WEBHOOK_DOMAINS = {
    "discord.com",
    "discordapp.com",
    "api.telegram.org",
}


def validate_webhook_url(url: str):
    """SSRF ve DNS Rebinding koruması: Sadece izinli resmi webhook alan adları kabul edilir."""
    if not url:
        return
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme != "https":
        raise HTTPException(status_code=400, detail="Only HTTPS allowed for webhooks")
    hostname = (parsed.hostname or "").lower()
    is_allowed = any(hostname == d or hostname.endswith("." + d) for d in ALLOWED_WEBHOOK_DOMAINS)
    if not is_allowed:
        raise HTTPException(
            status_code=400,
            detail=f"Invalid webhook domain '{hostname}'. Only official Discord and Telegram domains are allowed.",
        )


# In-memory Token Bucket for /api/challenge Rate Limiting
_CHALLENGE_RATE_LIMIT = 30.0  # max requests per minute

class LRUTokenBucket:
    def __init__(self, maxsize=10000):
        self.maxsize = maxsize
        self.cache = OrderedDict()
        
    def get_bucket(self, ip: str) -> dict:
        if ip in self.cache:
            self.cache.move_to_end(ip)
            return self.cache[ip]
        
        # Max kapasiteye ulaşılırsa en eski (least recently used) öğeyi sil (O(1) tahliye)
        if len(self.cache) >= self.maxsize:
            self.cache.popitem(last=False)
            
        bucket = {"tokens": _CHALLENGE_RATE_LIMIT, "last_update": time.time()}
        self.cache[ip] = bucket
        return bucket

_challenge_limiter = LRUTokenBucket(maxsize=10000)

def check_challenge_rate_limit(ip: str) -> bool:
    """Returns True if allowed, False if rate limited."""
    now = time.time()
    bucket = _challenge_limiter.get_bucket(ip)
    
    elapsed = now - bucket["last_update"]
    
    # Refill tokens
    bucket["tokens"] = min(_CHALLENGE_RATE_LIMIT, bucket["tokens"] + elapsed * (_CHALLENGE_RATE_LIMIT / 60.0))
    bucket["last_update"] = now
    
    if bucket["tokens"] >= 1.0:
        bucket["tokens"] -= 1.0
        return True
    return False

# YENİ ENDPOINT: İstemciye tek kullanımlık challenge verir
@app.get("/api/challenge")
async def get_challenge(request: Request):
    ip = get_client_ip(request)
    if not check_challenge_rate_limit(ip):
        raise HTTPException(status_code=429, detail="Too Many Requests. Please wait before requesting another challenge.")
    ua = request.headers.get("user-agent", "")
    return generate_challenge(client_ip=ip, user_agent=ua)


def _nonce_store_unavailable_response(path: str = "token", *, count_metric: bool = True) -> JSONResponse:
    if count_metric and prom.METRICS_ENABLED and prom.synapse_nonce_store_unavailable_total is not None:
        prom.synapse_nonce_store_unavailable_total.labels(path=path).inc()
    return JSONResponse(
        status_code=503,
        headers={"Retry-After": "1"},
        content={
            "status": "error",
            "decision": "error",
            "code": "NONCE_STORE_UNAVAILABLE",
            "error": "Nonce storage temporarily unavailable, please retry.",
            "bot_score": 0.0,
            "classification": "Unknown",
            "threat_type": "STORE_UNAVAILABLE",
        },
    )


def _status_to_outcome(status_code: int) -> str:
    if status_code == 200:
        return "allow"
    if status_code == 403:
        return "block"
    if status_code == 429:
        return "challenge"
    return "error"


def _observe_request_duration(func):
    @functools.wraps(func)
    async def wrapper(*args, **kwargs):
        start = time.perf_counter()
        outcome = "error"
        try:
            res = await func(*args, **kwargs)
            if isinstance(res, dict):
                raw_dec = res.get("decision")
                outcome = raw_dec if raw_dec in ("allow", "challenge", "block", "error") else "error"
            elif hasattr(res, "status_code"):
                outcome = _status_to_outcome(int(res.status_code))
            return res
        except HTTPException as exc:
            outcome = _status_to_outcome(int(exc.status_code))
            raise
        finally:
            if prom.METRICS_ENABLED and prom.synapse_request_duration_seconds is not None:
                prom.synapse_request_duration_seconds.labels(outcome=outcome).observe(time.perf_counter() - start)

    return wrapper


@app.post("/api/score")
@_observe_request_duration
async def score_telemetry(request: Request, background_tasks: BackgroundTasks):
    raw_body = await request.body()
    if len(raw_body) > 262_144:
        raise HTTPException(status_code=413, detail="Payload Too Large: Maximum allowed size is 256 KB")

    ip = get_client_ip(request)
    user_agent = request.headers.get("user-agent", "Unknown")

    try:
        body = json.loads(raw_body)
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid JSON payload")

    if not isinstance(body, dict):
        raise HTTPException(status_code=400, detail="Invalid JSON payload")

    # Same token / PoW transport as every framework adapter: JSON body or X-Synapse-* headers.
    token = body.get("token") or body.get("synapse_token") or request.headers.get("x-synapse-token")
    pow_nonce = body.get("pow_nonce") or request.headers.get("x-synapse-pow-nonce")
    pow_salt = body.get("pow_salt") or request.headers.get("x-synapse-pow-salt")

    # Delegate the entire cryptographic, DoS, gray-area PoW, trajectory-replay and strike pipeline to core.py.
    # Deliberate policy difference preserved via enable_pow=True: the reference server always challenges gray-area
    # scores (35 <= score < 55, no hard violation), while framework adapters default to SYNAPSE_ENABLE_POW.
    decision = await asyncio.to_thread(
        _evaluate_synapse_request_sync_inner,
        client_ip=ip,
        user_agent=user_agent,
        token=token,
        max_risk_score=50.0,
        accessibility_mode=False,
        mode="enforce",
        pow_nonce=str(pow_nonce) if pow_nonce else None,
        pow_salt=str(pow_salt) if pow_salt else None,
        enable_pow=True,
        _storage=get_storage(),
        _analyze_fn=analyze_behavior,
    )

    stage = decision.decision_stage

    if stage == "ip_banned":
        raise HTTPException(status_code=403, detail="IP address temporarily banned due to suspicious activity.")

    if stage == "missing_token":
        raise HTTPException(status_code=403, detail="[Synapse Shield] Missing token.")

    if stage == "dos_banned":
        raise HTTPException(status_code=403, detail="IP address banned due to extreme request frequency.")

    if stage == "nonce_unavailable":
        # core.py already incremented synapse_nonce_store_unavailable_total for token / pow path.
        return _nonce_store_unavailable_response(count_metric=False)

    if stage == "token_expired":
        return JSONResponse(
            status_code=400,
            content={
                "status": "token_expired",
                "decision": "error",
                "code": "EXPIRED",
                "error": "Token expired, please refresh challenge.",
                "bot_score": 0.0,
                "classification": "Unknown",
                "threat_type": "EXPIRED_CHALLENGE",
            },
        )

    if stage == "token_error":
        raw_reason = (decision.details or {}).get("raw_reason") or (
            decision.reasons[0].removeprefix("TOKEN_") if decision.reasons else "Invalid token"
        )
        threat_type = decision.threat_type or "REPLAY_ATTACK"
        _count_request("block", "Bot")
        background_tasks.add_task(save_log, ip, user_agent, 100.0, "Bot", threat_type, [raw_reason], {}, {})
        background_tasks.add_task(asyncio.to_thread, send_webhook_notification, ip, threat_type, 100.0, [raw_reason])
        return {
            "status": "blocked",
            "decision": "block",
            "bot_score": 100.0,
            "classification": "Bot",
            "threat_type": threat_type,
            "reasons": [raw_reason],
            "details": {"threat_type": threat_type},
        }

    if stage == "challenge":
        chal_data = decision.challenge_data or {}
        _count_request("challenge", "Unknown")
        return {
            "status": "challenge_required",
            "decision": "challenge",
            "pow_difficulty": chal_data.get("pow_difficulty", 4),
            "pow_salt": chal_data.get("pow_salt", ""),
        }

    # Final allow / block verdict (core.py already recorded session/IP history, strikes, and synapse_requests_total).
    details = decision.details if isinstance(decision.details, dict) else {}
    is_bot = not decision.allowed
    classification = "Bot" if is_bot else decision.classification
    threat_type = decision.threat_type or details.get(
        "threat_type", "CLEAN_HUMAN" if classification == "Human" else "UNKNOWN_ANOMALY"
    )

    background_tasks.add_task(
        save_log,
        ip,
        user_agent,
        decision.bot_score,
        classification,
        threat_type,
        decision.reasons,
        details.get("features", {}),
        decision.telemetry or {},
    )

    if is_bot:
        background_tasks.add_task(
            manager.broadcast, f"[BOT {decision.bot_score:.1f}%] -> {threat_type} (IP: {mask_ip(ip)})"
        )
        background_tasks.add_task(
            asyncio.to_thread, send_webhook_notification, ip, threat_type, decision.bot_score, decision.reasons
        )

    # `status` only says the request was scored ("success" even for a bot, kept for backward
    # compatibility). `decision` is the verdict integrators should branch on.
    return {
        "status": "success",
        "decision": "block" if is_bot else "allow",
        "bot_score": decision.bot_score,
        "classification": classification,
        "threat_type": threat_type,
        "reasons": decision.reasons,
        "details": details,
    }


@app.websocket("/ws/terminal")
async def websocket_terminal(websocket: WebSocket, token: str | None = Query(None)):
    # CSWSH (Cross-Site WebSocket Hijacking) koruması (Tam Eşleşme)
    origin = websocket.headers.get("origin")
    host = websocket.headers.get("host")
    
    if not origin or not host:
        # Browser dışı veya origin göndermeyen istekleri reddet
        await websocket.close(code=status.WS_1008_POLICY_VIOLATION)
        return
        
    parsed_origin = urllib.parse.urlparse(origin)
    # Şema ve port dahil tam netloc eşleşmesi
    if parsed_origin.netloc != host:
        await websocket.close(code=status.WS_1008_POLICY_VIOLATION)
        return

    # Sadece yerel geliştirme modunda temiz localhost raw socket'e şifresiz izin ver.
    if not _dev_mode_loopback_bypass(websocket):
        client_ip = get_client_ip(websocket)
        admin_secret = os.environ.get("SYNAPSE_ADMIN_SECRET")
        if not _admin_secret_matches(token, admin_secret):
            _log_admin_auth_failure(
                "SYNAPSE_ADMIN_SECRET not configured: admin endpoints are disabled"
                if not admin_secret
                else ("missing admin secret" if not token else "invalid admin secret"),
                "/ws/terminal",
                client_ip,
            )
            await websocket.close(code=status.WS_1008_POLICY_VIOLATION)
            return

    await manager.connect(websocket)
    await websocket.send_text(f"Synapse Shield Cyber-Console [Version {__version__}]")
    await websocket.send_text("Type 'help' for available commands.")
    try:
        while True:
            data = await websocket.receive_text()
            cmd = data.strip().lower()
            if cmd == "help":
                await websocket.send_text(
                    "Available commands: status, ban list, unban <ip>, retrain, clear, clear logs, help"
                )
            elif cmd in ("clear", "cls"):
                await websocket.send_text("[CLEAR]")
            elif cmd in ("clear logs", "clear all"):
                try:
                    conn = get_connection()
                    cursor = conn.cursor()
                    cursor.execute("DELETE FROM logs")
                    conn.commit()
                    get_storage().clear_all()
                    await websocket.send_text("[CLEAR] All database logs and IP bans have been purged.")
                except Exception as e:
                    await websocket.send_text(f"[ERROR] Could not clear logs: {e}")
            elif cmd == "status":
                try:
                    stats = await asyncio.to_thread(fetch_logs_summary, 1)
                    await websocket.send_text(
                        f"[STATUS] Total Req: {stats['total_requests']}, Bots: {stats['bot_requests']} ({stats['bot_ratio']:.1f}%)"
                    )
                except Exception as e:
                    await websocket.send_text(f"[ERROR] Could not fetch status: {e}")
            elif cmd == "ban list":
                try:
                    conn = get_connection()
                    cursor = conn.cursor()
                    cursor.execute("SELECT ip, reason FROM banned_ips LIMIT 50")
                    bans = cursor.fetchall()
                    if bans:
                        res = "\n".join([f"IP: {b[0]} | Reason: {b[1]}" for b in bans])
                        await websocket.send_text(f"[BAN LIST]\n{res}")
                    else:
                        await websocket.send_text("[BAN LIST] No IPs are currently banned.")
                except Exception as e:
                    await websocket.send_text(f"[ERROR] {e}")
            elif cmd.startswith("unban "):
                parts = cmd.split(" ", 1)
                if len(parts) > 1:
                    ip_to_unban = parts[1].strip()
                    try:
                        get_storage().unban_ip(ip_to_unban)
                        await websocket.send_text(f"[UNBAN] IP {ip_to_unban} has been removed from quarantine.")
                    except Exception as e:
                        await websocket.send_text(f"[ERROR] Could not unban {ip_to_unban}: {e}")
            elif cmd == "retrain":
                await websocket.send_text("[RETRAIN] Telemetri logları taranıyor ve transfer learning başlatılıyor...")
                from .train import retrain_fc2

                # Asenkron event loop'u tıkamamak için thread havuzunda koştur:
                res = await asyncio.to_thread(retrain_fc2)

                if res.get("success"):
                    samples = res.get("samples", 0)
                    loss = res.get("loss", 0.0)
                    await websocket.send_text(
                        f"[SUCCESS] 1D-CNN başarıyla güncellendi! Örneklem: {samples}, Kayıp (Loss): {loss:.4f}"
                    )
                else:
                    msg = res.get("error", "Bilinmeyen durum")
                    if not os.environ.get("SYNAPSE_WEIGHTS_PATH"):
                        # retrain_fc2() never writes into the cwd: without a target file it skips.
                        msg += (
                            " | Set SYNAPSE_WEIGHTS_PATH=/path/to/weights.pt (the file the engine loads) and "
                            "restart, or use `synapse-shield retrain --output /path/to/weights.pt`."
                        )
                    await websocket.send_text(f"[INFO] Yeniden eğitim atlandı: {msg}")
            else:
                await websocket.send_text(f"[ERROR] Unknown command: {cmd}. Type 'help'.")
    except WebSocketDisconnect:
        manager.disconnect(websocket)


def fetch_logs_summary(limit: int = 50) -> dict[str, Any]:
    conn = get_connection()
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()
    cursor.execute(
        "SELECT id, timestamp, ip, user_agent, bot_score, classification, threat_type, reasons, features FROM logs ORDER BY id DESC LIMIT ?",
        (limit,),
    )
    rows = cursor.fetchall()

    recent_logs = []
    for r in rows:
        recent_logs.append(
            {
                "id": r["id"],
                "timestamp": r["timestamp"],
                "ip": mask_ip(r["ip"]),
                "user_agent": r["user_agent"],
                "bot_score": r["bot_score"],
                "classification": r["classification"],
                "threat_type": r["threat_type"] if r["threat_type"] else "UNKNOWN",
                "reasons": json.loads(r["reasons"]) if r["reasons"] else [],
                "features": json.loads(r["features"]) if r["features"] else {},
            }
        )

    cursor.execute("SELECT COUNT(*) FROM logs")
    total_requests = cursor.fetchone()[0]
    cursor.execute("SELECT COUNT(*) FROM logs WHERE classification = 'Bot'")
    bot_requests = cursor.fetchone()[0]
    cursor.execute("SELECT AVG(bot_score) FROM logs WHERE classification = 'Bot'")
    avg_bot = cursor.fetchone()[0] or 0.0
    cursor.execute("SELECT AVG(bot_score) FROM logs WHERE classification = 'Human'")
    avg_human = cursor.fetchone()[0] or 0.0

    # Tehdit Dağılım İstatistiği (Threat Distribution)
    cursor.execute("SELECT threat_type, COUNT(*) FROM logs WHERE classification = 'Bot' GROUP BY threat_type")
    threat_distribution = {row[0]: row[1] for row in cursor.fetchall()}

    return {
        "total_requests": total_requests,
        "bot_requests": bot_requests,
        "human_requests": total_requests - bot_requests,
        "bot_ratio": (bot_requests / total_requests * 100) if total_requests > 0 else 0.0,
        "avg_bot_score": round(avg_bot, 2),
        "avg_human_score": round(avg_human, 2),
        "threat_distribution": threat_distribution,
        "logs": recent_logs,
    }


@app.get("/api/logs")
async def get_logs(request: Request, limit: int = Query(50, ge=1, le=1000)):
    verify_admin(request)
    return await asyncio.to_thread(fetch_logs_summary, limit)


def _count_request(status_label: str, classification: str) -> None:
    if prom.METRICS_ENABLED and prom.synapse_requests_total is not None:
        prom.synapse_requests_total.labels(status=status_label, classification=classification).inc()


def _prometheus_response() -> Response:
    if not prom.METRICS_ENABLED:
        raise HTTPException(status_code=501, detail="Prometheus support missing: pip install 'synapse-shield[metrics]'")
    from prometheus_client import CONTENT_TYPE_LATEST, generate_latest

    return Response(content=generate_latest(prom.registry), media_type=CONTENT_TYPE_LATEST)


@app.get("/metrics/prometheus")
async def get_prometheus_metrics(request: Request):
    verify_admin(request)
    return _prometheus_response()


@app.get("/metrics")
async def get_metrics(request: Request):
    # Admin only (X-Admin-Secret or Bearer). Prometheus scrapers (Accept: text/plain / openmetrics)
    # get the exposition format; everything else keeps the JSON Rust-state view.
    verify_admin(request)
    accept = request.headers.get("accept", "").lower()
    if "openmetrics" in accept or ("text/plain" in accept and "application/json" not in accept):
        return _prometheus_response()
    from . import _native, synapse_core_rs
    
    metrics = {
        "status": "ok",
        "rust_engine": None
    }
    
    if synapse_core_rs:
        try:
            metrics["rust_engine"] = synapse_core_rs.get_state_engine_stats_rs()
        except _native.NATIVE_ERRORS as e:
            _native.record_native_fallback("state_engine_stats")
            metrics["error"] = str(e)
            
    return metrics


@app.get("/api/logs/export")
async def export_logs(request: Request, format: str = Query("txt", pattern="^(txt|md)$"), limit: int = Query(1000, ge=1, le=10000)):
    verify_admin(request)
    conn = get_connection()
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()
    cursor.execute(
        "SELECT id, timestamp, ip, user_agent, bot_score, classification, threat_type, reasons, features FROM logs ORDER BY id DESC LIMIT ?",
        (limit,),
    )
    rows = cursor.fetchall()

    now_utc = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    date_slug = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")

    total_count = len(rows)
    bot_count = sum(1 for r in rows if r["classification"] == "Bot")
    bot_ratio = (bot_count / total_count * 100) if total_count > 0 else 0.0

    if format == "md":
        lines = [
            "# 🛡️ Synapse Shield — Güvenlik Denetim ve Telemetri Raporu",
            "",
            f"- **Dışa Aktarma Zamanı:** `{now_utc}`",
            f"- **İncelenen Toplam İstek:** `{total_count}`",
            f"- **Engellenen Bot Sayısı:** `{bot_count}` (%{bot_ratio:.1f})",
            f"- **Doğrulanmış İnsan:** `{total_count - bot_count}`",
            "",
            "---",
            "",
            "## 📋 Güvenlik Olay Günlüğü (Security Feed)",
            "",
            "| ID | Zaman Damgası | IP Adresi | Karar | Tehdit Türü | Risk % | Tetiklenen Nedenler |",
            "| :--- | :--- | :--- | :--- | :--- | :--- | :--- |",
        ]
        for r in rows:
            reasons = json.loads(r["reasons"]) if r["reasons"] else []
            reasons_str = "; ".join(reasons[:2]) if reasons else "Yok"
            threat = r["threat_type"] if r["threat_type"] else "UNKNOWN"
            classification_badge = f"**{r['classification']}**"
            masked_ip = mask_ip(r["ip"])
            lines.append(
                f"| {r['id']} | `{r['timestamp']}` | `{masked_ip}` | {classification_badge} | `{threat}` | %{r['bot_score']:.1f} | {reasons_str} |"
            )

        content = "\n".join(lines)
        return Response(
            content=content,
            media_type="text/markdown; charset=utf-8",
            headers={"Content-Disposition": f"attachment; filename=synapse_security_report_{date_slug}.md"},
        )
    else:  # txt format
        lines = [
            "=" * 80,
            "SYNAPSE SHIELD - AUDIT & SECURITY TELEMETRY LOG EXPORT",
            f"Exported At: {now_utc}",
            f"Total Records: {total_count} | Blocked Bots: {bot_count} ({bot_ratio:.1f}%) | Verified Humans: {total_count - bot_count}",
            "=" * 80,
            "",
        ]
        for r in rows:
            reasons = json.loads(r["reasons"]) if r["reasons"] else []
            reasons_str = " | ".join(reasons) if reasons else "Clean organic telemetry"
            threat = r["threat_type"] if r["threat_type"] else "UNKNOWN"
            masked_ip = mask_ip(r["ip"])
            lines.append(
                f"[{r['id']}] {r['timestamp']} | IP: {masked_ip} | Action: {r['classification']} | Risk: {r['bot_score']:.1f}%\n"
                f"    Threat Type: {threat}\n"
                f"    User-Agent:  {r['user_agent']}\n"
                f"    Reasons:     {reasons_str}\n"
                f"    {'-' * 76}"
            )
        content = "\n".join(lines)
        return Response(
            content=content,
            media_type="text/plain; charset=utf-8",
            headers={"Content-Disposition": f"attachment; filename=synapse_security_logs_{date_slug}.txt"},
        )


@app.post("/api/clear")
async def clear_logs(request: Request):
    verify_admin(request)

    get_storage().clear_all()
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("DELETE FROM logs")
    conn.commit()
    return {"status": "success", "message": "Database logs, nonces, strikes, and bans cleared"}


@app.post("/api/collect_dataset")
async def collect_dataset(request: Request):
    verify_admin(request)

    raw_body = await request.body()
    if len(raw_body) > 524288:  # 512KB
        raise HTTPException(status_code=413, detail="Payload Too Large: Maximum allowed size is 512 KB")

    try:
        body = json.loads(raw_body)
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid JSON payload")

    mouse_movements = json.dumps(body.get("mouse_movements", []))
    # Zero-PII: raw characters from legacy SDKs must never be written to the dataset store.
    keystrokes = json.dumps(sanitize_keystrokes(body.get("keystrokes", [])))
    clicks = json.dumps(body.get("clicks", []))
    scrolls = json.dumps(body.get("scrolls", []))
    browser = json.dumps(body.get("browser", {}))

    conn = get_dataset_connection()
    cursor = conn.cursor()
    now = datetime.now(timezone.utc).isoformat()
    cursor.execute(
        """
        INSERT INTO raw_telemetry (timestamp, mouse_movements, keystrokes, clicks, scrolls, browser)
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        (now, mouse_movements, keystrokes, clicks, scrolls, browser),
    )
    conn.commit()
    return {"status": "success", "message": "Telemetry collected for dataset."}


@app.get("/api/settings/webhooks")
async def get_webhooks(request: Request):
    verify_admin(request)

    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT discord_url, telegram_token, telegram_chat_id FROM webhook_settings WHERE id = 1")
    row = cursor.fetchone()
    if not row:
        return {"discord_url": "", "telegram_token": "", "telegram_chat_id": ""}
    return {"discord_url": row[0] or "", "telegram_token": row[1] or "", "telegram_chat_id": row[2] or ""}


@app.post("/api/settings/webhooks")
async def update_webhooks(request: Request):
    verify_admin(request)

    try:
        body = await request.json()
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid JSON body")

    discord_url = body.get("discord_url", "").strip()
    telegram_token = body.get("telegram_token", "").strip()
    telegram_chat_id = body.get("telegram_chat_id", "").strip()

    # SSRF & DNS Rebinding koruması
    if discord_url:
        validate_webhook_url(discord_url)

    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute(
        """
        UPDATE webhook_settings 
        SET discord_url = ?, telegram_token = ?, telegram_chat_id = ? 
        WHERE id = 1
    """,
        (discord_url, telegram_token, telegram_chat_id),
    )
    conn.commit()
    return {"status": "success"}


STATIC_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "static")


@app.get("/")
def read_root():
    index_path = os.path.join(STATIC_DIR, "index.html")
    if os.path.exists(index_path):
        return FileResponse(index_path)
    return HTMLResponse("<h2>Synapse Shield Cockpit: index.html missing.</h2>")


@app.get("/store")
def read_store():
    store_path = os.path.join(STATIC_DIR, "store.html")
    if os.path.exists(store_path):
        return FileResponse(store_path)
    return HTMLResponse("<h2>Synapse Shield Store: store.html missing.</h2>")


@app.get("/static/synapse-sdk.js")
def read_sdk():
    sdk_path = os.path.join(STATIC_DIR, "synapse-sdk.js")
    if os.path.exists(sdk_path):
        return FileResponse(sdk_path, media_type="application/javascript")
    return HTMLResponse("<h2>synapse-sdk.js missing.</h2>", status_code=404)


if os.path.exists(STATIC_DIR):
    app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")


@app.get("/health")
def health_check():
    return {"status": "ok"}


if __name__ == "__main__":
    try:
        uvicorn.run("synapse_shield.main:app", host="0.0.0.0", port=8000, reload=True)
    except Exception:
        uvicorn.run(app, host="0.0.0.0", port=8000)
