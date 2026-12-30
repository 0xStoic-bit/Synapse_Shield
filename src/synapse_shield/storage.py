"""
Synapse Shield - Distributed State & Storage Layer
Provides a unified StorageBackend interface for:
- Replay Attack protection (Nonce deduplication)
- Dynamic IP quarantine (IP bans)
- Sliding-window bot strike tracking

Supports:
1. SQLiteStorageBackend: In-memory/local SQLite storage (default, zero extra dependencies).
2. RedisStorageBackend: Distributed, multi-server Redis cluster storage (enabled via SYNAPSE_REDIS_URL).
"""

from abc import ABC, abstractmethod
from collections import OrderedDict, deque
from datetime import datetime, timezone
from enum import Enum
import hashlib
import hmac
import json
import logging
import os
import sqlite3
import tempfile
import threading
import time
from typing import Any, Optional

from ._native import NATIVE_ERRORS, record_native_fallback

try:
    from .metrics import (
        METRICS_ENABLED as _METRICS_ENABLED,
        synapse_redis_circuit_open as _redis_circuit_open_gauge,
        synapse_redis_fallback_total as _redis_fallback_counter,
    )
except ImportError:
    _METRICS_ENABLED = False
    _redis_circuit_open_gauge = None
    _redis_fallback_counter = None

try:
    from . import synapse_core_rs

    HAS_RUST_CORE = bool(synapse_core_rs.is_rust_core_active())
except (ImportError, AttributeError):
    try:
        import synapse_core_rs

        HAS_RUST_CORE = bool(synapse_core_rs.is_rust_core_active())
    except (ImportError, AttributeError):
        synapse_core_rs = None
        HAS_RUST_CORE = False

logger = logging.getLogger("synapse_shield.storage")

DB_FILE = os.environ.get("SYNAPSE_DB_PATH", os.path.join(tempfile.gettempdir(), "synapse_shield.db"))


def client_strike_key(ip: str | None, user_agent: str | None, secret_key: bytes | None = None) -> str:
    """Opaque per-device key (IP + User-Agent) for the short "recently judged bot" penalty.

    Behind CGNAT / Eduroam / a corporate NAT many devices share one IP. Penalising the whole IP
    after a single bot verdict pushes every gray-area human on that address over the block
    threshold, so the penalty is keyed per IP+UA instead (the IP-level 4-strike ban stays per IP).
    Keyed with SECRET_KEY (HMAC-SHA256) so low-entropy User-Agent strings cannot be rainbow-tabled
    or brute-forced back to IP or UA: neither the raw IP nor the raw User-Agent reaches storage.

    Key rotation: the key is the token-signing SECRET_KEY (SYNAPSE_SECRET_KEY). Rotating it changes every
    client key, so strikes recorded before the rotation are no longer found. They expire after the 60 s
    window anyway, so a rotation forgets at most 60 s of per-device penalties; IP-level strikes and bans
    are keyed by IP and are not affected. All pods sharing one Redis must use the same SYNAPSE_SECRET_KEY
    (they already must, for tokens), otherwise each pod computes different client keys.
    """
    if secret_key is None:
        from synapse_shield.tokens import SECRET_KEY
        secret_key = SECRET_KEY
    raw = f"{(ip or '').strip()}\x1f{(user_agent or 'unknown_ua').strip()}".encode("utf-8")
    return "c_" + hmac.HMAC(secret_key, raw, digestmod=hashlib.sha256).hexdigest()[:32]


class NonceResult(str, Enum):
    """Result of single-use nonce consumption.

    - FRESH: First time seen, recorded successfully.
    - REPLAY: Already consumed within the TTL window (Replay Attack).
    - UNAVAILABLE: Underlying storage engine failed (e.g. database lock/I/O error).
    """

    FRESH = "FRESH"
    REPLAY = "REPLAY"
    UNAVAILABLE = "UNAVAILABLE"

    def __bool__(self) -> bool:
        return self is NonceResult.FRESH


_WARNED_INVALID_NONCE_TYPES: set[type] = set()


def normalize_nonce_result(res: Any) -> NonceResult:
    """Normalize a nonce consumption result from a StorageBackend.

    Provides backward compatibility for custom or legacy storage backends that still
    return a raw boolean (True -> FRESH, False -> REPLAY).
    """
    if isinstance(res, NonceResult):
        return res
    # Strict boolean check (in Python, bool is a subclass of int, but True/False identities are exact)
    if res is True:
        return NonceResult.FRESH
    if res is False:
        return NonceResult.REPLAY
    # Unknown result must never become FRESH (fail-safe to prevent replay bypasses).
    # Logs a warning once per invalid return type and safely maps to UNAVAILABLE.
    res_type = type(res)
    if res_type not in _WARNED_INVALID_NONCE_TYPES:
        _WARNED_INVALID_NONCE_TYPES.add(res_type)
        logger.warning(
            "Custom storage backend returned unexpected consume_nonce result %r of type %s; "
            "mapping safely to NonceResult.UNAVAILABLE",
            res,
            res_type.__name__,
        )
    return NonceResult.UNAVAILABLE


# Hard upper bound on the process-local fallback stores (trajectory fingerprints, client strikes) of the
# StorageBackend base class. Applies within the TTL too; when full, the oldest keys are evicted first.
MEMORY_STORE_MAX_KEYS = 100_000

# Hard upper bound on the in-memory fallback tracker for nonces that encountered transient storage outages.
# Prevents memory leak during sustained outages; oldest expiry entries are dropped first when exceeded.
MAX_UNAVAILABLE_NONCES = 10_000


class StorageBackend(ABC):
    """Abstract base class for Synapse Shield storage providers."""

    @abstractmethod
    def consume_nonce(self, nonce: str, ttl_sec: int = 120) -> NonceResult:
        """Record a nonce.

        Returns NonceResult.FRESH if this is the first time the nonce is seen (valid).
        Returns NonceResult.REPLAY if already consumed (Replay Attack detected).
        Returns NonceResult.UNAVAILABLE if the storage backend is locked or failed.
        """
        pass

    @abstractmethod
    def is_ip_banned(self, ip: str) -> bool:
        """Check if an IP address is currently banned."""
        pass

    @abstractmethod
    def ban_ip(self, ip: str, duration_sec: int = 60, reason: str = "4 ardışık bot kararı") -> None:
        """Quarantine/ban an IP address for duration_sec seconds."""
        pass

    @abstractmethod
    def unban_ip(self, ip: str) -> None:
        """Remove an IP address from the ban list."""
        pass

    @abstractmethod
    def record_bot_strike(
        self,
        ip: str,
        threshold: int = 4,
        window_sec: int = 60,
        ban_duration_sec: int = 60,
        reason: str = "4 ardışık bot kararı",
    ) -> bool:
        """
        Record a bot strike for an IP.
        If strikes within window_sec reach threshold, IP is banned for ban_duration_sec and returns True.
        Otherwise returns False.
        """
        pass

    @abstractmethod
    def get_bot_strike_count(self, ip: str, window_sec: int = 60) -> int:
        """Get the number of bot strikes recorded for an IP within window_sec."""
        pass

    # Per-client (IP+UA hash, see client_strike_key) strike window. Not abstract so third-party
    # backends written against the older interface keep working; they get a process-local window.
    def record_client_strike(self, client_key: str, window_sec: int = 60) -> None:
        """Record one bot verdict for an opaque client key. Never bans anything."""
        now = time.time()
        lock, store = self._client_strike_fallback_state()
        with lock:
            q = store.get(client_key)
            if q is None:
                q = store[client_key] = deque()
            else:
                store.move_to_end(client_key)
            q.append(now)
            while q and q[0] < now - window_sec:
                q.popleft()
            # Hard cap within the window too (rotating IP+UA keys must not grow memory without bound).
            while len(store) > MEMORY_STORE_MAX_KEYS:
                store.popitem(last=False)

    def get_client_strike_count(self, client_key: str, window_sec: int = 60) -> int:
        """Number of bot verdicts recorded for an opaque client key within window_sec."""
        now = time.time()
        lock, store = self._client_strike_fallback_state()
        with lock:
            q = store.get(client_key)
            if not q:
                return 0
            while q and q[0] < now - window_sec:
                q.popleft()
            return len(q)

    def _client_strike_fallback_state(self) -> tuple:
        state = self.__dict__.get("_client_strikes_default")
        if state is None:
            state = self.__dict__.setdefault("_client_strikes_default", (threading.Lock(), OrderedDict()))
        return state

    # Trajectory-replay fingerprints (see fingerprint.trajectory_fingerprint). Not abstract so third-party
    # backends written against the older interface keep working; they get a process-local window.
    def consume_trajectory_fp(self, fp: str, ttl_sec: int = 3600) -> bool:
        """Record an opaque trajectory fingerprint. True the first time it is seen within ttl_sec, else False."""
        now = time.time()
        state = self.__dict__.get("_trajectory_fps_default")
        if state is None:
            state = self.__dict__.setdefault("_trajectory_fps_default", (threading.Lock(), OrderedDict()))
        lock, store = state
        with lock:
            exp = store.get(fp)
            if exp is not None and exp >= now:
                return False
            store.pop(fp, None)
            store[fp] = now + ttl_sec
            # Drop expired entries from the front (insertion order ~ expiry order), then enforce a hard cap
            # even within the TTL: when full, the oldest fingerprints are forgotten first (LRU-by-insert).
            while store:
                k, e = next(iter(store.items()))
                if e >= now and len(store) <= MEMORY_STORE_MAX_KEYS:
                    break
                store.popitem(last=False)
            return True

    @abstractmethod
    def clear_all(self) -> None:
        """Clear all nonces, bans, and bot strikes (used for tests and admin clear)."""
        pass

    @abstractmethod
    def record_session_telemetry(
        self, session_id: str, metrics: dict, max_history: int = 10, window_sec: int = 300
    ) -> None:
        """Record kinetic summary metrics for a session."""
        pass

    @abstractmethod
    def record_and_get_request_count(self, ip: str, window_sec: int = 10) -> int:
        """Record an incoming request and return total requests from this IP within window_sec."""
        pass

    @abstractmethod
    def get_session_telemetries(self, session_id: str, window_sec: int = 300) -> list[dict]:
        """Fetch recent kinetic summaries for a session within window_sec."""
        pass


class SQLiteStorageBackend(StorageBackend):
    """Local SQLite & Thread-safe In-Memory fallback implementation."""

    def __init__(self, db_path: Optional[str] = None):
        self.db_path = db_path or DB_FILE
        self._local = threading.local()
        self._ip_history: dict[str, deque] = {}
        self._ip_strikes_l1: dict[str, deque] = {}
        self._client_strikes_l1: dict[str, deque] = {}
        self._ip_ban_cache: dict[str, tuple[bool, float]] = {}
        self._session_telemetry_l1: dict[str, deque] = {}
        self._unavailable_nonces: dict[str, float] = {}
        self._last_nonce_cleanup = 0.0
        self._lock = threading.Lock()
        self._ensure_tables()
        if HAS_RUST_CORE and synapse_core_rs is not None:
            self._hydrate_rust_bans()

    def _hydrate_rust_bans(self) -> None:
        """Hydrates unexpired IP bans from SQLite into the Rust L1 In-Memory Cache on startup."""
        try:
            with self._get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute("SELECT ip, banned_until FROM banned_ips")
                rows = cursor.fetchall()
                active_bans = []
                now_utc = datetime.now(timezone.utc).timestamp()
                for ip, banned_until_str in rows:
                    try:
                        bu = datetime.fromisoformat(banned_until_str)
                        if bu.tzinfo is None:
                            bu = bu.replace(tzinfo=timezone.utc)
                        else:
                            bu = bu.astimezone(timezone.utc)
                        exp_ts = int(bu.timestamp())
                        if exp_ts > now_utc:
                            active_bans.append((ip, exp_ts))
                    except Exception:
                        continue
                if active_bans and synapse_core_rs is not None:
                    synapse_core_rs.hydrate_bans_rs(active_bans)
                    logger.debug("Hydrated %d active IP bans into Rust L1 cache", len(active_bans))
        except NATIVE_ERRORS as e:
            record_native_fallback("hydrate_bans")
            logger.warning("Failed to hydrate IP bans from SQLite to Rust L1: %s", e)

    def _get_connection(self) -> sqlite3.Connection:
        """
        Thread-local kalıcı SQLite bağlantısı + WAL Modu.
        Her thread kendi açık bağlantısını yeniden kullanır; her çağrıda yeni bağlantı maliyetini önler.
        """
        conn = getattr(self._local, "conn", None)
        if conn is None:
            conn = sqlite3.connect(self.db_path, check_same_thread=False, timeout=10.0)
            try:
                conn.execute("PRAGMA journal_mode=WAL;")
                conn.execute("PRAGMA synchronous=NORMAL;")
                conn.execute("PRAGMA busy_timeout=5000;")
                conn.execute("PRAGMA wal_autocheckpoint=1000;")
                conn.execute("PRAGMA temp_store=MEMORY;")
            except Exception as e:
                logger.debug("SQLite PRAGMA setup warning: %s", e)
            self._local.conn = conn
        return conn

    def close(self) -> None:
        """Çağıran thread için açık olan SQLite bağlantısını kapatır."""
        conn = getattr(self._local, "conn", None)
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass
            self._local.conn = None

    def __del__(self):
        try:
            self.close()
        except Exception:
            pass

    def _ensure_tables(self):
        try:
            with self._get_connection() as conn:
                conn.execute("""
                    CREATE TABLE IF NOT EXISTS used_nonces (
                        nonce TEXT PRIMARY KEY,
                        expires_at INTEGER
                    )
                """)
                conn.execute("""
                    CREATE TABLE IF NOT EXISTS banned_ips (
                        ip TEXT PRIMARY KEY,
                        banned_until TEXT,
                        reason TEXT
                    )
                """)
                conn.execute("""
                    CREATE TABLE IF NOT EXISTS ip_strikes (
                        ip TEXT,
                        timestamp REAL
                    )
                """)
                conn.execute("""
                    CREATE INDEX IF NOT EXISTS idx_ip_strikes_ip_ts ON ip_strikes(ip, timestamp)
                """)
                conn.execute("""
                    CREATE TABLE IF NOT EXISTS client_strikes (
                        client_key TEXT,
                        timestamp REAL
                    )
                """)
                conn.execute("""
                    CREATE INDEX IF NOT EXISTS idx_client_strikes_key_ts ON client_strikes(client_key, timestamp)
                """)
                conn.execute("""
                    CREATE TABLE IF NOT EXISTS trajectory_fps (
                        fp TEXT PRIMARY KEY,
                        expires_at REAL
                    )
                """)
                conn.execute("""
                    CREATE INDEX IF NOT EXISTS idx_trajectory_fps_exp ON trajectory_fps(expires_at)
                """)
                conn.execute("""
                    CREATE TABLE IF NOT EXISTS session_telemetry (
                        session_id TEXT,
                        timestamp REAL,
                        data_json TEXT
                    )
                """)
                conn.execute("""
                    CREATE INDEX IF NOT EXISTS idx_session_telemetry_sid_ts ON session_telemetry(session_id, timestamp)
                """)
                conn.commit()
        except Exception as e:
            logger.warning(f"SQLite table initialization warning: {e}")

    def _prune_unavailable_nonces(self, now: float) -> None:
        """Prune expired entries and enforce MAX_UNAVAILABLE_NONCES capacity.

        Must be called while holding self._lock.
        """
        expired = [k for k, exp in self._unavailable_nonces.items() if exp <= now]
        for k in expired:
            del self._unavailable_nonces[k]
        overflow = len(self._unavailable_nonces) - MAX_UNAVAILABLE_NONCES
        if overflow > 0:
            oldest_keys = sorted(self._unavailable_nonces, key=self._unavailable_nonces.get)[:overflow]
            for k in oldest_keys:
                del self._unavailable_nonces[k]

    def _cleanup_expired_nonces(self, now: float | None = None):
        if now is None:
            now = time.time()
        if self._unavailable_nonces:
            with self._lock:
                if self._unavailable_nonces:
                    self._prune_unavailable_nonces(now)
        if now - getattr(self, "_last_nonce_cleanup", 0.0) < 60.0:
            return
        self._last_nonce_cleanup = now
        try:
            with self._get_connection() as conn:
                conn.execute("DELETE FROM used_nonces WHERE expires_at < ?", (int(now),))
                conn.commit()
        except Exception as e:
            logger.warning(f"SQLite nonce cleanup failed: {e}")

    def consume_nonce(self, nonce: str, ttl_sec: int = 120) -> NonceResult:
        # Check if this nonce was previously marked UNAVAILABLE during a transient failure.
        # If so, Rust/Python L1 cache might have marked it, so we bypass L1 fast-reject.
        now = time.time()
        was_unavailable = False
        if self._unavailable_nonces:
            with self._lock:
                exp = self._unavailable_nonces.pop(nonce, None)
                if exp is not None and exp > now:
                    was_unavailable = True

        # L1 Accelerated: Check local worker's Rust cache first. If L1 already saw it,
        # never trust L1 alone: confirm against SQLite so an evicted _unavailable_nonces
        # entry or multi-worker outage cannot turn a legitimate retry into a false REPLAY.
        l1_seen = False
        if not was_unavailable and HAS_RUST_CORE and synapse_core_rs is not None:
            try:
                if not bool(synapse_core_rs.consume_nonce_rs(nonce)):
                    l1_seen = True
            except NATIVE_ERRORS as e:
                record_native_fallback("consume_nonce")
                logger.warning("Rust consume_nonce_rs failed (%s), falling back to SQLite", e)

        # Write-through to SQLite disk to prevent multi-worker (split-brain) Replay Attacks
        self._cleanup_expired_nonces(now)
        now_sec = int(now)
        try:
            with self._get_connection() as conn:
                if l1_seen:
                    row = conn.execute(
                        "SELECT 1 FROM used_nonces WHERE nonce = ?",
                        (nonce,),
                    ).fetchone()
                    if row is not None:
                        return NonceResult.REPLAY
                conn.execute(
                    "INSERT INTO used_nonces (nonce, expires_at) VALUES (?, ?)",
                    (nonce, now_sec + ttl_sec),
                )
                conn.commit()
            return NonceResult.FRESH
        except sqlite3.IntegrityError:
            return NonceResult.REPLAY
        except (sqlite3.OperationalError, sqlite3.DatabaseError) as e:
            logger.error(f"SQLite consume_nonce operational/database error: {e}")
            with self._lock:
                self._unavailable_nonces[nonce] = now + ttl_sec
                self._prune_unavailable_nonces(now)
            return NonceResult.UNAVAILABLE
        except Exception as e:
            logger.error(f"SQLite consume_nonce error: {e}")
            with self._lock:
                self._unavailable_nonces[nonce] = now + ttl_sec
                self._prune_unavailable_nonces(now)
            return NonceResult.UNAVAILABLE

    def is_ip_banned(self, ip: str) -> bool:
        # L1 Accelerated: Nanosecond Rust Hash Lookup (~15 ns)
        if HAS_RUST_CORE and synapse_core_rs is not None:
            try:
                if bool(synapse_core_rs.is_ip_banned_rs(ip)):
                    return True
            except NATIVE_ERRORS as e:
                record_native_fallback("is_ip_banned")
                logger.warning("Rust is_ip_banned_rs failed (%s), falling back to SQLite", e)

        # L1 Fast Negative/Positive Cache (İkincil disk okumalarını önler)
        now = time.time()
        with self._lock:
            cached = self._ip_ban_cache.get(ip)
            if cached and (now < cached[1]):
                return cached[0]

        # Check SQLite disk to sync across multiple worker processes
        try:
            with self._get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute("SELECT banned_until FROM banned_ips WHERE ip = ?", (ip,))
                row = cursor.fetchone()
                if row:
                    banned_until = datetime.fromisoformat(row[0])
                    if banned_until.tzinfo is None:
                        banned_until = banned_until.replace(tzinfo=timezone.utc)
                    else:
                        banned_until = banned_until.astimezone(timezone.utc)

                    now_utc = datetime.now(timezone.utc)
                    if now_utc < banned_until:
                        # Hydrate this ban into local Rust L1 cache
                        remaining = int((banned_until - now_utc).total_seconds())
                        if remaining > 0 and HAS_RUST_CORE and synapse_core_rs is not None:
                            try:
                                synapse_core_rs.ban_ip_rs(ip, remaining)
                            except NATIVE_ERRORS as e:
                                record_native_fallback("hydrate_ban_ip")
                                logger.warning("Rust ban_ip_rs hydration error: %s", e)
                        with self._lock:
                            self._ip_ban_cache[ip] = (True, now + remaining)
                        return True
                    else:
                        cursor.execute("DELETE FROM banned_ips WHERE ip = ?", (ip,))
                        conn.commit()
                        with self._lock:
                            self._ip_ban_cache[ip] = (False, now + 5.0)
                        return False
                else:
                    with self._lock:
                        self._ip_ban_cache[ip] = (False, now + 2.0)
                    return False
        except Exception as e:
            logger.error(f"SQLite is_ip_banned check error: {e}")
        return False

    def ban_ip(self, ip: str, duration_sec: int = 60, reason: str = "4 ardışık bot kararı") -> None:
        now = time.time()
        with self._lock:
            self._ip_ban_cache[ip] = (True, now + duration_sec)

        # 1. Update L1 In-Memory Cache (Instant Write-Through)
        if HAS_RUST_CORE and synapse_core_rs is not None:
            try:
                synapse_core_rs.ban_ip_rs(ip, duration_sec)
            except NATIVE_ERRORS as e:
                record_native_fallback("ban_ip")
                logger.warning("Rust ban_ip_rs error: %s", e)

        # 2. Persist to SQLite for restart survival
        try:
            banned_until = datetime.now(timezone.utc).timestamp() + duration_sec
            banned_until_iso = datetime.fromtimestamp(banned_until, tz=timezone.utc).isoformat()
            with self._get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute(
                    "INSERT OR REPLACE INTO banned_ips (ip, banned_until, reason) VALUES (?, ?, ?)",
                    (ip, banned_until_iso, reason),
                )
                conn.commit()
        except Exception as e:
            logger.error(f"SQLite ban_ip error: {e}")

    def unban_ip(self, ip: str) -> None:
        now = time.time()
        with self._lock:
            self._ip_ban_cache[ip] = (False, now + 5.0)

        # 1. Remove from L1 In-Memory Cache
        if HAS_RUST_CORE and synapse_core_rs is not None:
            try:
                synapse_core_rs.unban_ip_rs(ip)
            except NATIVE_ERRORS as e:
                record_native_fallback("unban_ip")
                logger.warning("Rust unban_ip_rs error: %s", e)

        # 2. Remove from SQLite
        try:
            with self._get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute("DELETE FROM banned_ips WHERE ip = ?", (ip,))
                conn.commit()
        except Exception as e:
            logger.error(f"SQLite unban_ip error: {e}")

    def record_bot_strike(
        self,
        ip: str,
        threshold: int = 4,
        window_sec: int = 60,
        ban_duration_sec: int = 60,
        reason: str = "4 ardışık bot kararı",
    ) -> bool:
        now = time.time()
        # 1. L1 Bellek İçi Kayan Pencere Önbelleği (~30 ns kontrol)
        with self._lock:
            if len(self._ip_strikes_l1) > 5000:
                cutoff_purge = now - window_sec
                expired = [k for k, dq in self._ip_strikes_l1.items() if not dq or dq[-1] < cutoff_purge]
                for k in expired:
                    del self._ip_strikes_l1[k]

            if ip not in self._ip_strikes_l1:
                self._ip_strikes_l1[ip] = deque()
            q = self._ip_strikes_l1[ip]
            q.append(now)
            cutoff = now - window_sec
            while q and q[0] < cutoff:
                q.popleft()
            l1_count = len(q)
            if l1_count >= threshold:
                q.clear()

        # 2. Kalıcı SQLite ve Multi-Worker Disk Senkronizasyonu
        try:
            with self._get_connection() as conn:
                cursor = conn.cursor()
                # 1. Pencere dışındaki eski vuruşları temizle
                cursor.execute(
                    "DELETE FROM ip_strikes WHERE ip = ? AND timestamp < ?",
                    (ip, now - window_sec),
                )
                # 2. Yeni vuruşu ekle
                cursor.execute(
                    "INSERT INTO ip_strikes (ip, timestamp) VALUES (?, ?)",
                    (ip, now),
                )
                # 3. Kayan penceredeki güncel vuruş sayısını al
                cursor.execute(
                    "SELECT COUNT(*) FROM ip_strikes WHERE ip = ? AND timestamp >= ?",
                    (ip, now - window_sec),
                )
                db_count = cursor.fetchone()[0]
                conn.commit()

                count = max(l1_count, db_count)
                if count >= threshold:
                    self.ban_ip(ip, duration_sec=ban_duration_sec, reason=reason)
                    cursor.execute("DELETE FROM ip_strikes WHERE ip = ?", (ip,))
                    conn.commit()
                    with self._lock:
                        if ip in self._ip_strikes_l1:
                            self._ip_strikes_l1[ip].clear()
                    return True
                return False
        except Exception as e:
            logger.error(f"SQLite record_bot_strike error: {e}")
            if l1_count >= threshold:
                self.ban_ip(ip, duration_sec=ban_duration_sec, reason=reason)
                return True
            return False

    def get_bot_strike_count(self, ip: str, window_sec: int = 60) -> int:
        now = time.time()
        l1_count = 0
        with self._lock:
            if ip in self._ip_strikes_l1:
                q = self._ip_strikes_l1[ip]
                cutoff = now - window_sec
                while q and q[0] < cutoff:
                    q.popleft()
                l1_count = len(q)

        try:
            with self._get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute(
                    "SELECT COUNT(*) FROM ip_strikes WHERE ip = ? AND timestamp >= ?",
                    (ip, now - window_sec),
                )
                row = cursor.fetchone()
                db_count = row[0] if row else 0
                return max(l1_count, db_count)
        except Exception as e:
            logger.error(f"SQLite get_bot_strike_count error: {e}")
            return l1_count

    def record_client_strike(self, client_key: str, window_sec: int = 60) -> None:
        now = time.time()
        with self._lock:
            if len(self._client_strikes_l1) > 5000:
                stale = [k for k, dq in self._client_strikes_l1.items() if not dq or dq[-1] < now - window_sec]
                for k in stale:
                    del self._client_strikes_l1[k]
            q = self._client_strikes_l1.setdefault(client_key, deque())
            q.append(now)
            while q and q[0] < now - window_sec:
                q.popleft()
        # Keys are per device (high cardinality) and most are never seen again, so the per-key DELETE
        # below would leave their rows forever. Purge every expired row at most once a minute.
        purge_all = now - getattr(self, "_last_client_strike_purge", 0.0) >= 60.0
        if purge_all:
            self._last_client_strike_purge = now
        try:
            with self._get_connection() as conn:
                if purge_all:
                    conn.execute("DELETE FROM client_strikes WHERE timestamp < ?", (now - window_sec,))
                conn.execute(
                    "DELETE FROM client_strikes WHERE client_key = ? AND timestamp < ?",
                    (client_key, now - window_sec),
                )
                conn.execute("INSERT INTO client_strikes (client_key, timestamp) VALUES (?, ?)", (client_key, now))
                conn.commit()
        except Exception as e:
            logger.error(f"SQLite record_client_strike error: {e}")

    def get_client_strike_count(self, client_key: str, window_sec: int = 60) -> int:
        now = time.time()
        l1_count = 0
        with self._lock:
            q = self._client_strikes_l1.get(client_key)
            if q:
                while q and q[0] < now - window_sec:
                    q.popleft()
                l1_count = len(q)
        try:
            with self._get_connection() as conn:
                row = conn.execute(
                    "SELECT COUNT(*) FROM client_strikes WHERE client_key = ? AND timestamp >= ?",
                    (client_key, now - window_sec),
                ).fetchone()
                return max(l1_count, row[0] if row else 0)
        except Exception as e:
            logger.error(f"SQLite get_client_strike_count error: {e}")
            return l1_count

    def consume_trajectory_fp(self, fp: str, ttl_sec: int = 3600) -> bool:
        # SQLite only (no Rust L1): the Rust nonce cache has its own fixed TTL and namespace.
        now = time.time()
        purge_all = now - getattr(self, "_last_trajectory_fp_purge", 0.0) >= 60.0
        if purge_all:
            self._last_trajectory_fp_purge = now
        try:
            with self._get_connection() as conn:
                if purge_all:
                    conn.execute("DELETE FROM trajectory_fps WHERE expires_at < ?", (now,))
                # Single-statement upsert: inserts new fp or overwrites expired row atomically;
                # active (unexpired) rows skip the DO UPDATE clause so rowcount == 0.
                cur = conn.execute(
                    "INSERT INTO trajectory_fps (fp, expires_at) VALUES (?, ?) "
                    "ON CONFLICT(fp) DO UPDATE SET expires_at = excluded.expires_at "
                    "WHERE trajectory_fps.expires_at < ?",
                    (fp, now + ttl_sec, now),
                )
                conn.commit()
                return cur.rowcount == 1
        except Exception as e:
            # Fail-open: a False here blocks the request as a replay, so a storage error must not do that.
            logger.error(f"SQLite consume_trajectory_fp error: {e}")
            return True

    def clear_all(self) -> None:
        if HAS_RUST_CORE and synapse_core_rs is not None:
            try:
                synapse_core_rs.clear_state_engine_rs()
            except NATIVE_ERRORS as e:
                record_native_fallback("clear_state")
                logger.warning("Rust clear_state_engine_rs error: %s", e)

        try:
            with self._get_connection() as conn:
                conn.execute("DELETE FROM used_nonces")
                conn.execute("DELETE FROM banned_ips")
                conn.execute("DELETE FROM ip_strikes")
                conn.execute("DELETE FROM client_strikes")
                conn.execute("DELETE FROM trajectory_fps")
                conn.execute("DELETE FROM session_telemetry")
                conn.commit()
        except Exception as e:
            logger.warning(f"SQLite clear_all error: {e}")

        with self._lock:
            self._ip_history.clear()
            self._ip_strikes_l1.clear()
            self._client_strikes_l1.clear()
            self._ip_ban_cache.clear()
            self._session_telemetry_l1.clear()
            self._unavailable_nonces.clear()

    def record_and_get_request_count(self, ip: str, window_sec: int = 10) -> int:
        now = time.time()
        with self._lock:
            # L1 bellek şişmesini önleme (Unbounded growth koruması)
            if len(self._ip_history) > 5000:
                cutoff_purge = now - window_sec
                expired = [k for k, dq in self._ip_history.items() if not dq or dq[-1] < cutoff_purge]
                for k in expired:
                    del self._ip_history[k]

            if ip not in self._ip_history:
                self._ip_history[ip] = deque()
            q = self._ip_history[ip]
            q.append(now)
            cutoff = now - window_sec
            while q and q[0] < cutoff:
                q.popleft()
            return len(q)

    def record_session_telemetry(
        self, session_id: str, metrics: dict, max_history: int = 10, window_sec: int = 300
    ) -> None:
        now = time.time()
        # 1. Update L1 In-Memory Cache (Instant ~20 ns)
        with self._lock:
            if len(self._session_telemetry_l1) > 5000:
                cutoff_purge = now - window_sec
                expired = [
                    k for k, dq in self._session_telemetry_l1.items()
                    if not dq or dq[-1][0] < cutoff_purge
                ]
                for k in expired:
                    del self._session_telemetry_l1[k]

            if session_id not in self._session_telemetry_l1:
                self._session_telemetry_l1[session_id] = deque(maxlen=max_history)

            q = self._session_telemetry_l1[session_id]
            q.append((now, metrics))
            cutoff = now - window_sec
            while q and q[0][0] < cutoff:
                q.popleft()

        # 2. Write-through to SQLite disk
        purge_expired = now - getattr(self, "_last_session_telemetry_purge", 0.0) >= 60.0
        if purge_expired:
            self._last_session_telemetry_purge = now
        try:
            data_str = json.dumps(metrics)
            with self._get_connection() as conn:
                conn.execute(
                    "INSERT INTO session_telemetry (session_id, timestamp, data_json) VALUES (?, ?, ?)",
                    (session_id, now, data_str),
                )
                if purge_expired:
                    conn.execute(
                        "DELETE FROM session_telemetry WHERE timestamp < ?",
                        (now - max(window_sec, 300),),
                    )
                conn.commit()
        except Exception as e:
            logger.error(f"SQLite record_session_telemetry error: {e}")

    def get_session_telemetries(self, session_id: str, window_sec: int = 300) -> list[dict]:
        now = time.time()
        # 1. L1 Cache Check (~20 ns)
        with self._lock:
            if session_id in self._session_telemetry_l1:
                cutoff = now - window_sec
                return [m for ts, m in self._session_telemetry_l1[session_id] if ts >= cutoff]

        # 2. Fallback to SQLite (e.g. across process workers or on cold restart)
        try:
            with self._get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute(
                    "SELECT timestamp, data_json FROM session_telemetry WHERE session_id = ? AND timestamp >= ? ORDER BY timestamp ASC",
                    (session_id, now - window_sec),
                )
                rows = cursor.fetchall()
                results = []
                cached_items = deque(maxlen=10)
                for ts_val, row in rows:
                    try:
                        parsed = json.loads(row)
                        results.append(parsed)
                        cached_items.append((float(ts_val), parsed))
                    except Exception:
                        pass
                with self._lock:
                    self._session_telemetry_l1[session_id] = cached_items
                return results
        except Exception as e:
            logger.error(f"SQLite get_session_telemetries error: {e}")
            return []


def _unique_member(now: float) -> str:
    """Sorted-set member for one event in a sliding window.

    A timestamp alone is not unique: on coarse clocks (Windows ticks at ~0.5-15 ms) or across
    concurrent workers, two events can share it, and ZADD would silently merge them into one —
    undercounting bot strikes and request floods. A random suffix keeps every event distinct.
    """
    return f"{now}:{time.time_ns()}:{os.urandom(6).hex()}"


class RedisStorageBackend(StorageBackend):
    """Distributed Redis-backed storage provider for high-availability clusters."""

    def __init__(
        self,
        redis_url: str,
        client: Optional[object] = None,
        fallback: Optional[StorageBackend] = None,
        circuit_breaker_threshold: Optional[int] = None,
        circuit_breaker_cooldown_sec: Optional[float] = None,
    ):
        self.redis_url = redis_url
        self.fallback = fallback or SQLiteStorageBackend()
        if circuit_breaker_threshold is None:
            try:
                circuit_breaker_threshold = int(os.environ.get("SYNAPSE_REDIS_CB_THRESHOLD", "3"))
            except ValueError:
                circuit_breaker_threshold = 3
        if circuit_breaker_cooldown_sec is None:
            try:
                circuit_breaker_cooldown_sec = float(os.environ.get("SYNAPSE_REDIS_CB_COOLDOWN_SEC", "5.0"))
            except ValueError:
                circuit_breaker_cooldown_sec = 5.0
        self._cb_threshold = max(0, int(circuit_breaker_threshold))
        self._cb_cooldown_sec = max(0.0, float(circuit_breaker_cooldown_sec))
        self._cb_lock = threading.Lock()
        self._cb_consecutive_failures = 0
        self._cb_open_until = 0.0
        self._cb_probe_in_flight = False
        self._monotonic = time.monotonic
        self._set_circuit_gauge(False)

        if client is not None:
            self.client = client
        else:
            try:
                import redis

                self.client = redis.Redis.from_url(
                    redis_url,
                    decode_responses=True,
                    socket_timeout=1.5,
                    socket_connect_timeout=1.5,
                    retry_on_timeout=False,
                )
            except ImportError:
                raise ImportError(
                    "Redis desteği için 'redis' paketi gereklidir. "
                    "Lütfen 'pip install synapse-shield[redis]' veya 'pip install redis' çalıştırın."
                )

    def _circuit_is_open(self) -> bool:
        if self._cb_threshold <= 0:
            return False
        now = self._monotonic()
        with self._cb_lock:
            return now < self._cb_open_until or self._cb_probe_in_flight

    def _try_acquire_redis(self) -> tuple[bool, bool]:
        """Return (allow_redis, is_half_open_probe).

        Once the cooldown expires, only one concurrent caller is permitted to
        probe Redis (single-flight half-open); all other callers stay on SQLite
        until the probe succeeds or re-opens the breaker.
        """
        if self._cb_threshold <= 0:
            return True, False
        now = self._monotonic()
        with self._cb_lock:
            if self._cb_open_until == 0.0:
                return True, False
            if now < self._cb_open_until:
                return False, False
            if self._cb_probe_in_flight:
                return False, False
            self._cb_probe_in_flight = True
            return True, True

    def _release_probe(self) -> None:
        with self._cb_lock:
            self._cb_probe_in_flight = False

    def _set_circuit_gauge(self, is_open: bool) -> None:
        if _METRICS_ENABLED and _redis_circuit_open_gauge is not None:
            _redis_circuit_open_gauge.set(1.0 if is_open else 0.0)

    def _inc_fallback(self, op: str, reason: str) -> None:
        if _METRICS_ENABLED and _redis_fallback_counter is not None:
            _redis_fallback_counter.labels(op=op, reason=reason).inc()

    def _record_redis_success(self) -> None:
        with self._cb_lock:
            self._cb_consecutive_failures = 0
            self._cb_open_until = 0.0
            self._cb_probe_in_flight = False
        self._set_circuit_gauge(False)

    def _record_redis_failure(self, op: str, err: Exception) -> None:
        opened = False
        circuit_open = False
        with self._cb_lock:
            self._cb_probe_in_flight = False
            self._cb_consecutive_failures += 1
            if self._cb_threshold > 0 and self._cb_consecutive_failures >= self._cb_threshold:
                now = self._monotonic()
                opened = now >= self._cb_open_until
                self._cb_open_until = now + self._cb_cooldown_sec
                circuit_open = True
        self._inc_fallback(op, "error")
        if circuit_open:
            self._set_circuit_gauge(True)
        if opened:
            logger.warning(
                "Redis circuit breaker opened for %.1fs after %d consecutive failures (op=%s, err=%s)",
                self._cb_cooldown_sec,
                self._cb_consecutive_failures,
                op,
                err,
            )

    def _fallback_consume_nonce(self, nonce: str, ttl_sec: int) -> NonceResult:
        try:
            fb_res = self.fallback.consume_nonce(nonce, ttl_sec=ttl_sec)
            return normalize_nonce_result(fb_res)
        except Exception as fb_err:
            logger.error("Fallback consume_nonce also failed (%s)", fb_err)
            return NonceResult.UNAVAILABLE

    def consume_nonce(self, nonce: str, ttl_sec: int = 120) -> NonceResult:
        """Atomic SET key 1 EX ttl NX - returns FRESH if key was set, REPLAY if already existed."""
        allow, is_probe = self._try_acquire_redis()
        if not allow:
            self._inc_fallback("consume_nonce", "circuit_open")
            return self._fallback_consume_nonce(nonce, ttl_sec)
        try:
            key = f"synapse:nonce:{nonce}"
            res = self.client.set(key, "1", ex=ttl_sec, nx=True)
            self._record_redis_success()
            if res:
                return NonceResult.FRESH
            return NonceResult.REPLAY
        except Exception as e:
            # While Redis is unreachable, fall back to SQLite.
            # If the fallback also fails, return UNAVAILABLE so the request can be retried (503) without a strike.
            self._record_redis_failure("consume_nonce", e)
            logger.warning("Redis consume_nonce failed (%s), falling back to SQLite", e)
            return self._fallback_consume_nonce(nonce, ttl_sec)
        except BaseException:
            if is_probe:
                self._release_probe()
            raise

    def is_ip_banned(self, ip: str) -> bool:
        allow, is_probe = self._try_acquire_redis()
        if not allow:
            self._inc_fallback("is_ip_banned", "circuit_open")
            return self.fallback.is_ip_banned(ip)
        try:
            key = f"synapse:ban:{ip}"
            res = bool(self.client.exists(key))
            self._record_redis_success()
            return res
        except Exception as e:
            self._record_redis_failure("is_ip_banned", e)
            logger.warning("Redis is_ip_banned failed (%s), falling back to SQLite", e)
            return self.fallback.is_ip_banned(ip)
        except BaseException:
            if is_probe:
                self._release_probe()
            raise

    def ban_ip(self, ip: str, duration_sec: int = 60, reason: str = "4 ardışık bot kararı") -> None:
        allow, is_probe = self._try_acquire_redis()
        if allow:
            try:
                key = f"synapse:ban:{ip}"
                self.client.set(key, reason, ex=duration_sec)
                self._record_redis_success()
            except Exception as e:
                self._record_redis_failure("ban_ip", e)
                logger.warning("Redis ban_ip failed (%s), falling back to SQLite", e)
            except BaseException:
                if is_probe:
                    self._release_probe()
                raise
        else:
            self._inc_fallback("ban_ip", "circuit_open")
        # Bans are always mirrored into the local fallback. Otherwise a Redis outage would make
        # is_ip_banned() fall back to a store that never saw the ban, and quarantined IPs would
        # pass for the duration of the outage (fail-open). Bans are rare, so the write is cheap.
        try:
            self.fallback.ban_ip(ip, duration_sec=duration_sec, reason=reason)
        except Exception as e:
            logger.warning("Fallback ban mirror failed (%s)", e)

    def unban_ip(self, ip: str) -> None:
        allow, is_probe = self._try_acquire_redis()
        if allow:
            try:
                key = f"synapse:ban:{ip}"
                self.client.delete(key)
                self._record_redis_success()
            except Exception as e:
                self._record_redis_failure("unban_ip", e)
                logger.warning("Redis unban_ip failed (%s), falling back to SQLite", e)
            except BaseException:
                if is_probe:
                    self._release_probe()
                raise
        else:
            self._inc_fallback("unban_ip", "circuit_open")
        try:
            self.fallback.unban_ip(ip)
        except Exception as e:
            logger.warning("Fallback unban mirror failed (%s)", e)

    def record_bot_strike(
        self,
        ip: str,
        threshold: int = 4,
        window_sec: int = 60,
        ban_duration_sec: int = 60,
        reason: str = "4 ardışık bot kararı",
    ) -> bool:
        allow, is_probe = self._try_acquire_redis()
        if not allow:
            self._inc_fallback("record_bot_strike", "circuit_open")
            return self.fallback.record_bot_strike(
                ip, threshold=threshold, window_sec=window_sec, ban_duration_sec=ban_duration_sec, reason=reason
            )
        try:
            key = f"synapse:strikes:{ip}"
            now = time.time()
            pipeline = self.client.pipeline()
            # 1. Pencere dışındaki eski vuruşları sil
            pipeline.zremrangebyscore(key, 0, now - window_sec)
            # 2. Yeni vuruşu ekle (üye benzersiz olmalı; bkz. _unique_member)
            pipeline.zadd(key, {_unique_member(now): now})
            # 3. Kayan penceredeki güncel vuruş sayısını al
            pipeline.zcard(key)
            # 4. TTL güncelle (pencerenin 2 katı süre)
            pipeline.expire(key, window_sec * 2)
            results = pipeline.execute()
            self._record_redis_success()

            count = results[2]
            if count >= threshold:
                self.ban_ip(ip, duration_sec=ban_duration_sec, reason=reason)
                self.client.delete(key)
                return True
            return False
        except Exception as e:
            self._record_redis_failure("record_bot_strike", e)
            logger.warning("Redis record_bot_strike failed (%s), falling back to SQLite", e)
            return self.fallback.record_bot_strike(
                ip, threshold=threshold, window_sec=window_sec, ban_duration_sec=ban_duration_sec, reason=reason
            )
        except BaseException:
            if is_probe:
                self._release_probe()
            raise

    def get_bot_strike_count(self, ip: str, window_sec: int = 60) -> int:
        allow, is_probe = self._try_acquire_redis()
        if not allow:
            self._inc_fallback("get_bot_strike_count", "circuit_open")
            return self.fallback.get_bot_strike_count(ip, window_sec)
        try:
            key = f"synapse:strikes:{ip}"
            now = time.time()
            pipeline = self.client.pipeline()
            pipeline.zremrangebyscore(key, 0, now - window_sec)
            pipeline.zcard(key)
            results = pipeline.execute()
            self._record_redis_success()
            return int(results[1])
        except Exception as e:
            self._record_redis_failure("get_bot_strike_count", e)
            logger.warning("Redis get_bot_strike_count failed (%s), falling back to SQLite", e)
            return self.fallback.get_bot_strike_count(ip, window_sec)
        except BaseException:
            if is_probe:
                self._release_probe()
            raise

    def record_client_strike(self, client_key: str, window_sec: int = 60) -> None:
        allow, is_probe = self._try_acquire_redis()
        if not allow:
            self._inc_fallback("record_client_strike", "circuit_open")
            self.fallback.record_client_strike(client_key, window_sec)
            return
        try:
            key = f"synapse:cstrikes:{client_key}"
            now = time.time()
            pipeline = self.client.pipeline()
            pipeline.zremrangebyscore(key, 0, now - window_sec)
            pipeline.zadd(key, {_unique_member(now): now})
            pipeline.expire(key, window_sec * 2)
            pipeline.execute()
            self._record_redis_success()
        except Exception as e:
            self._record_redis_failure("record_client_strike", e)
            logger.warning("Redis record_client_strike failed (%s), falling back to SQLite", e)
            self.fallback.record_client_strike(client_key, window_sec)
        except BaseException:
            if is_probe:
                self._release_probe()
            raise

    def get_client_strike_count(self, client_key: str, window_sec: int = 60) -> int:
        allow, is_probe = self._try_acquire_redis()
        if not allow:
            self._inc_fallback("get_client_strike_count", "circuit_open")
            return self.fallback.get_client_strike_count(client_key, window_sec)
        try:
            key = f"synapse:cstrikes:{client_key}"
            now = time.time()
            pipeline = self.client.pipeline()
            pipeline.zremrangebyscore(key, 0, now - window_sec)
            pipeline.zcard(key)
            count = int(pipeline.execute()[1])
            self._record_redis_success()
            return count
        except Exception as e:
            self._record_redis_failure("get_client_strike_count", e)
            logger.warning("Redis get_client_strike_count failed (%s), falling back to SQLite", e)
            return self.fallback.get_client_strike_count(client_key, window_sec)
        except BaseException:
            if is_probe:
                self._release_probe()
            raise

    def consume_trajectory_fp(self, fp: str, ttl_sec: int = 3600) -> bool:
        allow, is_probe = self._try_acquire_redis()
        if not allow:
            self._inc_fallback("consume_trajectory_fp", "circuit_open")
            return self.fallback.consume_trajectory_fp(fp, ttl_sec=ttl_sec)
        try:
            res = bool(self.client.set(f"synapse:trajfp:{fp}", "1", ex=ttl_sec, nx=True))
            self._record_redis_success()
            return res
        except Exception as e:
            self._record_redis_failure("consume_trajectory_fp", e)
            logger.warning("Redis consume_trajectory_fp failed (%s), falling back to SQLite", e)
            return self.fallback.consume_trajectory_fp(fp, ttl_sec=ttl_sec)
        except BaseException:
            if is_probe:
                self._release_probe()
            raise

    def clear_all(self) -> None:
        allow, is_probe = self._try_acquire_redis()
        if not allow:
            self._inc_fallback("clear_all", "circuit_open")
            self.fallback.clear_all()
            return
        try:
            keys = list(self.client.scan_iter("synapse:*"))
            if keys:
                self.client.delete(*keys)
            self._record_redis_success()
        except Exception as e:
            self._record_redis_failure("clear_all", e)
            logger.warning("Redis clear_all failed (%s), falling back to SQLite", e)
            self.fallback.clear_all()
        except BaseException:
            if is_probe:
                self._release_probe()
            raise

    def record_and_get_request_count(self, ip: str, window_sec: int = 10) -> int:
        allow, is_probe = self._try_acquire_redis()
        if not allow:
            self._inc_fallback("record_and_get_request_count", "circuit_open")
            return self.fallback.record_and_get_request_count(ip, window_sec)
        try:
            key = f"synapse:req_count:{ip}"
            now = time.time()
            pipeline = self.client.pipeline()
            pipeline.zremrangebyscore(key, 0, now - window_sec)
            pipeline.zadd(key, {_unique_member(now): now})
            pipeline.zcard(key)
            pipeline.expire(key, window_sec * 2)
            results = pipeline.execute()
            self._record_redis_success()
            return int(results[2])
        except Exception as e:
            self._record_redis_failure("record_and_get_request_count", e)
            logger.warning("Redis record_and_get_request_count failed (%s), falling back to SQLite", e)
            return self.fallback.record_and_get_request_count(ip, window_sec)
        except BaseException:
            if is_probe:
                self._release_probe()
            raise

    def record_session_telemetry(
        self, session_id: str, metrics: dict, max_history: int = 10, window_sec: int = 300
    ) -> None:
        allow, is_probe = self._try_acquire_redis()
        if not allow:
            self._inc_fallback("record_session_telemetry", "circuit_open")
            self.fallback.record_session_telemetry(session_id, metrics, max_history, window_sec)
            return
        try:
            key = f"synapse:session:{session_id}"
            now = time.time()
            metrics_payload = {**metrics, "_ts": now}
            data_str = json.dumps(metrics_payload)
            pipeline = self.client.pipeline()
            pipeline.rpush(key, data_str)
            pipeline.ltrim(key, -max_history, -1)
            pipeline.expire(key, window_sec)
            pipeline.execute()
            self._record_redis_success()
        except Exception as e:
            self._record_redis_failure("record_session_telemetry", e)
            logger.warning("Redis record_session_telemetry failed (%s), falling back to SQLite", e)
            self.fallback.record_session_telemetry(session_id, metrics, max_history, window_sec)
        except BaseException:
            if is_probe:
                self._release_probe()
            raise

    def get_session_telemetries(self, session_id: str, window_sec: int = 300) -> list[dict]:
        allow, is_probe = self._try_acquire_redis()
        if not allow:
            self._inc_fallback("get_session_telemetries", "circuit_open")
            return self.fallback.get_session_telemetries(session_id, window_sec)
        try:
            key = f"synapse:session:{session_id}"
            items = self.client.lrange(key, 0, -1)
            self._record_redis_success()
            now = time.time()
            res = []
            for item in items:
                try:
                    d = json.loads(item)
                    if now - d.get("_ts", now) <= window_sec:
                        res.append(d)
                except Exception:
                    pass
            return res
        except Exception as e:
            self._record_redis_failure("get_session_telemetries", e)
            logger.warning("Redis get_session_telemetries failed (%s), falling back to SQLite", e)
            return self.fallback.get_session_telemetries(session_id, window_sec)
        except BaseException:
            if is_probe:
                self._release_probe()
            raise


_global_storage: Optional[StorageBackend] = None
_storage_lock = threading.Lock()


def get_storage() -> StorageBackend:
    """
    Factory function returning the active StorageBackend singleton.
    If SYNAPSE_REDIS_URL or REDIS_URL is configured, attempts to connect to Redis.
    Otherwise, gracefully falls back to SQLiteStorageBackend.
    """
    global _global_storage
    if _global_storage is not None:
        return _global_storage

    with _storage_lock:
        if _global_storage is not None:
            return _global_storage

        redis_url = os.environ.get("SYNAPSE_REDIS_URL") or os.environ.get("REDIS_URL")
        if redis_url:
            try:
                backend = RedisStorageBackend(redis_url)
                # Bağlantı testi (ping)
                backend.client.ping()
                logger.info("Synapse Shield: Connected to distributed Redis storage (%s)", redis_url)
                _global_storage = backend
                return _global_storage
            except Exception as e:
                logger.warning(
                    "Synapse Shield: Redis connection to %s failed (%s). Falling back to SQLite.",
                    redis_url,
                    e,
                )

        _global_storage = SQLiteStorageBackend()
        return _global_storage


def set_storage(backend: Optional[StorageBackend]) -> None:
    """Set or reset the global storage provider (primarily for unit tests)."""
    global _global_storage
    with _storage_lock:
        _global_storage = backend
