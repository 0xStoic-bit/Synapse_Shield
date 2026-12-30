"""
Synapse Shield - Cryptographic Token & Replay Attack Defense
Handles HMAC-SHA256 challenge generation, expiration, client network binding, and single-use nonce tracking.
"""

import base64
import functools
import hashlib
import hmac
import ipaddress
import json
import logging
import math
import os
import secrets
import socket
import sqlite3
import tempfile
import time
import warnings
from pathlib import Path
from typing import Any

import synapse_shield.storage as _storage_mod
from synapse_shield.privacy import sanitize_telemetry
from synapse_shield.storage import NonceResult, get_storage, normalize_nonce_result

logger = logging.getLogger("synapse_shield")

NONCE_STORE_UNAVAILABLE = "NONCE_STORE_UNAVAILABLE"
REPLAY_DETECTED_REASON = "Yeniden Oynatma Saldırısı: Bu token zaten kullanıldı! (Replay Detected)"

DB_FILE = os.environ.get("SYNAPSE_DB_PATH", os.path.join(tempfile.gettempdir(), "synapse_shield.db"))


def _parse_secret_key(raw: str) -> bytes:
    stripped = raw.strip()
    try:
        return bytes.fromhex(stripped)
    except ValueError:
        return raw.encode("utf-8")


def _load_or_generate_secret_key() -> bytes:
    """
    Kalıcı SECRET_KEY yükleme stratejisi: ENV > dosya > yeni oluştur + uyar.
    Production ortamında SYNAPSE_SECRET_KEY env variable'ı zorunlu olarak ayarlanmalıdır.
    """
    # 1. Öncelik: Ortam değişkeni (Hex kodlu veya raw string destekli)
    env_key = os.environ.get("SYNAPSE_SECRET_KEY")
    if env_key:
        return _parse_secret_key(env_key)

    # 2. Öncelik: Kalıcı dosya fallback
    key_dir = Path.home() / ".synapse_shield"
    key_file = key_dir / "secret.key"
    new_key = secrets.token_hex(32)

    try:
        if key_file.exists():
            logger.info("SECRET_KEY dosyadan okunuyor: %s", key_file)
            return key_file.read_bytes()

        # 3. Yeni key oluştur ve dosyaya yaz
        key_dir.mkdir(parents=True, exist_ok=True)
        key_file.write_text(new_key)
        # Windows'da chmod 0o600 desteklenmeyebilir, hata yutulur
        try:
            key_file.chmod(0o600)
        except OSError:
            pass
        logger.info("Yeni SECRET_KEY oluşturuldu ve kaydedildi: %s", key_file)
    except OSError as e:
        logger.warning("SECRET_KEY dosyasına erişilemedi/yazılamadı (%s). Geçici key kullanılıyor.", e)

    warnings.warn(
        "SYNAPSE_SECRET_KEY env variable tanımlı değil! "
        f"Geçici key üretildi ve '{key_file}' dosyasına yazıldı. "
        "Production ortamında SYNAPSE_SECRET_KEY env variable'ı zorunlu olarak ayarlanmalıdır.",
        UserWarning,
        stacklevel=2,
    )
    return new_key.encode()


SECRET_KEY = _load_or_generate_secret_key()


def get_previous_secret_key() -> bytes | None:
    """Returns the previous SECRET_KEY during zero-downtime rotation, or None."""
    raw = os.environ.get("SYNAPSE_SECRET_KEY_PREVIOUS")
    if not raw or not raw.strip():
        return None
    prev = _parse_secret_key(raw)
    if prev == SECRET_KEY:
        return None
    return prev


def get_verification_keys() -> tuple[bytes, ...]:
    """Active verification keys in priority order: current SECRET_KEY first, then optional previous key."""
    prev = get_previous_secret_key()
    return (SECRET_KEY, prev) if prev is not None else (SECRET_KEY,)


_EVENT_TIME_FIELDS = ("t", "down", "up", "time")
_T_ONLY_FIELDS = ("t",)


def _ensure_table(conn):
    conn.execute("""
        CREATE TABLE IF NOT EXISTS used_nonces (
            nonce TEXT PRIMARY KEY,
            expires_at INTEGER
        )
    """)
    conn.commit()


_last_cleanup_ts = 0.0


def _cleanup_expired_nonces():
    global _last_cleanup_ts
    if _storage_mod.HAS_RUST_CORE:
        return  # Rust Two-Bucket handles eviction in RAM automatically in O(1)

    now = time.time()
    if now - _last_cleanup_ts < 30.0:
        return
    _last_cleanup_ts = now

    try:
        conn = sqlite3.connect(DB_FILE, timeout=5.0)
        _ensure_table(conn)
        now_int = int(now)
        conn.execute("DELETE FROM used_nonces WHERE expires_at < ?", (now_int,))
        conn.commit()
        conn.close()
    except Exception as e:
        logger.warning(f"Nonce cleanup failed: {e}")


_inet_pton = socket.inet_pton
_AF_INET = socket.AF_INET
_INF = math.inf
_NINF = -math.inf
_isfinite = math.isfinite
_EMPTY_LIST: list[Any] = []


@functools.lru_cache(maxsize=4096)
def _ipaddress_subnet(ip_str: str) -> str:
    try:
        ip = ipaddress.ip_address(ip_str)
        if getattr(ip, "ipv4_mapped", None):
            ip = ip.ipv4_mapped
        if ip.version == 4:
            return str(ipaddress.ip_network(f"{ip}/24", strict=False).network_address)
        return str(ipaddress.ip_network(f"{ip}/64", strict=False).network_address)
    except Exception:
        return ip_str


def get_client_subnet(client_ip: str | None) -> str:
    """
    Normalizes a client IP address into its routing subnet block:
    - IPv4: Masked to /24 subnet (e.g. 192.168.1.50 -> 192.168.1.0).
    - IPv6: Masked to /64 subnet.
    - Invalid or empty IP: 'unknown_subnet'.
    """
    if not client_ip:
        return "unknown_subnet"
    ip_str = str(client_ip).strip()
    try:
        packed = _inet_pton(_AF_INET, ip_str)
        return f"{packed[0]}.{packed[1]}.{packed[2]}.0"
    except OSError:
        return _ipaddress_subnet(ip_str)


def compute_client_binding_hash(
    client_ip: str | None = None,
    user_agent: str | None = None,
    *,
    secret_key: bytes | None = None,
) -> str:
    """
    Computes a deterministic 16-character HMAC digest binding the challenge to the client's network
    subnet (/24 IPv4 or /64 IPv6) and User-Agent. This defeats Token Relay and Harvested Challenge Farm attacks.
    - Keyed with SECRET_KEY to prevent offline rainbow-table discovery.
    """
    if not client_ip and not user_agent:
        return ""
    key = SECRET_KEY if secret_key is None else secret_key
    subnet = get_client_subnet(client_ip)
    norm_ua = (user_agent or "").strip().lower()
    raw = f"{subnet}:{norm_ua}".encode("utf-8")
    return hmac.HMAC(key, raw, digestmod=hashlib.sha256).hexdigest()[:16]


def generate_challenge(
    expires_in_sec: int = 60,
    client_ip: str | None = None,
    user_agent: str | None = None,
) -> dict[str, Any]:
    """
    İstemciye HMAC-SHA256 ile imzalanmış tek kullanımlık bir challenge üretir.
    Format:
    - İstemci bağlı (Client-bound): nonce.timestamp.binding_hash.signature
    - Standart / serbest: nonce.timestamp.signature
    """
    _cleanup_expired_nonces()

    now_ms = int(time.time() * 1000)
    nonce = secrets.token_hex(16)
    ts = now_ms

    bind_hash = compute_client_binding_hash(client_ip, user_agent)
    if bind_hash:
        sig_data = f"{nonce}:{ts}:{bind_hash}".encode("utf-8")
        signature = hmac.HMAC(SECRET_KEY, sig_data, digestmod=hashlib.sha256).hexdigest()
        challenge = f"{nonce}.{ts}.{bind_hash}.{signature}"
    else:
        sig_data = f"{nonce}:{ts}".encode("utf-8")
        signature = hmac.HMAC(SECRET_KEY, sig_data, digestmod=hashlib.sha256).hexdigest()
        challenge = f"{nonce}.{ts}.{signature}"

    return {"challenge": challenge, "expires_in": expires_in_sec}


def _scan_telemetry_timestamps(
    mm: list[Any], ks: list[Any], cl: list[Any], sc: list[Any]
) -> tuple[float, float] | None:
    """Return (min_t, max_t) across all event timestamps, (inf, -inf) if none, or None on invalid type."""
    min_t = _INF
    max_t = _NINF
    for seq in (mm, ks, cl, sc):
        if not seq:
            continue
        for e in seq:
            if type(e) is not dict and not isinstance(e, dict):
                continue
            # Standard pointer points are 3-key {"x", "y", "t"} dicts; skip probing down/up/time for them.
            fields = _T_ONLY_FIELDS if (len(e) == 3 and "t" in e and "x" in e and "y" in e) else _EVENT_TIME_FIELDS
            for field in fields:
                v = e.get(field)
                if v is None:
                    continue
                tp = type(v)
                if tp is float:
                    if not (_NINF < v < _INF):
                        return None
                    fv = v
                elif tp is int:
                    fv = float(v)
                elif isinstance(v, (int, float)) and not isinstance(v, bool) and _isfinite(v):
                    fv = float(v)
                else:
                    return None
                if fv < min_t:
                    min_t = fv
                if fv > max_t:
                    max_t = fv
    return min_t, max_t


def verify_and_consume_token(
    token_str: str,
    client_ip: str | None = None,
    user_agent: str | None = None,
) -> tuple[bool, str, dict[str, Any]]:
    """
    İstemciden gelen token'ı çözer; imza, zaman aşımı, client binding ve Replay Attack kontrolü yapar.
    Returns: (is_valid: bool, reason: str, telemetry: dict)
    """
    # 0. DoS & CPU Koruma: Token Uzunluk Sınırı (Max 64 KB)
    if not isinstance(token_str, str) or len(token_str) > 65536:
        return False, "Geçersiz token boyutu (Payload too large)", {}

    try:
        raw_json = base64.b64decode(token_str).decode("utf-8")
        payload = json.loads(raw_json)
    except Exception:
        return False, "Geçersiz token formatı / Base64 hatası", {}

    # Yapısal tip doğrulaması: geçerli JSON ama yanlış tipte zarf ([], null, "x", challenge=123)
    # daha önce AttributeError fırlatıp HTTP 500'e yol açıyor ve bot vuruşu/ban sayacını atlıyordu.
    if not isinstance(payload, dict):
        return False, "Geçersiz token formatı / Base64 hatası", {}

    challenge = payload.get("challenge", "")
    telemetry = payload.get("telemetry", {})
    if not isinstance(challenge, str):
        return False, "Bozuk challenge yapısı", {}

    parts = challenge.split(".")
    if len(parts) == 3:
        nonce, ts_str, sig = parts
        bind_hash = None
    elif len(parts) == 4:
        nonce, ts_str, bind_hash, sig = parts
    else:
        return False, "Bozuk challenge yapısı", {}

    try:
        ts = int(ts_str)
    except ValueError:
        return False, "Geçersiz zaman damgası", {}

    # 1. Kriptografik HMAC İmzasını Doğrula (aktif anahtar, ardından varsa SYNAPSE_SECRET_KEY_PREVIOUS)
    sig_payload = (
        f"{nonce}:{ts}:{bind_hash}".encode("utf-8")
        if bind_hash is not None
        else f"{nonce}:{ts}".encode("utf-8")
    )
    matched_key: bytes | None = None
    try:
        if isinstance(sig, str):
            for key in get_verification_keys():
                expected_sig = hmac.HMAC(key, sig_payload, digestmod=hashlib.sha256).hexdigest()
                if hmac.compare_digest(sig, expected_sig):
                    matched_key = key
                    break
    except (TypeError, ValueError):
        return False, "Sahte challenge imzası (Forged Signature)", {}

    if matched_key is None:
        return False, "Sahte challenge imzası (Forged Signature)", {}

    # 1.5 İstemci Bağlama (Token Relay & Farm Attack) Koruması
    if bind_hash is not None:
        current_binding = compute_client_binding_hash(client_ip, user_agent, secret_key=matched_key)
        try:
            if not current_binding or not isinstance(bind_hash, str) or not hmac.compare_digest(bind_hash, current_binding):
                return (
                    False,
                    "Token Relay Saldırısı: Token başka bir istemci veya IP tarafından üretilmiş! (Token Client Binding Mismatch)",
                    {},
                )
        except (TypeError, ValueError):
            return (
                False,
                "Token Relay Saldırısı: Token başka bir istemci veya IP tarafından üretilmiş! (Token Client Binding Mismatch)",
                {},
            )
    else:
        if os.environ.get("SYNAPSE_TOKEN_BINDING", "").lower() == "strict":
            return False, "Güvenlik İhlali: Token istemciye bağlı değil (Unbound Token Rejected in Strict Mode)", {}

    # 2. Replay Attack Koruması: ÖNCE NONCE'U TÜKET (Probe & Retry engeli)
    # Hızlı gelen veya zaman yolculuğu yapan isteklerde dahi token hemen harcanmalı!
    raw_nonce_res = get_storage().consume_nonce(nonce, ttl_sec=120)
    nonce_res = normalize_nonce_result(raw_nonce_res)
    if nonce_res == NonceResult.UNAVAILABLE:
        return False, NONCE_STORE_UNAVAILABLE, {}
    if nonce_res != NonceResult.FRESH:
        return False, REPLAY_DETECTED_REASON, {}

    # Telemetri tip doğrulaması nonce TÜKETİLDİKTEN sonra yapılır: bozuk gövdeli bir istek de
    # challenge'ı yakar, böylece aynı challenge ile "düzeltip tekrar dene" (Probe & Retry) olmaz.
    if not isinstance(telemetry, dict):
        return False, "Geçersiz telemetri yapısı (Malformed Telemetry)", {}
    mm = telemetry.get("mouse_movements", _EMPTY_LIST)
    ks = telemetry.get("keystrokes", _EMPTY_LIST)
    cl = telemetry.get("clicks", _EMPTY_LIST)
    sc = telemetry.get("scrolls", _EMPTY_LIST)
    if not (isinstance(mm, list) and isinstance(ks, list) and isinstance(cl, list) and isinstance(sc, list)):
        return False, "Geçersiz telemetri yapısı (Malformed Telemetry)", {}

    now_ms = int(time.time() * 1000)
    elapsed_ms = now_ms - ts
    elapsed_sec = elapsed_ms / 1000.0

    # 3. Zaman Aşımı ve Manipülasyon Kontrolü (Milisaniye Hassasiyetinde)
    if elapsed_sec > 60.0:
        return False, "TOKEN_EXPIRED", {}
    if ts - now_ms > 5000:
        return False, "Gelecek zaman damgası (Saat manipülasyonu)", {}
    min_elapsed = int(os.environ.get("SYNAPSE_MIN_ELAPSED_MS", 1500))
    if elapsed_ms < min_elapsed:
        return False, f"Zaman manipülasyonu (Humanly Impossible Speed): elapsed={elapsed_sec:.2f}s", {}

    # 4. Time Travel & Telemetri Tazelik Kontrolü (Stale & Time Travel Bypass Koruması)
    if mm or ks or cl or sc:
        ts_range = _scan_telemetry_timestamps(mm, ks, cl, sc)
        if ts_range is None:
            return (
                False,
                "Zaman yolculuğu kontrolü hatası: Geçersiz zaman damgası veri tipi (TypeError)",
                {},
            )
        min_t, max_t = ts_range
        if min_t <= max_t:
            telemetry_duration_sec = (max_t - min_t) / 1000.0

            # A. Telemetri Süre Uyuşmazlığı (Time Travel Bot)
            if min_elapsed > 0 and telemetry_duration_sec > elapsed_sec + 0.5:
                return (
                    False,
                    f"Zaman yolculuğu tespit edildi (Time Travel Bot): Telemetri {telemetry_duration_sec:.1f}s sürüyor ancak token {elapsed_sec:.1f}s önce alındı!",
                    {},
                )

            # B. Bayat Telemetri (Stale Telemetry Replay Check):
            # Eğer zaman damgaları epoch ms ise, challenge_ts ile uyumlu olmalıdır
            if min_t > 10_000_000_000:
                if min_t < (ts - 5000) or max_t > (now_ms + 2000):
                    return (
                        False,
                        f"Bayat veya manipüle edilmiş telemetri zaman damgası (Stale Telemetry): min_t={min_t}, challenge_ts={ts}",
                        {},
                    )
            else:
                # Bağıl zaman kontrolü (Relative Timestamp Anomaly)
                if min_t < 0 or (min_elapsed > 0 and max_t > (elapsed_ms + 500)):
                    return (
                        False,
                        f"Manipüle edilmiş bağıl telemetri zaman damgası (Relative Timestamp Anomaly): min_t={min_t}, max_t={max_t}, elapsed_ms={elapsed_ms}",
                        {},
                    )

    # 5. Süresi Dolan Nonce'ları Temizle
    _cleanup_expired_nonces()

    # 6. Sunucu tarafı Zero-PII koruması: eski SDK'ların gönderdiği ham karakterler buradan
    # sonra hiçbir katmana (skorlama, uygulama handler'ı, log) ulaşmaz.
    return True, "Geçerli", sanitize_telemetry(telemetry)


def generate_pow_salt(client_ip: str | None = None, difficulty: int = 4) -> str:
    """
    PoW (Proof of Work) için HMAC imzalı salt üretir.
    Format: salt_hex.timestamp.difficulty.signature
    Eğer client_ip verilmişse HMAC imzasına client_ip dahil edilir.
    """
    salt_hex = secrets.token_hex(8)
    ts = int(time.time() * 1000)
    diff = int(difficulty)
    ip_part = f":{client_ip.strip()}" if client_ip else ""
    signature = hmac.HMAC(SECRET_KEY, f"{salt_hex}:{ts}:{diff}{ip_part}".encode(), digestmod=hashlib.sha256).hexdigest()
    return f"{salt_hex}.{ts}.{diff}.{signature}"


def extract_pow_difficulty(signed_salt: str) -> int:
    """Extracts signed difficulty from PoW salt envelope (defaults to 4)."""
    parts = str(signed_salt).split(".")
    if len(parts) == 4:
        try:
            return int(parts[2])
        except ValueError:
            return 4
    return 4


def verify_pow_salt(signed_salt: str, client_ip: str | None = None) -> bool:
    """
    İstemciden gelen imzalı salt'ın geçerliliğini ve süresini kontrol eder (Son 60 saniye).
    Eğer IP koruması varsa client_ip ile eşleşmelidir.
    """
    parts = signed_salt.split(".")
    ip_part = f":{client_ip.strip()}" if client_ip else ""

    if len(parts) == 4:
        salt_hex, ts_str, diff_str, sig = parts
        try:
            ts = int(ts_str)
            diff = int(diff_str)
        except ValueError:
            return False
        sig_payload = f"{salt_hex}:{ts}:{diff}{ip_part}".encode()
    elif len(parts) == 3:
        salt_hex, ts_str, sig = parts
        try:
            ts = int(ts_str)
        except ValueError:
            return False
        sig_payload = f"{salt_hex}:{ts}{ip_part}".encode()
    else:
        return False

    matched = False
    try:
        if isinstance(sig, str):
            for key in get_verification_keys():
                expected_sig = hmac.HMAC(key, sig_payload, digestmod=hashlib.sha256).hexdigest()
                if hmac.compare_digest(sig, expected_sig):
                    matched = True
                    break
    except (TypeError, ValueError):
        return False
    if not matched:
        return False

    now_ms = int(time.time() * 1000)
    elapsed_sec = (now_ms - ts) / 1000.0
    return not (elapsed_sec > 60.0 or elapsed_sec < -5.0)


def _verify_and_consume_pow_result(
    salt: str,
    nonce: str,
    client_ip: str | None = None,
    difficulty: int | None = None,
) -> tuple[bool, str]:
    """Verify a PoW solution and consume its salt:nonce pair, preserving outage status.

    Returns ``(True, "")`` when valid and freshly consumed, ``(False, NONCE_STORE_UNAVAILABLE)``
    when the nonce store is unavailable, and ``(False, reason)`` for invalid or replayed PoW.
    """
    if not salt or not nonce:
        return False, "POW_MISSING_PARAMS"

    if not verify_pow_salt(salt, client_ip=client_ip):
        return False, "POW_INVALID_SALT"

    required_diff = difficulty if difficulty is not None else extract_pow_difficulty(salt)
    target_prefix = "0" * max(1, required_diff)

    hash_res = hashlib.sha256((salt + str(nonce)).encode()).hexdigest()
    if not hash_res.startswith(target_prefix):
        return False, "POW_HASH_MISMATCH"

    pow_key = f"pow:{salt}:{nonce}"
    pow_res = normalize_nonce_result(get_storage().consume_nonce(pow_key, ttl_sec=120))
    if pow_res == NonceResult.UNAVAILABLE:
        return False, NONCE_STORE_UNAVAILABLE
    if pow_res != NonceResult.FRESH:
        return False, "POW_REPLAY"
    return True, ""


def verify_and_consume_pow(salt: str, nonce: str, client_ip: str | None = None, difficulty: int | None = None) -> bool:
    """
    PoW (Proof of Work) çözümünün geçerliliğini kontrol eder ve salt:nonce ikilisini
    tek kullanımlık olarak depolama katmanında tüketir (Replay koruması).
    """
    is_valid, _ = _verify_and_consume_pow_result(salt, nonce, client_ip=client_ip, difficulty=difficulty)
    return is_valid
