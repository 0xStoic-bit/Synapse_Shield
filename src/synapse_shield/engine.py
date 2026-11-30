"""
Synapse Shield - Core Behavioral Decision Engine v0.10.0 (Anti-Bezier & Mobile SDK v2.0 Hardened)
"""

from functools import lru_cache
import hashlib
import logging
import math
from typing import Any

from ._native import NATIVE_ERRORS, record_native_fallback
from .features import SUPERHUMAN_FLIGHT_MAX_VAR, MultimodalTokenizer, extract_features
from .models import SynapseHybridModel
from .tokens import SECRET_KEY

_engine_logger = logging.getLogger(__name__)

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


@lru_cache(maxsize=64)
def _cached_dynamic_threshold(
    secret_key: bytes, base_value: float, key_tag: str, spread_pct: float
) -> float:
    """Compute Secret-Keyed Dynamic Threshold Jitter deterministically for a given key."""
    seed_bytes = secret_key + f":threshold_jitter:{key_tag}".encode()
    digest = hashlib.sha256(seed_bytes).digest()
    val_int = int.from_bytes(digest[:4], "big") % 10000
    jitter = ((val_int / 10000.0) * 2.0 - 1.0) * spread_pct
    return base_value * (1.0 + jitter)


def _get_dynamic_threshold(base_value: float, key_tag: str, spread_pct: float = 0.05) -> float:
    """
    SECRET_KEY'e bağlı deterministik eşik kaydırma (Secret-Keyed Dynamic Threshold Jitter).
    Açık kaynak kodlu statik eşikleri (0.985, 0.00008, 0.65, 0.75 vb.) sunucu bazında
    ±%spread_pct (varsayılan ±%5) aralığında gizlice kaydırarak white-box
    boundary-riding (sınırda gezinme) saldırılarını engeller.
    """
    return _cached_dynamic_threshold(SECRET_KEY, base_value, key_tag, spread_pct)


# #39-C Oturum şekil değişmezliği: yay uzunluğuna göre 32 noktaya yeniden örneklenmiş, merkezlenmiş, RMS-ölçeklenmiş
# (x, y) + normalize zaman oranı -> 64 bitlik SimHash. Öteleme, ölçek ve zaman bükmesine değişmez, birkaç px gürültüye
# toleranslıdır; geri döndürülemez (ham iz saklanmaz). Hiperdüzlemler SECRET_KEY'den türetilir (white-box saldırgan
# bit sınırlarını bilemez). Ölçüm (p2bc/inv_meas.py, SapiMouse 120 kullanıcı; 3 sn pencere 9238 istek, 20 sn 1525):
# art arda 2 eşleşme (3 istek) kuralıyla Hamming <= 4, >= 10 nokta, >= 50 px yolda aynı kullanıcı ve NAT (12
# kullanıcı tek IP) FP 0; ±1-3 px gürültü / %80-125 ölçek / ±%10 zaman bükmeli şablon replay TPR %100.
SHAPE_HASH_POINTS = 32
SHAPE_HASH_MIN_POINTS = 10
SHAPE_HASH_MIN_PATH_PX = 50.0
SHAPE_INVARIANCE_MAX_HAMMING = 4
_SHAPE_PLANES = None
_SHAPE_PLANES_REF = None
_SHAPE_PLANES_BYTES: bytes | None = None


def _get_shape_planes_bytes() -> bytes:
    """Lazily initialize SimHash hyperplanes from SECRET_KEY and return contiguous little-endian f64 bytes."""
    global _SHAPE_PLANES, _SHAPE_PLANES_REF, _SHAPE_PLANES_BYTES
    if _SHAPE_PLANES is None:
        import numpy as np

        seed = int.from_bytes(hashlib.sha256(SECRET_KEY + b":shape_simhash").digest()[:8], "big")
        _SHAPE_PLANES = np.random.default_rng(seed).standard_normal((64, 3 * SHAPE_HASH_POINTS))
    if _SHAPE_PLANES_BYTES is None or _SHAPE_PLANES is not _SHAPE_PLANES_REF:
        import numpy as np

        _SHAPE_PLANES_BYTES = np.ascontiguousarray(_SHAPE_PLANES, dtype="<f8").tobytes()
        _SHAPE_PLANES_REF = _SHAPE_PLANES
    return _SHAPE_PLANES_BYTES


def _trajectory_shape_hash_py(telemetry: Any) -> str | None:
    """Pure-Python/NumPy reference and fallback for trajectory_shape_hash."""
    global _SHAPE_PLANES
    import numpy as np

    moves = telemetry.get("mouse_movements") if isinstance(telemetry, dict) else None
    if not isinstance(moves, list) or len(moves) < SHAPE_HASH_MIN_POINTS:
        return None
    valid_pts = []
    for m in moves[:5000]:
        if not isinstance(m, dict):
            continue
        try:
            x = float(m["x"])
            y = float(m["y"])
            t = float(m["t"])
        except (KeyError, TypeError, ValueError, OverflowError):
            continue
        if not (math.isfinite(x) and math.isfinite(y) and math.isfinite(t)):
            continue
        if abs(x) > 1e7 or abs(y) > 1e7:
            continue
        valid_pts.append((x, y, t))
    if len(valid_pts) < SHAPE_HASH_MIN_POINTS:
        return None

    try:
        with np.errstate(all="ignore"):
            a = np.array(valid_pts, dtype=float)
            xy, t = a[:, :2], a[:, 2]
            L = np.concatenate([[0.0], np.cumsum(np.hypot(*np.diff(xy, axis=0).T))])
            if not np.isfinite(L[-1]) or L[-1] < SHAPE_HASH_MIN_PATH_PX:
                return None
            s = np.linspace(0.0, L[-1], SHAPE_HASH_POINTS)
            x, y, tt = np.interp(s, L, xy[:, 0]), np.interp(s, L, xy[:, 1]), np.interp(s, L, t)
            tt = (tt - tt[0]) / max(tt[-1] - tt[0], 1e-9) - 0.5
            x, y = x - x.mean(), y - y.mean()
            rms_val = (x**2 + y**2).mean()
            if not np.isfinite(rms_val) or rms_val <= 0.0:
                return None
            rms = float(np.sqrt(rms_val))
            if not np.isfinite(rms) or rms <= 0.0:
                return None
            if _SHAPE_PLANES is None:
                seed = int.from_bytes(hashlib.sha256(SECRET_KEY + b":shape_simhash").digest()[:8], "big")
                _SHAPE_PLANES = np.random.default_rng(seed).standard_normal((64, 3 * SHAPE_HASH_POINTS))
            norm_vec = np.concatenate([x / rms, y / rms, tt * 2.0])
            if not np.all(np.isfinite(norm_vec)):
                return None
            bits = (_SHAPE_PLANES @ norm_vec) > 0
            return f"{int.from_bytes(np.packbits(bits, bitorder='little').tobytes(), 'little'):016x}"
    except Exception:
        return None


def trajectory_shape_hash(telemetry: Any) -> str | None:
    """Ölçekten bağımsız 64 bit şekil SimHash'i (16 hex) ya da yetersiz/bozuk izde None."""
    if HAS_RUST_CORE and synapse_core_rs is not None:
        try:
            return synapse_core_rs.trajectory_shape_hash_rs(telemetry, _get_shape_planes_bytes())
        except NATIVE_ERRORS as e:
            record_native_fallback("trajectory_shape_hash")
            _engine_logger.warning("[Synapse Shield] Native shape hash failed (%s), falling back to Python", e)
    return _trajectory_shape_hash_py(telemetry)


# --- GLOBAL WARMUP ---
# FastAPI (Uvicorn) worker başına sadece 1 kez yüklenir, RAM'de kalır.
try:
    _tokenizer = MultimodalTokenizer(max_mouse_steps=60)
    _ai_model = SynapseHybridModel()
except Exception as e:
    _tokenizer = None
    _ai_model = None
    print(f"[Synapse Shield] AI Model load failed: {e}")


def reload_ai_model() -> bool:
    """Reloads the 1D-CNN model weights dynamically from disk into memory."""
    global _ai_model, _tokenizer
    try:
        _tokenizer = MultimodalTokenizer(max_mouse_steps=60)
        _ai_model = SynapseHybridModel()
        return True
    except Exception as e:
        print(f"[Synapse Shield] AI Model reload failed: {e}")
        return False


# Sub-movement "stutter": the raw peak count grows with window length (71% of real 20 s windows exceed 18),
# so the verdict also needs a high peak DENSITY (peaks per sample). In replayed real recordings no
# window that trips the count rule exceeds 0.22 (6 s) or 0.15 (20 s); independent-noise jitter bots ~0.33, alternating-speed
# bots 0.43-0.48. 0.22 kept the jitter bots at 100% detection while no real window exceeded it.
STUTTER_MIN_PEAKS = 18
STUTTER_MIN_PEAK_DENSITY = 0.22


# #38a "Yetersiz kanıt" kapısı. Düzlük (A), FFT spektral saflık (H) ve alt-hareket eksikliği (I) kuralları iz
# uzunluğuna bağlıdır: tek bir hedefe yönelik insan hareketi (çan biçimli hız profili, 1 tepe, neredeyse düz yol)
# kısa izde bu üç kuralın tanımına doğal olarak uyar. Gerçek SapiMouse tek hareketlerinde (SDK 30 ms örnekleme)
# bu kurallar 10-20 noktalı izlerin %54-67'sini, 40+ noktalı izlerin %6'sını engelliyordu. Bu yüzden
# SHORT_TRACE_MAX_POINTS'ten kısa izlerde üçünün TOPLAM katkısı SHORT_TRACE_WEAK_RISK_CAP ile sınırlanır:
# tek başına gri bölgede (35-55; PoW açıksa challenge, kapalıysa geçer) kalır, bağımsız bir sinyalle
# (jerk, polinom ivme, eğrilik, sabit zamanlayıcı, Fitts, tamper...) birleşince eşiği aşar ve BLOCK kalır.
# Matematiksel olarak kusursuz doğru (düzlük >= SHORT_TRACE_EXACT_LINE) Demir Kural 2 gereği sınırlanmaz.
# Eşik ölçümle seçildi (p2a/m1_gate*: 15-100000 nokta taraması): bkz. tests/test_short_trace_gate.py.
SHORT_TRACE_MAX_POINTS = 40
SHORT_TRACE_WEAK_RISK_CAP = 45.0
SHORT_TRACE_EXACT_LINE = 0.9999

# v0.12.0: Ultra-kısa izlerde (3-10 nokta, N < 11) türev ve eğrilik istatistikleri dejenere olur:
# 1) İvme varyansı (Kural 4.C): N noktada N-2 ivme değeri oluşur. N=3'te len(a)=1 olduğu için
#    acceleration_var = 0 (serbestlik derecesi 0) çıkar ve tek başına haksız +65 ekler.
# 2) Nöromüsküler Jerk (Kural 4.D): N-3 jerk örneği oluşur. N=3'te jerk örneği 0'dır (avg_jerk=0.0
#    varsayılanına düşer), N=4'te yalnızca 1 örnektir. 8-12 Hz fizyolojik insan titremesini (100 ms periyot,
#    30 ms örneklemede 3-4 nokta) en az iki tam döngüde yakalamak ve ortalama jerk'i anlamlı hesaplamak
#    için en az N >= 11 (8 jerk örneği) gerekir.
# 3) Eğrilik (Kural 4.J): features.py ve curvature.rs içinde durma artefaktlarını filtreleyen gated adımı
#    CURVATURE_MIN_GATED_POINTS = 10 hareketli nokta (N >= 11) şartına bağlıdır. N < 11 iken gated=None
#    kalır; N=4'te tek eğrilik farkından dolayı curvature_rate_var = 0 çıkarak analitik Bézier (0.90) sınıfına girer.
# Bu nedenlerle N < SHORT_TRACE_DERIVATIVE_MIN_POINTS (11) olan ve matematiksel kusursuz doğru (straightness >=
# SHORT_TRACE_EXACT_LINE) olmayan izlerde Kural 4.C, 4.D ve 4.J katkıları #38a weak_trace_risk havuzuna
# yönlendirilir. Böylece tek başlarına BLOCK (+65) üretmek yerine 45.0 tavanında (gri bölge) kalıp PoW challenge
# (details['short_trace_gated']=True) tetiklerler.
SHORT_TRACE_DERIVATIVE_MIN_POINTS = 11


# Hızlı gerçek yazarlar (parmaklar örtüşürken) ortalama up->down aralığını 25 ms altına indirir; ama aralıkları
# geniş dağılır (kayıtlı gerçek yazımda en düşük standart sapma ~47 ms, varyans ~1700 ms²). Otomatik yazıcıların
# aralığı sabit ya da çok dar jitter'lıdır. Bu yüzden "insanüstü" için ortalama düşük VE varyans dar olmalı.
SUPERHUMAN_KEY_MAX_VAR_MS2 = SUPERHUMAN_FLIGHT_MAX_VAR


def _superhuman_key_interval(features: dict[str, Any]) -> bool:
    """Ortalama tuş aralığı insanüstü hızlı ve düzenli mi (0 < aralık < 25 ms, varyans < 1000 ms²)?

    Alt sınır features.py ile aynı: Shift basılıyken ya da tuş örtüşmesinde (rollover) up->down aralığı
    negatif olur; 0 ise aralık ölçülemedi demektir. İkisi de "insanüstü hız" değildir (v0.10.6).
    Geniş varyanslı düşük ortalama, rollover yapan hızlı insan yazımıdır (v0.10.7).
    Kural (5. bölüm), Brave istisnası ve tehdit sınıflandırması aynı tanımı kullanır.
    """
    return (
        0.0 < features.get("key_interval_avg", 100.0) < 25.0
        and features.get("key_interval_var", 0.0) < SUPERHUMAN_KEY_MAX_VAR_MS2
    )


# #6: Chrome, Enter ile örtük form gönderiminde varsayılan düğmeye clientX/Y = 0 olan sentetik bir click üretir.
# Bu click imleç konumu taşımaz; kinematik tık kurallarına (imleç hizası, Fitts) girerse fareyle alanları
# doldurup Enter'a basan gerçek kullanıcı cezalanır. Parola alanında SDK Enter'ı "masked" gönderir; bu yüzden tuş
# adına değil, click'ten en fazla bu kadar önce gelen herhangi bir keydown'a bakılır.
SYNTHETIC_ENTER_CLICK_MAX_MS = 50.0


def _keydown_times(telemetry: Any) -> list[float]:
    keys = telemetry.get("keystrokes", []) if isinstance(telemetry, dict) else []
    out: list[float] = []
    if not isinstance(keys, list):
        return out
    for k in keys[:150]:
        if isinstance(k, dict) and k.get("type", "down") == "down":
            v = k.get("t", k.get("down"))
            if isinstance(v, (int, float)) and math.isfinite(v):
                out.append(float(v))
    return out


def _synthetic_enter_click_ids(telemetry: Any) -> set[int]:
    """Koordinatsız (0, 0), dokunma olmayan ve <= 50 ms önce bir keydown'ı olan click'lerin id()'leri."""
    clicks = telemetry.get("clicks", []) if isinstance(telemetry, dict) else []
    if not isinstance(clicks, list) or not clicks:
        return set()
    candidates: list[tuple[int, float]] = []
    for c in clicks[:100]:
        if not isinstance(c, dict) or c.get("source") == "touch":
            continue
        try:
            if float(c.get("x", -1)) != 0.0 or float(c.get("y", -1)) != 0.0:
                continue
            t_c = float(c.get("t"))
        except (TypeError, ValueError):
            continue
        candidates.append((id(c), t_c))
    if not candidates:
        return set()
    downs = _keydown_times(telemetry)
    if not downs:
        return set()
    return {cid for cid, t_c in candidates if any(0.0 <= t_c - d <= SYNTHETIC_ENTER_CLICK_MAX_MS for d in downs)}


INPUT_EVENT_KINDS = ("autofill", "paste", "ime", "insert")


def _input_event_counts(telemetry: Any) -> dict[str, int]:
    """SDK `input_events: [{t, kind}]` (içeriksiz). Yalnızca GÖZLEM: karara girmez (bkz. analyze_behavior)."""
    ev = telemetry.get("input_events", []) if isinstance(telemetry, dict) else []
    counts = dict.fromkeys(INPUT_EVENT_KINDS, 0)
    if isinstance(ev, list):
        for e in ev[:50]:
            if isinstance(e, dict) and e.get("kind") in counts:
                counts[e["kind"]] += 1
    return counts


def poisson_anomaly_score(k: int, lambda_val: float = 2.0) -> float:
    """
    Poisson dağılımı kümülatif anomali skoru (P(X < k)).
    math.factorial yerine iteratif çarpım kullanarak CPU kilitlenmesini ve OverflowError'ı engeller.
    k >= 30 durumunda kümülatif olasılık matematiksel olarak 1.0 mertebesindedir.
    """
    if k <= 1:
        return 0.0
    if k >= 30:
        return 1.0
    if lambda_val <= 0.0:
        return 0.0

    cumulative_prob = 0.0
    term = math.exp(-lambda_val)
    for i in range(k):
        if i > 0:
            term = term * lambda_val / i
        cumulative_prob += term

    return min(1.0, max(0.0, cumulative_prob))


def analyze_behavior(
    telemetry: dict[str, Any],
    recent_request_count: int = 1,
    is_ip_penalized: bool = False,
    accessibility_mode: bool = False,
    session_history: list[dict[str, Any]] | None = None,
    ip_history: list[dict[str, Any]] | None = None,
) -> tuple[float, str, list[str], dict[str, Any]]:
    features = extract_features(telemetry)
    reasons = []
    total_risk = 0.0

    # #6: Enter ile gönderimin sentetik (0, 0) click'i kinematik tık kurallarına girmez (ceza da, kanıt da değil).
    synthetic_click_ids = _synthetic_enter_click_ids(telemetry)
    features["synthetic_click_count"] = len(synthetic_click_ids)
    kinematic_click_count = max(0, features.get("click_count", 0) - len(synthetic_click_ids))
    # SDK input_events (autofill/paste/ime/insert) yalnızca gözlem alanıdır; karara girmez. Ölçüm (p2a/m6):
    # bayrak istemciden gelir, "autofill/paste varsa 0-2 tuşlu oturumda +50 yerine +40" yumuşatması
    # d_autofill_click botlarının tamamına bayrağı eklemekle PoW'suz ALLOW verir (core.py keyboard-only
    # challenge'ı yalnızca >= 3 tuşta zorlar). Sunucunun doğrulayamadığı, yalnızca insan lehine çalışan bir
    # bayrak karar girdisi olamaz.
    ev = telemetry.get("input_events") if isinstance(telemetry, dict) else None
    if isinstance(ev, list) and ev:
        input_counts = _input_event_counts(telemetry)
        features["input_event_count"] = sum(input_counts.values())
        features["autofill_seen"] = input_counts["autofill"] > 0
        features["paste_seen"] = input_counts["paste"] > 0
        features["insert_seen"] = input_counts["insert"] > 0
    else:
        features["input_event_count"] = 0
        features["autofill_seen"] = False
        features["paste_seen"] = False
        features["insert_seen"] = False

    # 0. Dinamik IP Ceza Durumu
    if is_ip_penalized:
        total_risk += 50.0
        reasons.append("IP address is temporarily penalized due to repeated high-risk bot activity.")

    # 1. Webdriver Tespiti (Hard Block)
    if features["webdriver"]:
        total_risk += 100.0
        reasons.append("Automation tool interface (navigator.webdriver) detected.")

    # 1.5 Anti-Stealth & Prototype Tamper Detection
    browser_data = telemetry.get("browser", {}) if isinstance(telemetry, dict) else {}
    if not isinstance(browser_data, dict):
        browser_data = {}

    is_stealth_automation = (
        features.get("webdriver", False)
        or browser_data.get("is_plugin_array_fake")
        or browser_data.get("has_webdriver_own_prop")
        or features.get("is_mobile_gpu_mismatch", False)
    )
    features["is_stealth_automation"] = bool(is_stealth_automation)

    if browser_data.get("is_plugin_array_fake") or browser_data.get("has_webdriver_own_prop"):
        total_risk += 100.0
        reasons.append("Stealth browser tamper detected: Mocked plugins or webdriver prototype override (100% Bot).")

    is_dual_hook = browser_data.get("is_webgl_hooked") and browser_data.get("is_canvas_hooked")
    has_human_motion = features.get("straightness", 1.0) < 0.99 and features.get("avg_jerk", 0) > 0.00008

    if is_dual_hook:
        if has_human_motion:
            total_risk += 45.0  # Brave gibi gizlilik tarayıcısı kullanan gerçek insan!
            reasons.append("Privacy browser farbling detected with organic human motion.")
        else:
            total_risk += 85.0  # Hem çift kanca var hem de robotik hareket -> BOT!
            reasons.append("Simultaneous WebGL and Canvas prototype hooks detected without human motion.")
    elif browser_data.get("is_webgl_hooked") or browser_data.get("is_canvas_hooked"):
        if has_human_motion:
            total_risk += 34.0
            reasons.append(
                "Browser fingerprinting hook detected, but human motion verified (Risk lowered to avoid PoW)."
            )
        else:
            total_risk += 45.0
            reasons.append("Browser fingerprinting hook detected without human motion (Possible bot).")

    # 2. Ekran Boyutları (Headless)
    if not features["screen_valid"]:
        total_risk += 35.0
        reasons.append("Invalid or headless screen dimensions detected.")

    # 2.5 Tarayıcı Eklenti Kontrolü (Mobil Yanlış Pozitif Korumalı)
    if (
        not features.get("touch_supported", False)
        and features.get("screen_width", 0) >= 1024
        and features.get("plugins_length", 1) == 0
    ):
        total_risk += 50.0
        reasons.append("Missing browser plugins in desktop environment (Possible headless/stealth bot).")

    # 2.9 Sıfır Etkileşim Kontrolü (Zero-Event Detection)
    # Gerçek bir kullanıcının fare, dokunma, tuş, kaydırma veya tıklama olmadan istek üretmesi imkansızdır
    # Kaydırma tek başına bir gönderim niyeti değildir: fare/tıklama/tuş/dokunma olmadan yalnızca
    # scroll olayı gelen istek (form/API gönderimi) sıfır etkileşim sayılır. Erişilebilirlik modunda
    # (ekran okuyucu, anahtar cihazlar) scroll geçerli bir etkileşim olarak kalır.
    deliberate_events = (
        features.get("mouse_points", 0)
        + features.get("click_count", 0)
        + features.get("key_count", 0)
        + features.get("touch_event_count", 0)
    )
    scroll_events = features.get("scroll_count", 0)
    scroll_only = deliberate_events == 0 and scroll_events > 0 and not accessibility_mode
    total_interactive_events = deliberate_events + (0 if scroll_only else scroll_events)
    features["scroll_only_submission"] = scroll_only
    features["total_interactive_events"] = total_interactive_events
    if total_interactive_events == 0:
        if total_risk == 0.0:
            total_risk += 60.0
            reasons.append(
                "Zero user interaction telemetry detected: Request submitted without any mouse, keyboard, touch, or click events (Automated Bot)."
            )
        else:
            reasons.append("Zero user interaction telemetry detected.")
        if scroll_only:
            reasons.append("DESKTOP_SCROLL_ONLY_SUBMISSION: only scroll events were recorded (no mouse, click, key or touch).")

    # 3. Faresiz veya Yetersiz Masaüstü Hareketi (Teleport / Macro Click)
    is_touch = bool(browser_data.get("touch_supported", False))

    # 1. Mobil touch_supported: true Bypass'ını Kapatma (Gerçek Dokunma Kanıtı)
    # Eğer fare hareketi (>=3 nokta) varsa ama hiçbirinde dokunma kanıtı (r > 0, source="touch" veya tap_duration) yoksa,
    # saldırgan masaüstü koordinatlarına sahte touch_supported=True bayrağı eklemiştir!
    has_capacitive_data = (
        features.get("touch_event_count", 0) > 0
        or features.get("tap_count", 0) > 0
        or features.get("avg_touch_radius", 0.0) > 0.0
        or features.get("avg_tap_duration", 0.0) > 0.0
    )
    if is_touch and features.get("mouse_points", 0) >= 3 and not has_capacitive_data:
        # Dokunma kanıtı yoksa bayrak geçersizdir: oturum masaüstü olarak yeniden sınıflanır ve aşağıdaki tam
        # masaüstü kinematik filtrelerinden geçer (asıl tespit orada). Ek ceza YOK: dokunmatik ekranlı dizüstü /
        # Surface'te fare veya touchpad kullanan gerçek kullanıcılar touch_supported=true bildirir; eski +75 bunların
        # %100'ünü engelliyordu, bilinen fare botlarından (Bezier, lineer, sinüs, min-jerk, jitter, replay) hiçbirine
        # karşı bayraksız hâline göre ek TPR sağlamıyordu (sentetik ölçüm, v0.10.8 sonrası).
        reasons.append("Spoofed touch_supported flag on non-capacitive desktop pointer trajectory.")
        is_touch = False  # Tüm masaüstü kinematik filtrelerini zorla çalıştır!
        features["touch_supported"] = False
    elif (
        is_touch
        and features.get("mouse_points", 0) < 3
        and not has_capacitive_data
        and (features["click_count"] > 0 or features["key_count"] > 0)
    ):
        # Fare hareketi olmayan (0-2 nokta) klavye/tık botu sahte touch_supported=True ile aşağıdaki
        # `not is_touch` bloğunu (+50 / +40 / +60) atlıyordu (v0.12.0: < 1024 px ekranlarda da geçerli). Dokunma
        # kanıtı yoksa bayrak geçersizdir: oturum masaüstü olarak yeniden sınıflanır ve normal masaüstü
        # kurallarına girer. Ek ceza YOK: dokunmatik ekranlı dizüstü / Surface ve iPad + donanım klavyesi
        # gerçekten touch_supported=true bildirip dokunma olayı üretmeyebilir; +65 bu meşru kullanıcıların
        # %71-100'ünü engelliyordu (sentetik ölçüm, v0.10.8 sonrası); bu kullanıcılar klavye-only gri alanına
        # (+40, PoW) yönlendirilir.
        reasons.append("Spoofed touch_supported flag without capacitive touch telemetry.")
        is_touch = False
        features["touch_supported"] = False

    if (features["click_count"] > 0 or features["key_count"] > 0) and not is_touch:
        # Fare verisi yok = kinematik kanıt yok, bot kanıtı da değil. Klavye kanıtı varsa (key_count >= 3,
        # 5. bölüm kuralları değerlendirilebilir) klavye-only kullanıcı (ekran okuyucu, anahtar cihaz, Tab ile
        # gezinen) tek başına engellenmez: +40, core.py/main.py'deki mevcut gri bölge PoW aralığına (35-55)
        # düşer. Bu segment için core.py, enable_pow kapalıyken de PoW challenge ister
        # (keyboard_only_challenge, varsayılan açık; main.py gri bölgede her zaman ister), böylece başka bir
        # sinyal üretmeyen jitter'lı otomatik yazıcı düz ALLOW almaz, PoW maliyeti öder. Ek şüpheli sinyaller
        # toplamı bot eşiğine (varsayılan 50, yani +40 üstüne >= +10) taşırsa enable_pow kapalı core.py BLOCK
        # verir; enable_pow açık core.py ve main.py ise 55'in altında yine challenge ister.
        # Klavye kanıtı yoksa (tuşsuz element.click() makrosu ya da 1-2 tuş) +50 korunur.
        if features["mouse_points"] == 0 and features.get("key_count", 0) >= 3:
            total_risk += 40.0
            reasons.append(
                "Interactive events occurred without mouse movement telemetry "
                "(keyboard-only, routed to gray-area challenge) [+40.0]."
            )
        elif features["mouse_points"] == 0:
            total_risk += 50.0
            reasons.append("Interactive events occurred without mouse movement telemetry.")
        elif 1 <= features["mouse_points"] <= 2:
            total_risk += 60.0
            reasons.append(
                f"Instantaneous cursor teleportation: Only {features['mouse_points']} mouse point(s) recorded before interaction (Macro Bot)."
            )

    # 3.5 Mobil & Dokunmatik Biyometrik Doğrulama (Capacitive Touch, Tap Hold & Anti-Emulator v2.0)
    if is_touch:
        screen_w = features.get("screen_width", 1024)
        touch_count = features.get("touch_event_count", 0)
        avg_radius = features.get("avg_touch_radius", 0.0)
        radius_var = features.get("touch_radius_var", 0.0)
        tap_count = features.get("tap_count", 0)
        avg_tap_dur = features.get("avg_tap_duration", 0.0)
        tap_dur_var = features.get("tap_duration_var", 0.0)
        motion_var = features.get("motion_variance", 0.0)

        # A. Sentetik Mobil Emülasyon Tespiti (Küçük ekran + touch_supported var ama maxTouchPoints açıkça 0)
        if "max_touch_points" in browser_data and browser_data["max_touch_points"] == 0 and screen_w < 768:
            total_risk += 60.0
            reasons.append("Synthetic mobile emulation: touch_supported is true on mobile viewport but maxTouchPoints is 0.")

        # B. Mobil GPU / Emülatör Çapraz Doğrulaması (SwiftShader, llvmpipe, masaüstü NVIDIA/AMD/Intel)
        if features.get("is_mobile_gpu_mismatch", False):
            total_risk += 85.0
            reasons.append(
                f"Synthetic mobile emulator detected: Desktop or software WebGL renderer ({browser_data.get('webgl_renderer', 'unknown')}) on mobile touch viewport."
            )

        # C. Sabit Yarıçap (touch_radius_var == 0) Tuzağı & Doğal Biyolojik Parmak Uyumu
        # Gerçek insan parmağı ekrana değdiğinde temas alanı basınca göre mikro düzeyde değişir (touch_radius_var > 0).
        # Not: iOS WebKit / WebView r=0 döndürdüğünde avg_radius == 0.0 olur; kısa kuantize dokunuşlarda (4-5 nokta)
        # organik tap_duration veya cihaz hareket sensörü varsa yanlış pozitif engellenir.
        has_organic_mobile_aux = avg_tap_dur >= 15.0 or motion_var > 1e-5
        if touch_count >= 4 and avg_radius > 0.0 and radius_var < 1e-6 and (touch_count >= 6 or not has_organic_mobile_aux):
            total_risk += 55.0
            reasons.append(
                f"Synthetic touch emulation detected: Zero contact radius variance (radius_var: {radius_var:.8f})."
            )
        elif touch_count >= 2 and avg_radius >= 3.0 and radius_var >= 1e-6:
            total_risk = max(0.0, total_risk - 15.0)
            reasons.append(
                f"Capacitive human touch contact verified (avg_radius: {avg_radius:.1f}px, compliance_var: {radius_var:.3f})."
            )

        # D. Tap Hold Time Biyometrisi (touchend - touchstart basılı tutma süresi)
        if tap_count >= 1 and 0.0 < avg_tap_dur < 8.0:
            total_risk += 55.0
            reasons.append(
                f"Superhuman instantaneous touch tap detected (avg_tap_duration: {avg_tap_dur:.1f}ms < 8ms)."
            )
        elif tap_count >= 3 and tap_dur_var < 0.5:
            total_risk += 50.0
            reasons.append(
                f"Robotic constant-duration touch taps detected (tap_duration_var: {tap_dur_var:.4f})."
            )
        elif tap_count >= 1 and 15.0 <= avg_tap_dur <= 800.0:
            total_risk = max(0.0, total_risk - 10.0)
            reasons.append(
                f"Organic mobile tap hold duration verified (avg_tap_duration: {avg_tap_dur:.1f}ms)."
            )

        # E. Jiroskop / İvmeölçer Fiziksel El Titremesi Doğrulaması
        if motion_var > 1e-4:
            total_risk = max(0.0, total_risk - 10.0)
            reasons.append(
                f"Physical handheld device micro-motion verified (motion_variance: {motion_var:.4f})."
            )

    # 4. Kinematik & Bézier Eğrisi Analizi
    weak_trace_gated = False
    poly_accel_fired = False
    harmonic_tremor_fired = False
    curvature_fired = False
    invariance_fired = False
    if features["mouse_points"] >= 3:
        # Erişilebilirlik modunda matematiksel katılık azaltılır (örn. Trackball kullanıcıları için)
        acc_multiplier = 0.3 if accessibility_mode else 1.0

        # Secret-Keyed Dynamic Threshold Jitter (±%5 deterministik kaydırma, 1.0 üst sınır korumalı)
        straightness_thresh = max(0.985, min(0.998, _get_dynamic_threshold(0.985, "straightness")))
        straightness_swipe_thresh = max(0.995, min(0.999, _get_dynamic_threshold(0.995, "straightness_swipe")))
        avg_jerk_thresh = _get_dynamic_threshold(0.00008, "avg_jerk")
        spectral_purity_thresh = _get_dynamic_threshold(0.65, "spectral_purity")
        curvature_thresh = _get_dynamic_threshold(0.75, "curvature")
        weak_trace_risk = 0.0  # #38a: A + H + I katkısı (kısa izde sınırlanır)

        # A. Doğrusallık (Düz Çizgi Botları & Mobil Swipe)
        # Mobilde kullanıcı ekranı kaydırdığında (mouse_points >= 5 ve total_distance > 50),
        # insan başparmağı cetvelle çizilmiş gibi (straightness > 0.995) hareket edemez.
        is_straight_bot = (
            (not is_touch and features["total_distance"] > 30 and features["straightness"] > straightness_thresh)
            or (is_touch and features.get("mouse_points", 0) >= 5 and features["total_distance"] > 50 and features["straightness"] > straightness_swipe_thresh)
        )
        if is_straight_bot:
            risk_add = 75.0 * acc_multiplier
            total_risk += risk_add
            if features["straightness"] < SHORT_TRACE_EXACT_LINE:
                weak_trace_risk += risk_add
            reasons.append(
                f"Euclidean straight-line trajectory detected (straightness: {features['straightness']:.4f}) [+{risk_add:.1f}]."
            )

        # B. Robotik Hız & İvme Varyansı (Masaüstü ve Mobil Swipe)
        # Mobilde swipe sırasında hız varyansı sıfır olamaz (velocity_var < 1e-5).
        if features["total_distance"] > 30 and features["velocity_var"] < 1e-5:
            risk_add = 65.0 * acc_multiplier
            total_risk += risk_add
            reasons.append(f"Near-zero velocity variance observed in mouse path [+{risk_add:.1f}].")

        # C. Bézier Eğrisi & Polinomal İvme İmzası (Bézier botlarında < 1.5e-5)
        # Masaüstüne özgü (D/F/H/I/J gibi): dokunmatikte ayrı alanlara saniyeler arayla yapılan dokunuşlar
        # (dt ~ 3000 ms) ivme varyansını ~1e-10'a indirir ve gerçek mobil kullanıcıyı +65 ile engellerdi (v0.10.6).
        if features["total_distance"] > 30 and features["acceleration_var"] < 1.5e-5 and not is_touch:
            risk_add = 65.0 * acc_multiplier
            total_risk += risk_add
            poly_accel_fired = True
            if features["mouse_points"] < SHORT_TRACE_DERIVATIVE_MIN_POINTS and features["straightness"] < SHORT_TRACE_EXACT_LINE:
                weak_trace_risk += risk_add
            reasons.append(
                f"Unnatural polynomial acceleration curve detected (acceleration_var: {features['acceleration_var']:.7f}) [+{risk_add:.1f}]."
            )

        # D. Nöromüsküler Jerk Titremesi Eksikliği (Bézier matematiksel pürüzsüzlük tespiti)
        if features["total_distance"] > 50 and features["avg_jerk"] < avg_jerk_thresh and not is_touch:
            risk_add = 65.0 * acc_multiplier
            total_risk += risk_add
            if features["mouse_points"] < SHORT_TRACE_DERIVATIVE_MIN_POINTS and features["straightness"] < SHORT_TRACE_EXACT_LINE:
                weak_trace_risk += risk_add
            reasons.append(
                f"Unnatural mathematical smoothness: Missing physiological 8-12Hz Jerk tremor (avg_jerk: {features['avg_jerk']:.7f}) [+{risk_add:.1f}]."
            )

        # D2. Kısa mesafe sıfır-entropi çizgisi (<= 30px): düzlük, hız ve zamanlama aynı anda kusursuzsa
        # fiziksel olarak imkansızdır. Mesafe tabanlı kurallar bu aralıkta devre dışı kaldığı için ayrı kural.
        if (
            not is_touch
            and features["mouse_points"] >= 4
            and 5.0 < features["total_distance"] <= 30.0
            and features["straightness"] >= 0.99999
            and features["velocity_var"] < 1e-6
            and features["dt_var"] < 0.01
        ):
            risk_add = 60.0 * acc_multiplier
            total_risk += risk_add
            reasons.append(
                f"Zero-entropy micro-trajectory: perfectly straight, constant-speed, fixed-interval short movement "
                f"({features['total_distance']:.1f}px, {features['mouse_points']} points) [+{risk_add:.1f}]."
            )

        # E. Deterministik Zamanlayıcı (dt_var == 0)
        if features["dt_var"] < 0.01 and (
            features["mouse_points"] >= 10
            or (not is_touch and features["mouse_points"] >= 3)
        ):
            if not is_touch and features["mouse_points"] < SHORT_TRACE_DERIVATIVE_MIN_POINTS:
                risk_add = (45.0 if features["mouse_points"] < 10 else 35.0) * acc_multiplier
                total_risk += risk_add
                weak_trace_risk += risk_add
            else:
                total_risk += 35.0
            reasons.append("Deterministic fixed-interval timer observed (zero dt variance).")

        # F. FITTS KANUNU (Hedefe Yaklaşırken Yavaşlamayan Masaüstü Eğri Botları)
        # Mobilde kalıcı bir imleç yoktur; swipe/flick hareketi hedefe nişan alma değil kaydırma eylemidir.
        if kinematic_click_count > 0 and features["total_distance"] > 50 and not is_touch:
            if features["terminal_decel_ratio"] > 0.70:
                risk_add = 45.0
                total_risk += risk_add
                if (
                    features["mouse_points"] < SHORT_TRACE_DERIVATIVE_MIN_POINTS
                    and features["straightness"] < SHORT_TRACE_EXACT_LINE
                ):
                    weak_trace_risk += risk_add
                reasons.append(
                    f"Fitts's Law violation: Lack of terminal deceleration before click ({features['terminal_decel_ratio']:.2f})."
                )

        # G. İnsanüstü Hız
        if features["max_velocity"] > 15.0:
            total_risk += 40.0
            reasons.append(f"Superhuman mouse velocity (max: {features['max_velocity']:.2f} px/ms).")

        # H. Tremor Spektral Saflığı (FFT Spectral Purity & Entropi)
        # Biyolojik insan tremoru stokastik ve geniş bantlıdır; botların sinüs dalgaları tek frekansta sivrilir
        # spectral_entropy yalnızca gerekçe metninde gösterilir, karara GİRMEZ (#8, ölçüm p2a/m5): gerçek
        # SapiMouse tek hareketlerine karşı yalnızca zaten başka kurallarla %100 yakalanan pürüzsüz botları
        # (Bezier, min-jerk) ayırıyor; kısa humanized Bezier'de insan FPR %0,5'te TPR %3,3, sinüs/jitter/lineerde
        # ~%0. Purity gibi nokta sayısına bağlı (FFT örnek indeksine göre, Hz bandı yok), #38'deki tuzağı tekrarlar.
        if features["total_distance"] > 30 and not is_touch:
            purity = features.get("spectral_purity", 0.0)
            entropy = features.get("spectral_entropy", 1.0)
            if purity > spectral_purity_thresh:
                risk_add = 65.0 * acc_multiplier
                total_risk += risk_add
                weak_trace_risk += risk_add
                harmonic_tremor_fired = True
                reasons.append(
                    f"Synthetic harmonic oscillator tremor detected via FFT (spectral_purity: {purity:.3f}, spectral_entropy: {entropy:.3f}) [+{risk_add:.1f}]."
                )

        # I. Alt-Hareket (Sub-movement Decomposition) Dağılımı
        # Hızlı insan hareketleri hedefe varana kadar mikro düzeltme darbeleri (2-4 tepe) üretir
        if not is_touch:
            submoves = features.get("submovement_count", 0)
            if features["total_distance"] > 60 and submoves <= 1:
                risk_add = 55.0 * acc_multiplier
                total_risk += risk_add
                weak_trace_risk += risk_add
                reasons.append(
                    f"Lack of physiological sub-movement decomposition in trajectory (submovement_count: {submoves}, distance: {features['total_distance']:.1f}px) [+{risk_add:.1f}]."
                )
            elif (
                features["total_distance"] > 40
                and submoves > STUTTER_MIN_PEAKS
                and submoves / max(1, features.get("mouse_points", 0)) > STUTTER_MIN_PEAK_DENSITY
            ):
                risk_add = 45.0 * acc_multiplier
                total_risk += risk_add
                reasons.append(
                    f"Superhuman artificial sub-movement stutter detected ({submoves} peaks) [+{risk_add:.1f}]."
                )

        # J. Diferansiyel Eğrilik Analizi (κ(t) - AI & Bézier Bot Avcısı v0.9.2)
        curvature_score = features.get("curvature_score", 0.0)
        if curvature_score >= curvature_thresh and features["total_distance"] > 30 and not is_touch:
            risk_add = 65.0 * acc_multiplier
            total_risk += risk_add
            curvature_fired = True
            if features["mouse_points"] < SHORT_TRACE_DERIVATIVE_MIN_POINTS and features["straightness"] < SHORT_TRACE_EXACT_LINE:
                weak_trace_risk += risk_add
            reasons.append(
                f"Synthetic differential curvature profile detected (curvature_score: {curvature_score:.2f}, rate_var: {features.get('curvature_rate_var', 0.0):.6f}) [+{risk_add:.1f}]."
            )

        # K. #38a Yetersiz kanıt kapısı (bkz. SHORT_TRACE_MAX_POINTS): kısa izde A + H + I tek başına BLOCK üretmez.
        if not is_touch and features["mouse_points"] < SHORT_TRACE_MAX_POINTS:
            if weak_trace_risk > SHORT_TRACE_WEAK_RISK_CAP:
                total_risk -= weak_trace_risk - SHORT_TRACE_WEAK_RISK_CAP
                weak_trace_gated = True
                reasons.append(
                    f"Insufficient trajectory evidence: {features['mouse_points']}-point trace; straightness/FFT/"
                    f"sub-movement/derivative contribution capped at {SHORT_TRACE_WEAK_RISK_CAP:.1f} (gray area)."
                )
            elif (
                features["mouse_points"] < SHORT_TRACE_DERIVATIVE_MIN_POINTS
                and weak_trace_risk >= 35.0
                and 35.0 <= total_risk < 50.0
            ):
                weak_trace_gated = True
                reasons.append(
                    f"Insufficient trajectory evidence: {features['mouse_points']}-point trace; timer/Fitts "
                    f"contribution routed to gray-area challenge."
                )

    # 4.5 Tıklama – İmleç Uzamsal Hizalaması (Click-to-Cursor Spatial Check)
    # Masaüstünde son mousemove koordinatı (x_last, y_last) ile click koordinatı (x_click, y_click) aynı noktadadır (Δd < 20 px).
    # Mobilde ise kullanıcı önce ekranı kaydırıp (swipe) sonra farklı bir noktadaki butona dokunabilir;
    # bu nedenle mobilde tıklamanın kaydedilen herhangi bir touch noktasıyla uzamsal uyumu kontrol edilir.
    clicks = telemetry.get("clicks", []) if isinstance(telemetry, dict) else []
    moves = telemetry.get("mouse_movements", []) if isinstance(telemetry, dict) else []
    if isinstance(clicks, list) and isinstance(moves, list) and clicks and moves:
        try:
            target_click = None
            for c in reversed(clicks):
                if isinstance(c, dict) and "x" in c and "y" in c and id(c) not in synthetic_click_ids:
                    target_click = c
                    break
            if target_click is not None:
                x_click, y_click = float(target_click["x"]), float(target_click["y"])
                if is_touch:
                    best_d2 = math.inf
                    x_last = 0.0
                    y_last = 0.0
                    found = False
                    for m in moves:
                        if isinstance(m, dict) and "x" in m and "y" in m:
                            mx, my = float(m["x"]), float(m["y"])
                            dx = mx - x_click
                            dy = my - y_click
                            d2 = dx * dx + dy * dy
                            if not math.isfinite(d2):
                                d = math.hypot(dx, dy)
                                cur_best = math.hypot(x_last - x_click, y_last - y_click) if found else math.inf
                                if not found or d < cur_best:
                                    best_d2 = math.inf
                                    x_last, y_last = mx, my
                                    found = True
                            elif d2 < best_d2:
                                best_d2 = d2
                                x_last, y_last = mx, my
                                found = True
                    if found:
                        delta_d = math.hypot(x_last - x_click, y_last - y_click)
                        if delta_d > 50.0:
                            total_risk += 65.0
                            reasons.append(
                                f"Click-to-cursor spatial misalignment: Click location ({x_click:.1f}, {y_click:.1f}) is {delta_d:.1f}px away from last pointer position ({x_last:.1f}, {y_last:.1f}) (Trajectory Replay Bot)."
                            )
                else:
                    last_move = None
                    for m in reversed(moves):
                        if isinstance(m, dict) and "x" in m and "y" in m:
                            last_move = m
                            break
                    if last_move is not None:
                        x_last, y_last = float(last_move["x"]), float(last_move["y"])
                        delta_d = math.hypot(x_last - x_click, y_last - y_click)
                        if delta_d > 50.0:
                            total_risk += 65.0
                            reasons.append(
                                f"Click-to-cursor spatial misalignment: Click location ({x_click:.1f}, {y_click:.1f}) is {delta_d:.1f}px away from last pointer position ({x_last:.1f}, {y_last:.1f}) (Trajectory Replay Bot)."
                            )
        except (ValueError, TypeError, KeyError):
            pass

    # 5. Klavye Dinamikleri (Dwell, Flight Time & Digraph Entropy v0.9.2)
    if features.get("key_count", 0) >= 3:
        # #5: mobil IME muafiyetinin dokunma kanıtı/ekran koşulu ve istemci digraph bayrağının skoru düşürememesi
        # artık features.py / keystrokes.rs içinde (kalıcı parite); burada telafi gerekmez.
        ks_score = features.get("keystroke_score", 0.0)
        features["keystroke_score_effective"] = ks_score
        if ks_score >= 0.70:
            total_risk += 60.0
            reasons.append(
                f"Abnormal keystroke biometrics detected (keystroke_score: {ks_score:.2f}, dwell_var: {features.get('dwell_time_var', 0.0):.1f}, entropy: {features.get('digraph_entropy', 0.5):.2f})."
            )
        elif features.get("key_interval_var", 50.0) < 2.0:
            total_risk += 75.0
            reasons.append("Robotic constant-interval keystroke timing detected.")

        if _superhuman_key_interval(features):
            total_risk += 50.0
            reasons.append(f"Superhuman input frequency (avg typing interval: {features['key_interval_avg']:.1f} ms).")

    # 6. Poisson Frekans Analizi & Akıllı Biyometrik Füzyon
    freq_anomaly = poisson_anomaly_score(recent_request_count, lambda_val=2.0)
    if freq_anomaly >= 0.95:
        if is_touch:
            is_human_telemetry = (
                (features.get("mouse_points", 0) > 0 or features.get("click_count", 0) > 0)
                and (features.get("avg_touch_radius", 0.0) > 0.0 or features.get("touch_supported", False))
            )
        else:
            is_human_telemetry = (
                features["mouse_points"] > 5
                and features["straightness"] < 0.96
                and features["avg_jerk"] > 0.00010
                and features["acceleration_var"] > 2e-5
            )
        if is_human_telemetry:
            total_risk += 25.0 * freq_anomaly
            reasons.append(
                f"High request frequency ({recent_request_count} req/10s), but organic human kinematics verified."
            )
        else:
            total_risk += 60.0 * freq_anomaly
            reasons.append(
                f"Poisson request frequency anomaly (rate: {recent_request_count} req/10s, risk confidence: {freq_anomaly * 100:.1f}%)."
            )

    # 6.5 Oturum Düzeyinde Kinetik Değişmezlik (Session Behavioral Invariance)
    # Aynı oturumdan gelen ardışık isteklerde kinetik parametrelerin robotik sabitliği
    # Gerçek bir yörünge içermeyen kayıtlar (tekil dokunuş/tıklama: total_distance == 0) varsayılan
    # yer tutucu değerler taşır; bunların "aynılığı" botu değil, kullanıcının tekrar dokunduğunu gösterir.
    # #39-C: mevcut istek de karşılaştırmaya girer (core.py/main.py ile aynı kayıt koşulu: >= 3 nokta, mesafe > 0),
    # böylece şablon 4. değil 3. istekte yakalanır. Geçmiş kaydı karardan sonra yazıldığı için mevcut istek
    # session_history içinde yoktur.
    if session_history:
        session_history = [h for h in session_history if "total_distance" not in h or float(h["total_distance"] or 0.0) > 0.0]
    inv_items = list(session_history or [])
    if features.get("mouse_points", 0) >= 3 and features.get("total_distance", 0.0) > 0:
        inv_items.append(
            {
                "avg_jerk": features.get("avg_jerk", 0.0),
                "straightness": features.get("straightness", 1.0),
                "total_distance": features.get("total_distance", 0.0),
            }
        )
    # Pencereler: (1) eski davranış, saklı geçmişin tamamı (>= 3); (2) son 2 saklı + mevcut istek. Her kural en
    # fazla bir kez tetiklenir; (2) tetiği 4. istekten 3. isteğe indirir, (1) korunduğu için hiçbir eski tetik kaybolmaz.
    # #3G: yalnızca geçmişten oluşan pencere (1) mevcut isteğin eşleşmesini gerektirmez; bu yüzden yalnızca ALLOW
    # kayıtlarını ("ok" yoksa eski kayıt = ALLOW) kullanır. Aynı CGNAT IP + yaygın UA'dan gelen bloklanmış bot
    # istekleri kurbanın geçmişini zehirleyip temiz isteğini bloklatamaz. (2) ve şekil kontrolü mevcut isteği
    # içerdiğinden tüm kayıtları kullanır (zehirleme için kurbanın kendi izi saldırganınkiyle eşleşmeli).
    allowed_history = [h for h in (session_history or []) if h.get("ok", True)]
    inv_windows = []
    if len(allowed_history) >= 3:
        inv_windows.append(allowed_history)
    if session_history and len(inv_items) > len(session_history) and len(inv_items) >= 3:
        inv_windows.append(inv_items[-3:])
    inv_fired: set[str] = set()
    for win in inv_windows:
        s_jerks = [float(h.get("avg_jerk", 0.0)) for h in win if "avg_jerk" in h]
        s_straightness = [float(h.get("straightness", 0.0)) for h in win if "straightness" in h]

        # Jerk varyansı: bot her istekte aynı sabit tremor genliğini yolluyorsa
        if "jerk" not in inv_fired and len(s_jerks) >= 3 and all(j > 0 for j in s_jerks):
            mean_j = sum(s_jerks) / len(s_jerks)
            jerk_var = sum((x - mean_j) ** 2 for x in s_jerks) / len(s_jerks)
            if jerk_var < 1e-12:
                inv_fired.add("jerk")
                invariance_fired = True
                total_risk += 60.0
                reasons.append(
                    "Session Behavioral Invariance: Identical neuromuscular jerk tremor repeated across session requests (deterministic bot template)."
                )

        # Straightness varyansı: bot her istekte tıpatıp aynı düzlüğü üretiyorsa
        if "straight" not in inv_fired and len(s_straightness) >= 3:
            mean_s = sum(s_straightness) / len(s_straightness)
            st_var = sum((x - mean_s) ** 2 for x in s_straightness) / len(s_straightness)
            if st_var < 1e-8:
                inv_fired.add("straight")
                invariance_fired = True
                total_risk += 50.0
                reasons.append(
                    "Session Behavioral Invariance: Zero straightness variance across consecutive session requests."
                )

        # Çok Boyutlu Bulanık Benzerlik (Fuzzy Kinematic Similarity)
        # δ = (|J1 - J2| / max(J1, 10^-6)) + |S1 - S2| + (|D1 - D2| / max(D1, 1.0))
        # Eğer aynı oturumdaki ardışık 3 istekte δ < 0.015 (%98.5 benzerlik) ise template replay + jitter
        triplets = []
        for h in win:
            if "avg_jerk" in h or "straightness" in h or "total_distance" in h:
                j = float(h.get("avg_jerk", 0.0))
                s = float(h.get("straightness", 0.0))
                d = float(h.get("total_distance", 0.0))
                triplets.append((j, s, d))

        if "fuzzy" not in inv_fired and len(triplets) >= 3:
            def calc_delta(t1, t2):
                j1, s1, d1 = t1
                j2, s2, d2 = t2
                return (
                    abs(j1 - j2) / max(j1, 1e-6)
                    + abs(s1 - s2)
                    + abs(d1 - d2) / max(d1, 1.0)
                )

            t_last3 = triplets[-3:]
            delta1 = calc_delta(t_last3[0], t_last3[1])
            delta2 = calc_delta(t_last3[1], t_last3[2])
            if delta1 < 0.015 and delta2 < 0.015:
                inv_fired.add("fuzzy")
                invariance_fired = True
                total_risk += 70.0
                reasons.append(
                    f"Session Behavioral Invariance: High fuzzy kinematic similarity detected across session requests (delta1: {delta1:.4f}, delta2: {delta2:.4f} < 0.015, template replay with jitter)."
                )

    # #39-C Ölçekten bağımsız şekil değişmezliği: ham jerk/mesafe δ'sı 1 px gürültü, ölçek ya da zaman bükmeyle
    # aşılıyordu (p2bc/inv_meas.py: jitter/ölçek/bükme replay TPR %0-2,7). Normalize şekil SimHash'i (bkz.
    # trajectory_shape_hash) son 3 öğede (mevcut dahil) art arda Hamming <= SHAPE_INVARIANCE_MAX_HAMMING ise
    # şablon replay'idir. Hem IP+UA oturum geçmişine hem IP-only geçmişe (UA döndürme) uygulanır.
    # Dokunmatik izler ölçülmedi (kaydırma jestleri doğal olarak benzer şekilde): yalnızca işaretçi izleri.
    shape_hash = None if is_touch else trajectory_shape_hash(telemetry)
    if shape_hash is not None:
        c = int(shape_hash, 16)
        for hist, scope in ((session_history, "session"), (ip_history, "IP")):
            if not hist:
                continue
            sh_last = None
            sh_prev = None
            for h in reversed(hist):
                if isinstance(h, dict):
                    sh_val = h.get("sh")
                    if isinstance(sh_val, str):
                        if sh_last is None:
                            sh_last = sh_val
                        else:
                            sh_prev = sh_val
                            break
            if sh_prev is None:
                continue
            try:
                a, b = int(sh_prev, 16), int(sh_last, 16)
            except ValueError:
                continue
            h1, h2 = (a ^ b).bit_count(), (b ^ c).bit_count()
            if h1 <= SHAPE_INVARIANCE_MAX_HAMMING and h2 <= SHAPE_INVARIANCE_MAX_HAMMING:
                invariance_fired = True
                total_risk += 70.0
                reasons.append(
                    f"Session Behavioral Invariance: Same normalized trajectory shape repeated across {scope} requests "
                    f"(Hamming {h1}, {h2} <= {SHAPE_INVARIANCE_MAX_HAMMING}; scaled/translated/jittered template replay)."
                )
                break

    heuristic_score = min(100.0, max(0.0, total_risk))

    # 7. Yapay Zeka (1D-CNN) Puanlaması (Mobile Single-Tap / Short-Swipe Gated)
    # 60 adımlık masaüstü 1D-CNN modeli <12 noktalı kısa mobil dokunuşlarda (Single Tap)
    # sıfır dolgusu (zero-padding) nedeniyle yanlış pozitif üretmemesi için yalnızca yeterli yörünge olduğunda çalışır.
    ai_score = 0.0
    ai_raw_score = None
    if _ai_model and _tokenizer and (not is_touch or features.get("mouse_points", 0) >= 12):
        try:
            fused = _tokenizer.fuse(telemetry)
            # Tek ileri geçiş (#Görev 3): ham olasılık her modda bir kez hesaplanır; karara giren ai_score
            # models.SynapseHybridModel.predict ile aynı sözleşmeden türetilir (enforce -> ham, shadow -> 0).
            ai_raw_prob = _ai_model.predict_raw(fused["mouse_tensor"], fused["static_vector"])
            ai_raw_score = ai_raw_prob * 100.0
            ai_prob = ai_raw_prob if getattr(_ai_model, "cnn_mode", "enforce") == "enforce" else 0.0
            ai_score = ai_prob * 100.0
        except Exception as e:
            ai_score = 0.0
            reasons.append(f"AI Model Error: {e!s}")

    # 8. Max Gating (Karar Birleştirme)
    final_bot_score = max(heuristic_score, ai_score)

    # Brave Farbling Override: Sadece ve sadece başka kritik anomali yoksa skoru düşür
    is_brave_like = is_dual_hook or browser_data.get("is_webgl_hooked") or browser_data.get("is_canvas_hooked")
    if is_brave_like and has_human_motion:
        typing_speed_anomaly = features.get("key_count", 0) >= 3 and (
            features.get("key_interval_var", 50.0) < 2.0 or _superhuman_key_interval(features)
        )
        fitts_violation = (
            not is_touch
            and kinematic_click_count > 0
            and features.get("total_distance", 0) > 50
            and features.get("terminal_decel_ratio", 0.0) > 0.70
        )
        has_critical_bot_anomaly = (
            is_stealth_automation
            or (not features.get("screen_valid", True))
            or typing_speed_anomaly
            or fitts_violation
            or (recent_request_count > 5 and freq_anomaly >= 0.95)
            or (features.get("max_velocity", 0.0) > 15.0)
            or (ai_score >= 50.0)  # 1D-CNN AI bot kararı Brave ile bypass edilemez
            or (heuristic_score >= 70.0)  # Yüksek bot anomalisi Brave ile bypass edilemez
            or (features.get("dt_var", 1.0) < 0.01 and features.get("mouse_points", 0) >= 10)
            or invariance_fired
            or (not weak_trace_gated and harmonic_tremor_fired)
            or poly_accel_fired
            or curvature_fired
        )
        if not has_critical_bot_anomaly:
            final_bot_score = min(final_bot_score, 34.0)
            reasons.append(
                "AI and heuristic scores capped at 34.0 due to verified organic human motion with privacy farbling."
            )

    classification = "Bot" if final_bot_score >= 50.0 else "Human"

    if final_bot_score >= 50.0:
        if ai_score >= 50.0:
            reasons.append(f"1D-CNN AI Engine Confidence: {ai_score:.1f}% Bot.")
    else:
        if final_bot_score < 10.0:
            reasons.append("Natural behavioral telemetry flags verified by AI & Heuristics.")

    # 9. Tehdit Atıf Hiyerarşisi (Threat Attribution Hierarchy)
    threat_type = classify_threat(
        features=features,
        telemetry=telemetry,
        recent_request_count=recent_request_count,
        freq_anomaly=freq_anomaly,
        ai_score=ai_score,
        classification=classification,
        reasons=reasons,
        has_session_invariance=invariance_fired,
    )

    details = {
        "features": features,
        "recent_request_count": recent_request_count,
        "poisson_anomaly_score": freq_anomaly,
        "heuristic_score": heuristic_score,
        "ai_score": ai_score,
        "ai_raw_score": ai_raw_score,
        "threat_type": threat_type,
        "is_ip_penalized": is_ip_penalized,
        "accessibility_mode": accessibility_mode,
        "session_history_count": len(session_history) if session_history else 0,
        # #39-C: core.py/main.py bunu oturum ve IP-only geçmişine yazar (ham iz değil, 64 bit şekil SimHash'i).
        "shape_hash": shape_hash,
        # #38a kısa iz kapısı skoru gerçekten düşürdü: core.py enable_pow kapalıyken de gri bölgede challenge ister.
        "short_trace_gated": weak_trace_gated,
    }

    return final_bot_score, classification, reasons, details


def classify_threat(
    features: dict[str, Any],
    telemetry: dict[str, Any],
    recent_request_count: int,
    freq_anomaly: float,
    ai_score: float,
    classification: str,
    reasons: list[str] | None = None,
    has_session_invariance: bool | None = None,
) -> str:
    """
    Deterministik Tehdit Atıf Hiyerarşisi:
    REPLAY_ATTACK > STEALTH_AUTOMATION > MINIMUM_JERK_BOT > LINEAR_MACRO > POISSON_FLOOD > ROBOTIC_KEYSTROKE > UNKNOWN_ANOMALY / CLEAN_HUMAN
    """
    if classification == "Human":
        return "CLEAN_HUMAN"

    if has_session_invariance or (
        has_session_invariance is None and reasons and any("Session Behavioral Invariance" in r for r in reasons)
    ):
        return "SESSION_INVARIANCE_BOT"

    browser_data = telemetry.get("browser", {}) if isinstance(telemetry, dict) else {}
    if not isinstance(browser_data, dict):
        browser_data = {}

    # 1. STEALTH_AUTOMATION (Tarayıcı Seviyesi / Stealth Botlar / Sentetik Mobil Emülatör)
    is_stealth = (
        features.get("webdriver", False)
        or browser_data.get("is_plugin_array_fake", False)
        or browser_data.get("has_webdriver_own_prop", False)
        or browser_data.get("is_webgl_hooked", False)
        or browser_data.get("is_canvas_hooked", False)
        or features.get("is_mobile_gpu_mismatch", False)
        or (not features.get("screen_valid", True))
        or (
            not features.get("touch_supported", False)
            and features.get("screen_width", 0) >= 1024
            and features.get("plugins_length", 1) == 0
        )
    )
    if is_stealth:
        return "STEALTH_AUTOMATION"

    # Secret-Keyed Dynamic Thresholds
    straightness_thresh = max(0.985, min(0.998, _get_dynamic_threshold(0.985, "straightness")))
    avg_jerk_thresh = _get_dynamic_threshold(0.00008, "avg_jerk")
    spectral_purity_thresh = _get_dynamic_threshold(0.65, "spectral_purity")

    # 2. MINIMUM_JERK_BOT (Sentetik Biyolojik Eğri / Flash & Hogan / Bézier İvme / Fitts İhlali / Spektral Sinüs)
    if (
        features.get("mouse_points", 0) >= 3
        and features.get("total_distance", 0) > 30
        and not features.get("touch_supported", False)
    ):
        is_min_jerk = (
            features.get("straightness", 0.0) <= straightness_thresh
            and (
                features.get("avg_jerk", 1.0) < avg_jerk_thresh
                or features.get("acceleration_var", 1.0) < 1.5e-5
                or (features.get("click_count", 0) > 0 and features.get("terminal_decel_ratio", 0.0) > 0.70)
                or (features.get("mouse_points", 0) >= 10 and features.get("dt_var", 1.0) < 0.01)
                or (features.get("total_distance", 0) > 60 and features.get("submovement_count", 0) <= 1)
            )
        ) or (features.get("spectral_purity", 0.0) > spectral_purity_thresh)
        if is_min_jerk:
            return "MINIMUM_JERK_BOT"

    # 3. LINEAR_MACRO (Doğrusal Hareket / Sıfır Hız Varyansı / Teleport Fare & Mobil Swipe)
    is_linear = (
        features.get("mouse_points", 0) >= 3
        and features.get("total_distance", 0) > 30
        and (features.get("straightness", 0.0) > straightness_thresh or features.get("velocity_var", 1.0) < 1e-5)
    ) or (
        (features.get("click_count", 0) > 0 or features.get("key_count", 0) > 0)
        and features.get("mouse_points", 0) <= 2
        and not features.get("touch_supported", False)
    )
    if is_linear:
        return "LINEAR_MACRO"

    # 4. POISSON_FLOOD (Hacimsel Anomali / DoS)
    if recent_request_count > 5 and freq_anomaly >= 0.95:
        return "POISSON_FLOOD"

    # 5. ROBOTIC_KEYSTROKE (Mekanik Klavye Girişi)
    if features.get("key_count", 0) > 3:
        if features.get("key_interval_var", 100.0) < 4.0 or _superhuman_key_interval(features):
            return "ROBOTIC_KEYSTROKE"

    # 6. Genel AI veya Kural Anomalisi
    return "UNKNOWN_ANOMALY"
