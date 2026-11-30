"""
Synapse Shield - Kinematic Feature Extractor v0.10.0 (Native Rust Core Accelerated & Mobile SDK v2.0)
"""

from collections import defaultdict, deque
import logging
import math
import re
from typing import Any

import numpy as np

from ._native import NATIVE_ERRORS, record_native_fallback

logger = logging.getLogger(__name__)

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


# Browser numeric/boolean fields: one strict parser shared with lib.rs (parse_browser_f64/i64/bool).
# int/float -> value; strict decimal string ("1920", "-1.5e3", no whitespace/underscores, <= 64 chars) -> value;
# bool, None, non-finite, other types -> invalid (caller's default). Integers are truncated toward zero and must
# fit in i64.
_NUM_STR_RE = re.compile(r"[+-]?(?:[0-9]+\.?[0-9]*|\.[0-9]+)(?:[eE][+-]?[0-9]+)?")


def _parse_browser_f64(v: Any) -> float | None:
    if isinstance(v, bool):
        return None
    if isinstance(v, (int, float)):
        try:
            f = float(v)
        except OverflowError:
            return None
    elif isinstance(v, str):
        if len(v) > 64 or not _NUM_STR_RE.fullmatch(v):
            return None
        f = float(v)
    else:
        return None
    return f if math.isfinite(f) else None


def _parse_browser_i64(v: Any) -> int | None:
    if isinstance(v, int) and not isinstance(v, bool):
        return v if -(2**63) <= v < 2**63 else None
    f = _parse_browser_f64(v)
    if f is None or not (-9.2e18 < f < 9.2e18):
        return None
    return int(f)


def _parse_browser_bool(v: Any) -> bool:
    if isinstance(v, bool):
        return v
    if isinstance(v, str):
        return v.lower() in ("true", "1")
    f = _parse_browser_f64(v)
    return f is not None and f != 0.0


def _as_finite_number(v: Any) -> float | None:
    """Coerce int/float/bool to finite float (matches PyO3 extract::<f64>() + is_finite); else None."""
    if isinstance(v, (int, float)):
        try:
            f = float(v)
        except OverflowError:
            return None
        return f if math.isfinite(f) else None
    return None


def _safe_var(values: list[float], mean: float) -> float:
    if not values:
        return 0.0
    try:
        var = sum((x - mean) ** 2 for x in values) / len(values)
        return var if math.isfinite(var) else 0.0
    except OverflowError:
        return 0.0


def is_rust_accelerated() -> bool:
    """Returns True if the native Rust core extension is loaded and active."""
    return HAS_RUST_CORE


def evaluate_curvature_zerocopy(x: Any, y: Any, t: Any) -> dict[str, float]:
    """Zero-copy evaluation of differential curvature directly from NumPy or contiguous buffers via Rust SIMD."""
    if HAS_RUST_CORE and synapse_core_rs is not None:
        try:
            return synapse_core_rs.evaluate_curvature_zerocopy_rs(x, y, t)
        except NATIVE_ERRORS as e:
            record_native_fallback("evaluate_curvature")
            logger.warning("[Synapse Shield] Zero-copy curvature SIMD failed (%s), falling back to Python", e)

    # NumPy fallback
    try:
        return _curvature_metrics(x, y, t)
    except Exception:
        return {"curvature_score": 0.0, "mean_curvature": 0.0, "curvature_var": 0.0, "curvature_rate_var": 0.0}


# Fast real typists with key rollover average <25 ms up->down but spread widely (var >> 1000 ms^2); auto-typers do not.
SUPERHUMAN_FLIGHT_MAX_VAR = 1000.0

# Minimum step (px) on both sides of a point for its curvature to count toward the "chaotic" checks (v0.10.6).
# kappa = |v x a| / |v|^3 explodes as the cursor slows to a stop, and 1-px quantisation makes direction
# meaningless there. Chosen by sweeping the threshold: 5 px removes almost all human stop artefacts
# while Bezier/linear/minimum-jerk bot detection is unaffected.
CURVATURE_MIN_STEP_PX = 5.0
# Fewer moving points than this: the gated statistics are not used.
CURVATURE_MIN_GATED_POINTS = 10


def _kappa_moments(kappa: np.ndarray, dts: np.ndarray) -> tuple[float, float, float, float]:
    """(mean, var, var of dkappa/dt, fraction of kappa > 0.1); dts[i-1] is the time between kappa[i-1] and kappa[i]."""
    mean_k = float(np.mean(kappa))
    var_k = float(np.var(kappa))
    if len(kappa) > 1:
        d_k = np.diff(kappa) / np.maximum(dts[: len(kappa) - 1], 0.1)
        var_dk = float(np.var(d_k))
    else:
        var_dk = 0.0
    return mean_k, var_k, var_dk, float(np.mean(kappa > 0.1))


def _gated_dts(dt_a: np.ndarray, keep: np.ndarray) -> np.ndarray:
    """Time between consecutive kept kappa points: the sum of the dt_a steps between them (dt_a[i] separates
    kappa[i-1] and kappa[i]). With every point kept this is exactly dt_a[1:], the all-points spacing.
    Sequential summation keeps parity with the Rust loop."""
    out = []
    gap = 0.0
    seen = False
    for i in range(len(keep)):
        if i > 0:
            gap += float(dt_a[i])
        if keep[i]:
            if seen:
                out.append(gap)
            gap = 0.0
            seen = True
    return np.array(out, dtype=np.float64)


def _curvature_metrics(x: Any, y: Any, t: Any) -> dict[str, float]:
    """Differential curvature naturalness; mirrors crates/synapse_core_rs/src/curvature.rs exactly."""
    defaults = {"curvature_score": 0.0, "mean_curvature": 0.0, "curvature_var": 0.0, "curvature_rate_var": 0.0}
    try:
        x_arr = np.asarray(x, dtype=np.float64)
        y_arr = np.asarray(y, dtype=np.float64)
        t_arr = np.asarray(t, dtype=np.float64)
        n = min(len(x_arr), len(y_arr), len(t_arr))
        if n < 4:
            return defaults
        x_arr, y_arr, t_arr = x_arr[:n], y_arr[:n], t_arr[:n]
        if not (np.all(np.isfinite(x_arr)) and np.all(np.isfinite(y_arr)) and np.all(np.isfinite(t_arr))):
            return defaults

        dt = np.maximum(np.diff(t_arr), 0.1)
        dx, dy = np.diff(x_arr), np.diff(y_arr)
        vx = dx / dt
        vy = dy / dt

        dt_a = (dt[1:] + dt[:-1]) * 0.5
        ax = np.diff(vx) / dt_a
        ay = np.diff(vy) / dt_a

        vx_s = vx[1:]
        vy_s = vy[1:]
        num = np.abs(vx_s * ay - vy_s * ax)
        v_sq = vx_s**2 + vy_s**2 + 1e-6
        kappa = num / (v_sq * np.sqrt(v_sq))

        candidates = [_kappa_moments(kappa, dt_a[1:])]
        mean_k, var_k, var_dk, _ = candidates[0]

        # Moments over "moving" points only: both neighbouring steps >= CURVATURE_MIN_STEP_PX.
        step = np.hypot(dx, dy)
        keep = (step[:-1] >= CURVATURE_MIN_STEP_PX) & (step[1:] >= CURVATURE_MIN_STEP_PX)
        gated = None
        if int(keep.sum()) >= CURVATURE_MIN_GATED_POINTS:
            gated = _kappa_moments(kappa[keep], _gated_dts(dt_a, keep))
            candidates.append(gated)

        if any(m < 1e-6 and v < 1e-7 for m, v, _, _ in candidates):
            score = 0.95  # straight line bot
        elif any(dv < 1e-8 and v < 1e-4 for _, v, dv, _ in candidates):
            score = 0.90  # analytic Bezier / polynomial / minimum-jerk curve
        elif gated is not None and (gated[2] > 5.0 or gated[1] > 10.0):
            score = 0.85  # chaotic curvature while actually moving
        elif gated is not None and gated[3] > 0.5 and gated[2] > 2.0:
            score = 0.75
        else:
            score = 0.10

        return {
            "curvature_score": score if math.isfinite(score) else 0.0,
            "mean_curvature": mean_k if math.isfinite(mean_k) else 0.0,
            "curvature_var": var_k if math.isfinite(var_k) else 0.0,
            "curvature_rate_var": var_dk if math.isfinite(var_dk) else 0.0,
        }
    except Exception:
        return defaults


def extract_features(telemetry: dict[str, Any], force_python: bool = False) -> dict[str, Any]:
    # 0. High-Performance Native Rust Core (v0.8.0+)
    if HAS_RUST_CORE and not force_python and isinstance(telemetry, dict) and synapse_core_rs is not None:
        try:
            return synapse_core_rs.extract_features_rs(telemetry)
        except NATIVE_ERRORS as e:
            record_native_fallback("extract_features")
            logger.warning("[Synapse Shield] Native Rust feature extraction failed (%s), falling back to Python", e)

    features = {
        "mouse_points": 0,
        "total_distance": 0.0,
        "straightness": 1.0,
        "avg_velocity": 0.0,
        "max_velocity": 0.0,
        "velocity_var": 0.0,
        "avg_acceleration": 0.0,
        "acceleration_var": 0.0,
        "avg_jerk": 0.0,
        "dt_var": 0.0,
        "click_count": 0,
        "key_count": 0,
        "key_interval_avg": 0.0,
        "key_interval_var": 0.0,
        "webdriver": False,
        "screen_valid": False,
        "scroll_count": 0,
        "terminal_decel_ratio": 1.0,
        "plugins_length": 1,
        "touch_supported": False,
        "max_touch_points": 0,
        "avg_touch_radius": 0.0,
        "touch_radius_var": 0.0,
        "avg_touch_force": 0.0,
        "touch_event_count": 0,
        "screen_width": 0.0,
        "spectral_purity": 0.0,
        "spectral_entropy": 1.0,
        "submovement_count": 0,
        "curvature_score": 0.0,
        "mean_curvature": 0.0,
        "curvature_var": 0.0,
        "curvature_rate_var": 0.0,
        "avg_dwell_time": 0.0,
        "dwell_time_var": 0.0,
        "avg_flight_time": 0.0,
        "flight_time_var": 0.0,
        "digraph_entropy": 0.5,
        "keystroke_score": 0.0,
        "tap_count": 0,
        "avg_tap_duration": 0.0,
        "tap_duration_var": 0.0,
        "device_pixel_ratio": 1.0,
        "motion_variance": 0.0,
        "is_mobile_gpu_mismatch": False,
    }

    if not isinstance(telemetry, dict):
        return features

    # 1. Tarayıcı, Ekran ve Mobil Donanım Telemetrisi
    # Rule (1): a missing, null or non-object 'browser' is the same as an empty browser object: screen invalid
    browser = telemetry.get("browser")
    if not isinstance(browser, dict):
        browser = {}

    features["webdriver"] = _parse_browser_bool(browser.get("webdriver", False))
    screen_width = _parse_browser_f64(browser.get("screen_width"))
    screen_height = _parse_browser_f64(browser.get("screen_height"))
    screen_width = 0.0 if screen_width is None else screen_width
    screen_height = 0.0 if screen_height is None else screen_height
    features["screen_width"] = screen_width
    features["screen_valid"] = screen_width > 0.0 and screen_height > 0.0

    features["touch_supported"] = _parse_browser_bool(browser.get("touch_supported", False))
    mtp = _parse_browser_i64(browser.get("max_touch_points"))
    features["max_touch_points"] = 0 if mtp is None else mtp
    plugins = _parse_browser_i64(browser.get("plugins_length"))
    features["plugins_length"] = 1 if plugins is None else plugins

    dpr = _parse_browser_f64(browser.get("device_pixel_ratio"))
    if dpr is not None and dpr > 0.0:
        features["device_pixel_ratio"] = dpr

    mv = _parse_browser_f64(browser.get("motion_variance"))
    if mv is not None and mv >= 0.0:
        features["motion_variance"] = mv

    webgl_renderer = str(browser.get("webgl_renderer", "")).lower()
    if (
        features["touch_supported"]
        and 0.0 < features["screen_width"] < 768.0
        and webgl_renderer
    ):
        desktop_or_emulator_gpus = (
            "swiftshader",
            "llvmpipe",
            "softpipe",
            "virtualbox",
            "vmware",
            "nvidia",
            "geforce",
            "radeon",
            "uhd graphics",
            "iris(tm)",
            "microsoft basic render",
        )
        if any(sig in webgl_renderer for sig in desktop_or_emulator_gpus):
            features["is_mobile_gpu_mismatch"] = True

    # 2. Sayaçlar ve Dokunma (Tap Hold Time) Biyometrisi
    scrolls = telemetry.get("scrolls", [])
    valid_scrolls = 0
    if isinstance(scrolls, list):
        for s in scrolls:
            if isinstance(s, dict):
                valid = True
                for k, v in s.items():
                    if isinstance(v, (int, float)):
                        fv = _as_finite_number(v)
                        if fv is None:
                            if isinstance(v, float):
                                valid = False
                                break
                        elif k in ("x", "y") and abs(fv) > 1e7:
                            valid = False
                            break
                if valid:
                    valid_scrolls += 1
            elif isinstance(s, (int, float)):
                fv = _as_finite_number(s)
                if (fv is not None and abs(fv) <= 1e7) or (fv is None and not isinstance(s, float)):
                    valid_scrolls += 1
            else:
                valid_scrolls += 1
    features["scroll_count"] = valid_scrolls

    clicks = telemetry.get("clicks", [])
    tap_durations: list[float] = []
    touch_click_count = 0
    valid_click_count = 0
    if isinstance(clicks, list):
        limit = min(len(clicks), 100)
        for i, c in enumerate(clicks):
            if isinstance(c, dict):
                valid = True
                for k in ("x", "y", "t"):
                    if k in c and isinstance(c[k], (int, float)):
                        fv = _as_finite_number(c[k])
                        if fv is None:
                            if isinstance(c[k], float):
                                valid = False
                                break
                        elif k != "t" and abs(fv) > 1e7:
                            valid = False
                            break

                r_c = 0.0
                if "r" in c:
                    r_val = _as_finite_number(c["r"])
                    if r_val is None or abs(r_val) > 1e7:
                        valid = False
                    else:
                        r_c = max(0.0, r_val)

                dur_f = None
                if "tap_duration_ms" in c:
                    dur_f = _as_finite_number(c["tap_duration_ms"])
                    if dur_f is None:
                        valid = False
                elif "duration_ms" in c:
                    dur_f = _as_finite_number(c["duration_ms"])
                    if dur_f is None:
                        valid = False

                if not valid:
                    continue

                valid_click_count += 1
                if i < limit:
                    is_touch_src = isinstance(c.get("source"), str) and c.get("source") == "touch"

                    valid_dur = 0.0
                    if dur_f is not None and 0.0 < dur_f < 5000.0:
                        tap_durations.append(dur_f)
                        valid_dur = dur_f

                    if r_c > 0.0 or is_touch_src or valid_dur > 0.0:
                        touch_click_count += 1

    features["click_count"] = valid_click_count
    features["tap_count"] = len(tap_durations)
    if tap_durations:
        avg_tap = sum(tap_durations) / len(tap_durations)
        features["avg_tap_duration"] = avg_tap if math.isfinite(avg_tap) else 0.0
        features["tap_duration_var"] = _safe_var(tap_durations, avg_tap)

    # Fare noktalarını klavye bölümünden ÖNCE ayrıştır: #5 mobil IME muafiyeti dokunma kanıtına bakar
    # (keystrokes.rs: compute_kinematics dokunma alanlarını klavyeden önce hesaplar).
    mouse_movements = telemetry.get("mouse_movements", [])
    valid_moves = []
    if isinstance(mouse_movements, list):
        for m in mouse_movements:
            if isinstance(m, dict):
                x = _as_finite_number(m.get("x"))
                y = _as_finite_number(m.get("y"))
                t = _as_finite_number(m.get("t"))
                if x is None or y is None or t is None or abs(x) > 1e7 or abs(y) > 1e7:
                    continue

                r = 0.0
                if "r" in m:
                    r_val = _as_finite_number(m["r"])
                    if r_val is None or abs(r_val) > 1e7:
                        continue
                    r = max(0.0, r_val)

                f = 0.0
                if "f" in m:
                    f_val = _as_finite_number(m["f"])
                    if f_val is None or abs(f_val) > 1e7:
                        continue
                    f = max(0.0, f_val)

                is_touch_src = isinstance(m.get("source"), str) and m.get("source") == "touch"
                valid_moves.append({
                    "x": x,
                    "y": y,
                    "t": t,
                    "r": r,
                    "f": f,
                    "is_touch_source": is_touch_src,
                })
    # engine.py has_capacitive_data ile aynı: touch_event_count > 0 veya tap_count > 0.
    touch_evidence = (
        bool(tap_durations)
        or touch_click_count > 0
        or any(m["r"] > 0.0 or m["is_touch_source"] for m in valid_moves)
    )

    # 3. Klavye Dinamikleri (Dwell & Flight Time Parity v0.9.2 + Mobile IME Support)
    keystrokes = telemetry.get("keystrokes", [])
    if isinstance(keystrokes, list) and len(keystrokes) > 0:
        keystrokes = keystrokes[:150]  # DoS koruması: en fazla 150 tuş vuruşu işle

        # A. SDK'dan gelen down/up olay akışını eşleştir (Dwell Time & Key Count Parity)
        has_event_types = any(isinstance(k, dict) and k.get("type") in ("down", "up") for k in keystrokes)

        if has_event_types:
            detailed = []
            pending_downs: dict[str, list[Any]] = {}
            for k in keystrokes:
                if not isinstance(k, dict):
                    continue
                k_type = k.get("type", "down")
                k_key = str(k.get("key", "unknown"))

                t_val = None
                has_non_finite = False
                for kn in ["t", "down", "time"]:
                    v = k.get(kn)
                    if isinstance(v, (int, float)):
                        fv = _as_finite_number(v)
                        if fv is None:
                            if isinstance(v, float):
                                has_non_finite = True
                                break
                        elif t_val is None:
                            t_val = fv
                if has_non_finite or t_val is None:
                    continue

                up_num = _as_finite_number(k.get("up"))
                if "up" in k and isinstance(k["up"], float) and up_num is None:
                    continue
                dur_num = _as_finite_number(k.get("duration_ms"))
                if "duration_ms" in k and isinstance(k["duration_ms"], float) and dur_num is None:
                    continue
                down_num = _as_finite_number(k.get("down"))
                if "down" in k and isinstance(k["down"], float) and down_num is None:
                    continue

                if k_type == "down":
                    pending_downs.setdefault(k_key, []).append((t_val, k.get("is_freq_digraph")))
                elif k_type == "up":
                    up_t = up_num if up_num is not None else t_val

                    down_freq = k.get("is_freq_digraph")
                    if pending_downs.get(k_key):
                        down_t, stored_freq = pending_downs[k_key].pop(0)
                        if stored_freq is not None:
                            down_freq = stored_freq
                        entry = {"key": k_key, "down": down_t, "up": up_t}
                        if down_freq is not None:
                            entry["is_freq_digraph"] = bool(down_freq)
                        detailed.append(entry)
                    elif dur_num is not None:
                        entry = {"key": k_key, "down": up_t - dur_num, "up": up_t}
                        if down_freq is not None:
                            entry["is_freq_digraph"] = bool(down_freq)
                        detailed.append(entry)
                    elif down_num is not None:
                        entry = {"key": k_key, "down": down_num, "up": up_t}
                        if down_freq is not None:
                            entry["is_freq_digraph"] = bool(down_freq)
                        detailed.append(entry)

            # Kalan eşleşmemiş keydown'ları ekle
            for k_key, down_list in pending_downs.items():
                for item in down_list:
                    if isinstance(item, tuple):
                        down_t, stored_freq = item
                    else:
                        down_t, stored_freq = item, None
                    entry = {"key": k_key, "down": down_t, "up": None}
                    if stored_freq is not None:
                        entry["is_freq_digraph"] = bool(stored_freq)
                    detailed.append(entry)
        else:
            detailed = []
            for k in keystrokes:
                if isinstance(k, dict):
                    t_val = None
                    has_non_finite = False
                    for kn in ["t", "down", "time"]:
                        v = k.get(kn)
                        if isinstance(v, (int, float)):
                            fv = _as_finite_number(v)
                            if fv is None:
                                if isinstance(v, float):
                                    has_non_finite = True
                                    break
                            elif t_val is None:
                                t_val = fv
                    if has_non_finite or t_val is None:
                        continue

                    up_final = _as_finite_number(k.get("up"))
                    if "up" in k and isinstance(k["up"], float) and up_final is None:
                        continue
                    dur_val = _as_finite_number(k.get("duration_ms"))
                    if "duration_ms" in k and isinstance(k["duration_ms"], float) and dur_val is None:
                        continue

                    key_str = str(k.get("key", "unknown"))
                    if up_final is None and dur_val is not None:
                        up_final = t_val + dur_val

                    entry = {"key": key_str, "down": t_val, "up": up_final}
                    if "is_freq_digraph" in k:
                        entry["is_freq_digraph"] = bool(k["is_freq_digraph"])
                    detailed.append(entry)

        features["key_count"] = len(detailed)
        if len(detailed) > 0:
            detailed.sort(key=lambda x: x["down"])
            dwell_times = []
            for d in detailed:
                if d["up"] is not None:
                    dwell = d["up"] - d["down"]
                    if 0.0 < dwell < 5000.0:
                        dwell_times.append(dwell)

            if dwell_times:
                avg_dwell = sum(dwell_times) / len(dwell_times)
                features["avg_dwell_time"] = avg_dwell if math.isfinite(avg_dwell) else 0.0
                features["dwell_time_var"] = _safe_var(dwell_times, avg_dwell)
            else:
                features["avg_dwell_time"] = 0.0
                features["dwell_time_var"] = 0.0

            flight_times = []
            for i in range(1, len(detailed)):
                prev = detailed[i - 1]
                curr = detailed[i]
                flight = (curr["down"] - prev["up"]) if prev["up"] is not None else (curr["down"] - prev["down"])
                if -500.0 < flight < 5000.0:
                    flight_times.append(flight)

            if flight_times:
                avg_flight = sum(flight_times) / len(flight_times)
                features["avg_flight_time"] = avg_flight if math.isfinite(avg_flight) else 0.0
                features["flight_time_var"] = _safe_var(flight_times, avg_flight)
                features["key_interval_avg"] = features["avg_flight_time"]
                features["key_interval_var"] = features["flight_time_var"]
            else:
                features["avg_flight_time"] = 0.0
                features["flight_time_var"] = 0.0
                features["key_interval_avg"] = 0.0
                features["key_interval_var"] = 0.0

            valid_flights = [f for f in flight_times if 0.0 <= f <= 800.0]
            n_vf = len(valid_flights)
            if n_vf >= 4:
                bins = [0] * 8
                for f in valid_flights:
                    b = min(7, int(f / 100.0))
                    bins[b] += 1
                ent = 0.0
                for c in bins:
                    if c > 0:
                        p = c / n_vf
                        ent -= p * math.log2(p)
                entropy = ent / 3.0
            else:
                entropy = 0.5
            features["digraph_entropy"] = entropy

            score = 0.0
            if len(detailed) >= 3:
                if features["flight_time_var"] < 2.0 and len(flight_times) >= 3:
                    score += 0.85
                elif features["flight_time_var"] < 15.0 and len(flight_times) >= 4:
                    score += 0.60

                if 0.0 < features["avg_flight_time"] < 25.0 and features["flight_time_var"] < SUPERHUMAN_FLIGHT_MAX_VAR:
                    score += 0.70

                # Mobile Virtual IME check (Gboard / iOS soft keyboard)
                # Require touch support or majority of keys being IME to prevent desktop bot dwell bypass
                ime_count = sum(
                    1 for d in detailed if str(d.get("key", "")).lower() in ("unidentified", "process")
                )
                # Require majority of keystrokes to be virtual IME to prevent desktop bot dwell bypass (matches Rust core)
                # #5: "unidentified"/"process" yalnızca dokunmatik cihazda IME'dir. Dokunma kanıtı yok ve ekran
                # masaüstü genişliğindeyse (>= 1024) sahtedir (keystrokes.rs ve engine.py touch yeniden sınıflaması ile aynı).
                is_mobile_ime = (
                    bool(detailed)
                    and (ime_count * 2 >= len(detailed))
                    and (touch_evidence or features["screen_width"] < 1024.0)
                )

                if dwell_times and not is_mobile_ime:
                    if features["avg_dwell_time"] < 15.0:
                        score += 0.75
                    elif features["dwell_time_var"] < 2.0 and len(dwell_times) >= 3:
                        score += 0.80

                # Digraph linguistic correlation check (supports client-side Zero-PII is_freq_digraph)
                frequent_digraphs = {
                    "th", "er", "on", "an", "re", "he", "in", "ed", "nd", "ha",
                    "at", "en", "es", "of", "or", "nt", "ea", "ti", "to", "it",
                    "st", "io", "le", "is", "ou", "ar", "as", "de", "rt", "ve",
                    "la", "le", "ik", "ak", "el", "al", "ma", "me", "ba", "ka",
                }
                digraph_flights = {}
                direct_freq_flights = []
                direct_non_freq_flights = []

                for i in range(1, len(detailed)):
                    fl = detailed[i]["down"] - detailed[i - 1]["down"]
                    if not (0.0 < fl < 2000.0):
                        continue

                    # If client computed is_freq_digraph (Zero-PII mode):
                    if "is_freq_digraph" in detailed[i]:
                        if detailed[i]["is_freq_digraph"]:
                            direct_freq_flights.append(fl)
                        else:
                            direct_non_freq_flights.append(fl)
                        continue

                    prev_k = str(detailed[i - 1].get("key", "")).lower()
                    curr_k = str(detailed[i].get("key", "")).lower()
                    if len(prev_k) == 1 and len(curr_k) == 1:
                        pair = prev_k + curr_k
                        digraph_flights.setdefault(pair, []).append(fl)

                if direct_freq_flights or direct_non_freq_flights:
                    if direct_freq_flights and direct_non_freq_flights:
                        f_mean = sum(direct_freq_flights) / len(direct_freq_flights)
                        nf_mean = sum(direct_non_freq_flights) / len(direct_non_freq_flights)
                        # #5: istemci bayrağı yalnızca kanıt ekleyebilir; sunucunun doğrulayamadığı "sık digraph'lar
                        # daha hızlı" deseni skoru düşüremez (keystrokes.rs ile aynı).
                        if f_mean >= nf_mean * 1.05 and len(detailed) >= 8:
                            score += 0.40
                elif digraph_flights:
                    freq_avg = []
                    non_freq_avg = []
                    for pair, times in digraph_flights.items():
                        m_t = sum(times) / len(times)
                        if pair in frequent_digraphs:
                            freq_avg.append(m_t)
                        else:
                            non_freq_avg.append(m_t)

                    if freq_avg and non_freq_avg:
                        f_mean = sum(freq_avg) / len(freq_avg)
                        nf_mean = sum(non_freq_avg) / len(non_freq_avg)
                        if f_mean >= nf_mean * 1.05 and len(detailed) >= 8:
                            score += 0.40
                        # Ham tuş adları da istemci verisidir: istemci sinyali skoru yalnızca artırabilir, düşüremez
                        # (eski 'sık digraph daha hızlı → −0,25' dalı kaldırıldı; keystrokes.rs ile aynı).

                if entropy < 0.15 and len(flight_times) >= 5:
                    score += 0.70
                elif entropy > 0.98 and len(flight_times) >= 8:
                    score += 0.50

            features["keystroke_score"] = min(1.0, max(0.0, score))

    # 4. Fare Kinematiği & Biyomekanik Titreme
    if isinstance(mouse_movements, list):
        features["mouse_points"] = len(valid_moves)

        # 4.1 Dokunmatik & Kapasitif Biyometri (Touch Biometrics)
        radii = [m["r"] for m in valid_moves if m.get("r", 0.0) > 0.0]
        forces = [m["f"] for m in valid_moves if m.get("f", 0.0) > 0.0]
        explicit_touch_moves = sum(1 for m in valid_moves if m.get("is_touch_source", False))

        if radii:
            features["touch_event_count"] = len(radii)
            avg_r = sum(radii) / len(radii)
            features["avg_touch_radius"] = avg_r if math.isfinite(avg_r) else 0.0
            features["touch_radius_var"] = _safe_var(radii, avg_r)
        else:
            features["touch_event_count"] = explicit_touch_moves + touch_click_count

        if forces:
            avg_f = sum(forces) / len(forces)
            features["avg_touch_force"] = avg_f if math.isfinite(avg_f) else 0.0

        if len(valid_moves) >= 3:
            # En fazla 300 nokta işleyerek CPU darboğazını engelle
            movements = sorted(valid_moves, key=lambda m: m["t"])[:300]

            # 4.2 Diferansiyel Eğrilik Analizi (κ(t) - AI & Bézier Bot Avcısı v0.9.2)
            if len(movements) >= 4:
                features.update(
                    _curvature_metrics(
                        [m["x"] for m in movements], [m["y"] for m in movements], [m["t"] for m in movements]
                    )
                )

            distances, dts, velocities = [], [], []
            start_x, start_y = movements[0]["x"], movements[0]["y"]
            end_x, end_y = movements[-1]["x"], movements[-1]["y"]
            displacement = math.sqrt((end_x - start_x) ** 2 + (end_y - start_y) ** 2)

            for i in range(1, len(movements)):
                x1, y1, t1 = movements[i - 1]["x"], movements[i - 1]["y"], movements[i - 1]["t"]
                x2, y2, t2 = movements[i]["x"], movements[i]["y"], movements[i]["t"]

                d_dist = math.sqrt((x2 - x1) ** 2 + (y2 - y1) ** 2)
                d_time = max(0.1, t2 - t1)

                distances.append(d_dist)
                dts.append(d_time)
                velocities.append(d_dist / d_time)

            total_dist = sum(distances)
            features["total_distance"] = total_dist
            features["straightness"] = (displacement / total_dist) if total_dist > 1e-4 else 1.0
            features["straightness"] = min(1.0, max(0.0, features["straightness"]))

            if velocities:
                avg_vel = sum(velocities) / len(velocities)
                max_vel = max(velocities)
                features["avg_velocity"] = avg_vel
                features["max_velocity"] = max_vel
                features["velocity_var"] = _safe_var(velocities, avg_vel)

                # dt varyansı (Zamanlama jitter'ı)
                avg_dt = sum(dts) / len(dts)
                features["dt_var"] = _safe_var(dts, avg_dt)

                # Fitts Kanunu: Hedefe varırken yavaşlama oranı
                last_segment_count = max(1, int(len(velocities) * 0.25))
                terminal_avg_vel = sum(velocities[-last_segment_count:]) / last_segment_count
                features["terminal_decel_ratio"] = (terminal_avg_vel / max_vel) if max_vel > 1e-5 else 1.0

                # Alt-Hareket (Sub-movement Decomposition)
                peak_count = 0
                min_peak_thresh = 0.15 * max_vel if max_vel > 1e-5 else 0.0
                for i in range(1, len(velocities) - 1):
                    if velocities[i] > velocities[i - 1] and velocities[i] > velocities[i + 1]:
                        if velocities[i] >= min_peak_thresh:
                            peak_count += 1
                features["submovement_count"] = max(1, peak_count) if max_vel > 1e-5 else 0

                # Spektral Analiz (FFT & PSD)
                if len(velocities) >= 8:
                    try:
                        v_centered = [v - avg_vel for v in velocities]
                        fft_vals = np.fft.rfft(v_centered)
                        psd = np.abs(fft_vals) ** 2
                        ac_psd = psd[1:] if len(psd) > 1 else psd
                        total_power = float(np.sum(ac_psd))

                        if total_power > 1e-9:
                            max_power = float(np.max(ac_psd))
                            features["spectral_purity"] = float(max_power / total_power)

                            p = ac_psd / total_power
                            p_nonzero = p[p > 1e-12]
                            entropy = -float(np.sum(p_nonzero * np.log2(p_nonzero)))
                            max_entropy = float(np.log2(len(ac_psd))) if len(ac_psd) > 1 else 1.0
                            features["spectral_entropy"] = float(entropy / max_entropy) if max_entropy > 0 else 0.0
                    except Exception:
                        features["spectral_purity"] = 0.0
                        features["spectral_entropy"] = 1.0

                # İvme ve Jerk (Sarsıntı / Titreme)
                accelerations = []
                for i in range(1, len(velocities)):
                    accelerations.append((velocities[i] - velocities[i - 1]) / dts[i])

                if accelerations:
                    avg_acc = sum(accelerations) / len(accelerations)
                    features["avg_acceleration"] = avg_acc
                    features["acceleration_var"] = _safe_var(accelerations, avg_acc)

                    jerks = []
                    for i in range(1, len(accelerations)):
                        jerks.append((accelerations[i] - accelerations[i - 1]) / dts[i + 1])

                    if jerks:
                        features["avg_jerk"] = sum(map(abs, jerks)) / len(jerks)

    _FINITE_FALLBACKS = {
        "straightness": 1.0,
        "terminal_decel_ratio": 1.0,
        "spectral_entropy": 1.0,
        "digraph_entropy": 0.5,
        "device_pixel_ratio": 1.0,
    }
    for k, v in features.items():
        if isinstance(v, float) and not math.isfinite(v):
            features[k] = _FINITE_FALLBACKS.get(k, 0.0)

    return features


class MultimodalTokenizer:
    """
    v0.6.1 - Temporal Sequence Tokenizer (Late Fusion)
    Fare, Klavye ve Scroll olaylarını 1D-CNN (v0.6.2) modeline uygun
    Tensörlere çevirir.
    """

    def __init__(self, max_mouse_steps=60):
        self.max_mouse_steps = max_mouse_steps

    def tokenize_mouse(self, telemetry: dict) -> list:
        """
        Döner: list of lists (shape: 60x5) [dx, dy, dt, velocity, jerk]
        Veri eksikse: Zero Padding
        Veri fazlaysa: Truncation (Sondan kesilir)
        """
        if self.max_mouse_steps <= 0:
            return []

        mouse_movements = telemetry.get("mouse_movements", [])
        if not isinstance(mouse_movements, list) or not mouse_movements:
            return [[0.0, 0.0, 0.0, 0.0, 0.0] for _ in range(self.max_mouse_steps)]

        k_cap = self.max_mouse_steps + 2
        xs: list[float] = []
        ys: list[float] = []
        ts: list[float] = []

        if len(mouse_movements) > k_cap:
            # Fast path for long sorted traces: verify monotonic t in one cheap pass,
            # then parse (x, y, t) only for the last k_cap valid entries.
            prev_t = -math.inf
            all_sorted = True
            for m in mouse_movements:
                if type(m) is not dict:
                    all_sorted = False
                    break
                t_raw = m.get("t")
                if t_raw is None:
                    all_sorted = False
                    break
                if type(t_raw) is not float:
                    try:
                        t_raw = float(t_raw)
                    except (ValueError, TypeError):
                        continue
                if not (t_raw >= prev_t):
                    all_sorted = False
                    break
                prev_t = t_raw

            if all_sorted:
                xa, ya, ta = xs.append, ys.append, ts.append
                for m in reversed(mouse_movements):
                    try:
                        xv = float(m["x"])
                        yv = float(m["y"])
                        tv = float(m["t"])
                    except (KeyError, ValueError, TypeError):
                        continue
                    xa(xv)
                    ya(yv)
                    ta(tv)
                    if len(ts) == k_cap:
                        break
                if len(ts) <= 3:
                    return [[0.0, 0.0, 0.0, 0.0, 0.0] for _ in range(self.max_mouse_steps)]
                xs.reverse()
                ys.reverse()
                ts.reverse()
            else:
                xs, ys, ts = self._extract_and_tail_mouse(mouse_movements, k_cap)
        else:
            xs, ys, ts = self._extract_and_tail_mouse(mouse_movements, k_cap)

        if len(ts) <= 3:
            return [[0.0, 0.0, 0.0, 0.0, 0.0] for _ in range(self.max_mouse_steps)]

        with np.errstate(all="ignore"):
            x_arr = np.asarray(xs, dtype=np.float64)
            y_arr = np.asarray(ys, dtype=np.float64)
            t_arr = np.asarray(ts, dtype=np.float64)

            dx = x_arr[1:] - x_arr[:-1]
            dy = y_arr[1:] - y_arr[:-1]
            dt = t_arr[1:] - t_arr[:-1]
            np.maximum(dt, 0.1, out=dt)
            vel = np.sqrt(dx * dx + dy * dy)
            vel /= dt
            acc = (vel[1:] - vel[:-1]) / dt[1:]
            jerk = (acc[1:] - acc[:-1]) / dt[2:]

        n_rows = jerk.shape[0]
        if n_rows > self.max_mouse_steps:
            sl = slice(n_rows - self.max_mouse_steps, n_rows)
            out = np.empty((self.max_mouse_steps, 5), dtype=np.float64)
            out[:, 0] = dx[2:][sl]
            out[:, 1] = dy[2:][sl]
            out[:, 2] = dt[2:][sl]
            out[:, 3] = vel[2:][sl]
            out[:, 4] = jerk[sl]
        else:
            out = np.zeros((self.max_mouse_steps, 5), dtype=np.float64)
            out[:n_rows, 0] = dx[2:]
            out[:n_rows, 1] = dy[2:]
            out[:n_rows, 2] = dt[2:]
            out[:n_rows, 3] = vel[2:]
            out[:n_rows, 4] = jerk
        return out.tolist()

    @staticmethod
    def _extract_and_tail_mouse(mouse_movements: list, k_cap: int) -> tuple[list[float], list[float], list[float]]:
        """Extract valid (x, y, t) tuples, stably sort by t if out of order, and keep last k_cap."""
        xs: list[float] = []
        ys: list[float] = []
        ts: list[float] = []
        xs_append = xs.append
        ys_append = ys.append
        ts_append = ts.append
        prev_t = -math.inf
        is_sorted = True

        for m in mouse_movements:
            if isinstance(m, dict):
                try:
                    x = float(m["x"])
                    y = float(m["y"])
                    t = float(m["t"])
                except (KeyError, ValueError, TypeError):
                    continue
                if not (t >= prev_t):
                    is_sorted = False
                prev_t = t
                xs_append(x)
                ys_append(y)
                ts_append(t)

        n_valid = len(ts)
        if n_valid <= 3:
            return xs, ys, ts
        if is_sorted:
            if n_valid > k_cap:
                return xs[-k_cap:], ys[-k_cap:], ts[-k_cap:]
            return xs, ys, ts

        order = sorted(range(n_valid), key=ts.__getitem__)
        if n_valid > k_cap:
            order = order[-k_cap:]
        return [xs[i] for i in order], [ys[i] for i in order], [ts[i] for i in order]

    def tokenize_static(self, telemetry: dict) -> list:
        """
        Döner: list (shape: 8)
        [key_count, avg_interval, interval_var, hold_time_avg, hold_time_var, scroll_count, avg_scroll_speed, scroll_accel_var]
        """
        keystrokes = telemetry.get("keystrokes", [])
        scrolls = telemetry.get("scrolls", [])
        has_keys = isinstance(keystrokes, list) and bool(keystrokes)
        has_scrolls = isinstance(scrolls, list) and bool(scrolls)
        if not has_keys and not has_scrolls:
            return [0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0]

        key_count = 0
        avg_interval = 0.0
        interval_var = 0.0
        hold_time_avg = 0.0
        hold_time_var = 0.0

        if has_keys:
            valid_keys = []
            prev_t = None
            is_sorted = True
            for k in keystrokes[:150]:  # DoS koruması
                if isinstance(k, dict) and "t" in k and "type" in k:
                    t_val = k["t"]
                    if prev_t is not None and not (t_val >= prev_t):
                        is_sorted = False
                    prev_t = t_val
                    valid_keys.append(k)

            if valid_keys:
                sorted_keys = valid_keys if is_sorted else sorted(valid_keys, key=lambda k: k["t"])
                down_ts: list[float] = []
                pending_downs: defaultdict[Any, deque] = defaultdict(deque)
                hold_times: list[float] = []

                for k in sorted_keys:
                    k_type = k["type"]
                    t_val = k["t"]
                    k_code = k.get("code") or k.get("key") or "default"
                    if k_type == "down":
                        down_ts.append(t_val)
                        pending_downs[k_code].append(t_val)
                    elif k_type == "up":
                        if pending_downs[k_code]:
                            down_t = pending_downs[k_code].popleft()
                            if t_val >= down_t:
                                hold_times.append(t_val - down_t)
                        elif pending_downs["default"]:
                            down_t = pending_downs["default"].popleft()
                            if t_val >= down_t:
                                hold_times.append(t_val - down_t)

                key_count = len(down_ts)
                with np.errstate(all="ignore"):
                    if key_count >= 2:
                        intervals = np.maximum(0.0, np.diff(np.asarray(down_ts, dtype=np.float64)))
                        avg_interval = float(intervals.mean())
                        interval_var = float(intervals.var())

                    if hold_times:
                        ht_arr = np.asarray(hold_times, dtype=np.float64)
                        hold_time_avg = float(ht_arr.mean())
                        hold_time_var = float(ht_arr.var())

        scroll_count = 0
        avg_scroll_speed = 0.0
        scroll_accel_var = 0.0

        if has_scrolls:
            scroll_ts: list[float] = []
            scroll_ys: list[float] = []
            prev_st = None
            s_sorted = True
            for s in scrolls[:150]:  # DoS koruması
                if isinstance(s, dict) and "t" in s and "y" in s:
                    st = s["t"]
                    if prev_st is not None and not (st >= prev_st):
                        s_sorted = False
                    prev_st = st
                    scroll_ts.append(st)
                    scroll_ys.append(s["y"])

            scroll_count = len(scroll_ts)
            if scroll_count >= 2:
                if not s_sorted:
                    order = sorted(range(scroll_count), key=scroll_ts.__getitem__)
                    scroll_ts = [scroll_ts[i] for i in order]
                    scroll_ys = [scroll_ys[i] for i in order]
                with np.errstate(all="ignore"):
                    st_arr = np.asarray(scroll_ts, dtype=np.float64)
                    sy_arr = np.asarray(scroll_ys, dtype=np.float64)
                    sdt = np.maximum(0.1, np.diff(st_arr))
                    speeds = np.abs(np.diff(sy_arr)) / sdt
                    avg_scroll_speed = float(speeds.mean())
                    if speeds.shape[0] >= 2:
                        accels = np.diff(speeds) / sdt[1:]
                        scroll_accel_var = float(accels.var())

        return [
            float(key_count),
            avg_interval,
            interval_var,
            hold_time_avg,
            hold_time_var,
            float(scroll_count),
            avg_scroll_speed,
            scroll_accel_var,
        ]

    def fuse(self, telemetry: dict) -> dict:
        return {"mouse_tensor": self.tokenize_mouse(telemetry), "static_vector": self.tokenize_static(telemetry)}
