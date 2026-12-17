use pyo3::prelude::*;
use pyo3::types::{PyBool, PyBytes, PyDict, PyFloat, PyInt, PyList, PyString};

pub mod curvature;
pub mod hashing;
pub mod keystrokes;
mod kinematics;
mod nonce_cache;

use keystrokes::DetailedKeystroke;
use kinematics::{compute_kinematics, ExtractedFeatures, KeyPoint, MousePoint, RawTelemetry};
use nonce_cache::{
    ban_ip_global, clear_all_global, consume_nonce_global, get_stats_global, hydrate_bans_global,
    is_ip_banned_global, set_capacity_limits_global, unban_ip_global,
};

fn features_to_pydict<'py>(py: Python<'py>, feat: &ExtractedFeatures) -> PyResult<Bound<'py, PyDict>> {
    let dict = PyDict::new(py);
    dict.set_item("mouse_points", feat.mouse_points)?;
    dict.set_item("total_distance", feat.total_distance)?;
    dict.set_item("straightness", feat.straightness)?;
    dict.set_item("avg_velocity", feat.avg_velocity)?;
    dict.set_item("max_velocity", feat.max_velocity)?;
    dict.set_item("velocity_var", feat.velocity_var)?;
    dict.set_item("avg_acceleration", feat.avg_acceleration)?;
    dict.set_item("acceleration_var", feat.acceleration_var)?;
    dict.set_item("avg_jerk", feat.avg_jerk)?;
    dict.set_item("dt_var", feat.dt_var)?;
    dict.set_item("click_count", feat.click_count)?;
    dict.set_item("key_count", feat.key_count)?;
    dict.set_item("key_interval_avg", feat.key_interval_avg)?;
    dict.set_item("key_interval_var", feat.key_interval_var)?;
    dict.set_item("webdriver", feat.webdriver)?;
    dict.set_item("screen_valid", feat.screen_valid)?;
    dict.set_item("scroll_count", feat.scroll_count)?;
    dict.set_item("terminal_decel_ratio", feat.terminal_decel_ratio)?;
    dict.set_item("plugins_length", feat.plugins_length)?;
    dict.set_item("touch_supported", feat.touch_supported)?;
    dict.set_item("screen_width", feat.screen_width)?;
    dict.set_item("spectral_purity", feat.spectral_purity)?;
    dict.set_item("spectral_entropy", feat.spectral_entropy)?;
    dict.set_item("submovement_count", feat.submovement_count)?;
    dict.set_item("max_touch_points", feat.max_touch_points)?;
    dict.set_item("avg_touch_radius", feat.avg_touch_radius)?;
    dict.set_item("touch_radius_var", feat.touch_radius_var)?;
    dict.set_item("avg_touch_force", feat.avg_touch_force)?;
    dict.set_item("touch_event_count", feat.touch_event_count)?;
    // --- v0.9.2 Fields ---
    dict.set_item("curvature_score", feat.curvature_score)?;
    dict.set_item("mean_curvature", feat.mean_curvature)?;
    dict.set_item("curvature_var", feat.curvature_var)?;
    dict.set_item("curvature_rate_var", feat.curvature_rate_var)?;
    dict.set_item("avg_dwell_time", feat.avg_dwell_time)?;
    dict.set_item("dwell_time_var", feat.dwell_time_var)?;
    dict.set_item("avg_flight_time", feat.avg_flight_time)?;
    dict.set_item("flight_time_var", feat.flight_time_var)?;
    dict.set_item("digraph_entropy", feat.digraph_entropy)?;
    dict.set_item("keystroke_score", feat.keystroke_score)?;
    // --- Mobile SDK v2.0 Fields ---
    dict.set_item("tap_count", feat.tap_count)?;
    dict.set_item("avg_tap_duration", feat.avg_tap_duration)?;
    dict.set_item("tap_duration_var", feat.tap_duration_var)?;
    dict.set_item("device_pixel_ratio", feat.device_pixel_ratio)?;
    dict.set_item("motion_variance", feat.motion_variance)?;
    dict.set_item("is_mobile_gpu_mismatch", feat.is_mobile_gpu_mismatch)?;
    Ok(dict)
}

/// Strict decimal grammar shared with features.py `_NUM_STR_RE`: `[+-]?(digits[.digits*] | .digits)([eE][+-]?digits)?`,
/// no whitespace/underscores/"inf"/"nan", at most 64 bytes.
fn is_strict_decimal(s: &str) -> bool {
    if s.is_empty() || s.len() > 64 {
        return false;
    }
    let b = s.as_bytes();
    let mut i = 0;
    if b[i] == b'+' || b[i] == b'-' {
        i += 1;
    }
    let int_start = i;
    while i < b.len() && b[i].is_ascii_digit() {
        i += 1;
    }
    let int_digits = i - int_start;
    let mut frac_digits = 0;
    if i < b.len() && b[i] == b'.' {
        i += 1;
        let fs = i;
        while i < b.len() && b[i].is_ascii_digit() {
            i += 1;
        }
        frac_digits = i - fs;
    }
    if int_digits == 0 && frac_digits == 0 {
        return false;
    }
    if i < b.len() && (b[i] == b'e' || b[i] == b'E') {
        i += 1;
        if i < b.len() && (b[i] == b'+' || b[i] == b'-') {
            i += 1;
        }
        let es = i;
        while i < b.len() && b[i].is_ascii_digit() {
            i += 1;
        }
        if i == es {
            return false;
        }
    }
    i == b.len()
}

/// Browser numeric field -> finite f64 (parity with features.py `_parse_browser_f64`). bool/None/other -> None.
fn parse_browser_f64(v: &Bound<'_, PyAny>) -> Option<f64> {
    if v.is_instance_of::<PyBool>() {
        return None;
    }
    let f = if v.is_instance_of::<PyInt>() || v.is_instance_of::<PyFloat>() {
        v.extract::<f64>().ok()?
    } else if v.is_instance_of::<PyString>() {
        let s = v.extract::<String>().ok()?;
        if !is_strict_decimal(&s) {
            return None;
        }
        s.parse::<f64>().ok()?
    } else {
        return None;
    };
    if f.is_finite() {
        Some(f)
    } else {
        None
    }
}

/// Browser integer field (parity with `_parse_browser_i64`): ints must fit i64, floats/strings truncate toward zero.
fn parse_browser_i64(v: &Bound<'_, PyAny>) -> Option<i64> {
    if v.is_instance_of::<PyInt>() && !v.is_instance_of::<PyBool>() {
        return v.extract::<i64>().ok();
    }
    let f = parse_browser_f64(v)?;
    if f > -9.2e18 && f < 9.2e18 {
        Some(f.trunc() as i64)
    } else {
        None
    }
}

/// Browser boolean field (parity with `_parse_browser_bool`).
fn parse_browser_bool(v: &Bound<'_, PyAny>) -> bool {
    if v.is_instance_of::<PyBool>() {
        return v.extract::<bool>().unwrap_or(false);
    }
    if v.is_instance_of::<PyString>() {
        return v.extract::<String>().map(|s| matches!(s.to_lowercase().as_str(), "true" | "1")).unwrap_or(false);
    }
    parse_browser_f64(v).map(|f| f != 0.0).unwrap_or(false)
}

fn parse_python_telemetry(telemetry: &Bound<'_, PyAny>) -> RawTelemetry {
    let mut raw = RawTelemetry::default();
    if let Ok(dict) = telemetry.cast::<PyDict>() {
        // 1. Browser info
        // Rule (1): a missing, null or non-object 'browser' is the same as an empty browser object: screen invalid
        if let Ok(Some(browser_val)) = dict.get_item("browser") {
            if let Ok(browser) = browser_val.cast::<PyDict>() {
                let item = |k: &str| browser.get_item(k).ok().flatten();
                raw.webdriver = item("webdriver").map(|v| parse_browser_bool(&v)).unwrap_or(false);
                let sw = item("screen_width").and_then(|v| parse_browser_f64(&v)).unwrap_or(0.0);
                let sh = item("screen_height").and_then(|v| parse_browser_f64(&v)).unwrap_or(0.0);
                raw.screen_width = sw;
                raw.screen_height = sh;
                raw.screen_valid = sw > 0.0 && sh > 0.0;
                raw.touch_supported = item("touch_supported").map(|v| parse_browser_bool(&v)).unwrap_or(false);
                if let Some(m) = item("max_touch_points").and_then(|v| parse_browser_i64(&v)) {
                    raw.max_touch_points = m;
                }
                if let Some(p) = item("plugins_length").and_then(|v| parse_browser_i64(&v)) {
                    raw.plugins_length = p;
                }
                if let Some(dpr) = item("device_pixel_ratio").and_then(|v| parse_browser_f64(&v)) {
                    if dpr > 0.0 {
                        raw.device_pixel_ratio = dpr;
                    }
                }
                if let Some(mv) = item("motion_variance").and_then(|v| parse_browser_f64(&v)) {
                    if mv >= 0.0 {
                        raw.motion_variance = mv;
                    }
                }
                if let Ok(Some(wgl_val)) = browser.get_item("webgl_renderer") {
                    if let Ok(wgl) = wgl_val.extract::<String>() {
                        raw.webgl_renderer = wgl;
                    }
                }
            }
        }

        // 2. Click count & Touch Tap durations
        if let Ok(Some(clicks)) = dict.get_item("clicks") {
            if let Ok(list) = clicks.cast::<PyList>() {
                let mut valid_clicks = 0;
                let limit = list.len().min(100);
                for i in 0..list.len() {
                    if let Ok(item) = list.get_item(i) {
                        if let Ok(c_dict) = item.cast::<PyDict>() {
                            let mut valid = true;

                            let x_res = c_dict.get_item("x").ok().flatten().and_then(|v| v.extract::<f64>().ok());
                            if let Some(x) = x_res {
                                if !x.is_finite() || x.abs() > 1e7 {
                                    valid = false;
                                }
                            }
                            let y_res = c_dict.get_item("y").ok().flatten().and_then(|v| v.extract::<f64>().ok());
                            if let Some(y) = y_res {
                                if !y.is_finite() || y.abs() > 1e7 {
                                    valid = false;
                                }
                            }
                            let t_res = c_dict.get_item("t").ok().flatten().and_then(|v| v.extract::<f64>().ok());
                            if let Some(t) = t_res {
                                if !t.is_finite() {
                                    valid = false;
                                }
                            }

                            let r_obj = c_dict.get_item("r").ok().flatten();
                            let clean_r = if let Some(rv) = r_obj {
                                if let Ok(rf) = rv.extract::<f64>() {
                                    if !rf.is_finite() || rf.abs() > 1e7 {
                                        valid = false;
                                        0.0
                                    } else {
                                        rf.max(0.0)
                                    }
                                } else {
                                    valid = false;
                                    0.0
                                }
                            } else {
                                0.0
                            };

                            let dur_obj = c_dict
                                .get_item("tap_duration_ms")
                                .ok()
                                .flatten()
                                .or_else(|| c_dict.get_item("duration_ms").ok().flatten());
                            let clean_dur = if let Some(dv) = dur_obj {
                                if let Ok(df) = dv.extract::<f64>() {
                                    if !df.is_finite() {
                                        valid = false;
                                        None
                                    } else {
                                        Some(df)
                                    }
                                } else {
                                    valid = false;
                                    None
                                }
                            } else {
                                None
                            };

                            if !valid {
                                continue;
                            }

                            valid_clicks += 1;
                            if i < limit {
                                let mut valid_tap_dur = 0.0;
                                if let Some(dur) = clean_dur {
                                    if dur > 0.0 && dur < 5000.0 {
                                        raw.tap_durations.push(dur);
                                        valid_tap_dur = dur;
                                    }
                                }
                                let is_touch_src = c_dict
                                    .get_item("source")
                                    .ok()
                                    .flatten()
                                    .and_then(|v| v.extract::<String>().ok())
                                    .map(|s| s == "touch")
                                    .unwrap_or(false);
                                if clean_r > 0.0 || is_touch_src || valid_tap_dur > 0.0 {
                                    raw.touch_click_count += 1;
                                }
                            }
                        }
                    }
                }
                raw.click_count = valid_clicks;
            }
        }

        // 3. Scroll count
        if let Ok(Some(scrolls)) = dict.get_item("scrolls") {
            if let Ok(list) = scrolls.cast::<PyList>() {
                let mut valid_scrolls = 0;
                for i in 0..list.len() {
                    if let Ok(item) = list.get_item(i) {
                        if let Ok(s_dict) = item.cast::<PyDict>() {
                            let mut valid = true;
                            for (k, v) in s_dict.iter() {
                                if let Ok(f) = v.extract::<f64>() {
                                    if !f.is_finite() {
                                        valid = false;
                                        break;
                                    }
                                    if let Ok(k_str) = k.extract::<String>() {
                                        if (k_str == "x" || k_str == "y") && f.abs() > 1e7 {
                                            valid = false;
                                            break;
                                        }
                                    }
                                }
                            }
                            if valid {
                                valid_scrolls += 1;
                            }
                        } else if let Ok(f) = item.extract::<f64>() {
                            if f.is_finite() && f.abs() <= 1e7 {
                                valid_scrolls += 1;
                            }
                        } else {
                            valid_scrolls += 1;
                        }
                    }
                }
                raw.scroll_count = valid_scrolls;
            }
        }

        // 4. Keystrokes (DoS safe: max 150)
        if let Ok(Some(keystrokes)) = dict.get_item("keystrokes") {
            if let Ok(list) = keystrokes.cast::<PyList>() {
                let limit = list.len().min(150);
                let mut pending_downs: std::collections::HashMap<String, Vec<(f64, Option<bool>)>> =
                    std::collections::HashMap::new();

                for i in 0..limit {
                    if let Ok(item) = list.get_item(i) {
                        if let Ok(k_dict) = item.cast::<PyDict>() {
                            let mut t_opt = None;
                            let mut down_res = None;
                            let mut has_non_finite = false;
                            for key_name in &["t", "down", "time"] {
                                if let Ok(Some(val)) = k_dict.get_item(key_name) {
                                    if !val.is_instance_of::<PyBool>() {
                                        if let Ok(num) = val.extract::<f64>() {
                                            if !num.is_finite() {
                                                has_non_finite = true;
                                                break;
                                            }
                                            if *key_name == "down" {
                                                down_res = Some(num);
                                            }
                                            if t_opt.is_none() {
                                                t_opt = Some(num);
                                            }
                                        }
                                    }
                                }
                            }
                            if has_non_finite {
                                continue;
                            }

                            // Check up if present
                            let up_item = k_dict.get_item("up").ok().flatten();
                            let up_res = if let Some(uv) = up_item {
                                if !uv.is_instance_of::<PyBool>() {
                                    if let Ok(uf) = uv.extract::<f64>() {
                                        if !uf.is_finite() {
                                            continue; // non-finite up drops keystroke!
                                        }
                                        Some(uf)
                                    } else {
                                        None
                                    }
                                } else {
                                    None
                                }
                            } else {
                                None
                            };

                            // Check duration_ms if present
                            let dur_item = k_dict.get_item("duration_ms").ok().flatten();
                            let dur_res = if let Some(dv) = dur_item {
                                if !dv.is_instance_of::<PyBool>() {
                                    if let Ok(df) = dv.extract::<f64>() {
                                        if !df.is_finite() {
                                            continue; // non-finite duration_ms drops keystroke!
                                        }
                                        Some(df)
                                    } else {
                                        None
                                    }
                                } else {
                                    None
                                }
                            } else {
                                None
                            };

                            if let Some(t) = t_opt {
                                let key_str = k_dict
                                    .get_item("key")
                                    .ok()
                                    .flatten()
                                    .and_then(|v| v.extract::<String>().ok())
                                    .unwrap_or_else(|| "unknown".to_string());

                                let event_type = k_dict
                                    .get_item("type")
                                    .ok()
                                    .flatten()
                                    .and_then(|v| v.extract::<String>().ok());

                                let flag = freq_digraph_flag(k_dict, true);
                                if event_type.as_deref() == Some("up") {
                                    let up_t = up_res.unwrap_or(t);
                                    let mut down_freq = flag;
                                    let down_t = if let Some(queue) = pending_downs.get_mut(&key_str) {
                                        if !queue.is_empty() {
                                            let (d, stored) = queue.remove(0);
                                            if stored.is_some() {
                                                down_freq = stored;
                                            }
                                            Some(d)
                                        } else {
                                            None
                                        }
                                    } else {
                                        None
                                    };

                                    let final_down = down_t
                                        .or_else(|| dur_res.map(|d| up_t - d))
                                        .or(down_res);
                                    if let Some(d_val) = final_down {
                                        if d_val.is_finite() {
                                            raw.keystrokes.push(KeyPoint { t: d_val });
                                            raw.detailed_keystrokes.push(DetailedKeystroke {
                                                key: key_str,
                                                down: d_val,
                                                up: Some(up_t),
                                                is_freq_digraph: down_freq,
                                            });
                                        }
                                    }
                                } else if event_type.as_deref() == Some("down") {
                                    pending_downs.entry(key_str).or_default().push((t, flag));
                                } else {
                                    raw.keystrokes.push(KeyPoint { t });
                                    let up_opt = up_res.or_else(|| dur_res.map(|d| t + d));

                                    raw.detailed_keystrokes.push(DetailedKeystroke {
                                        key: key_str,
                                        down: t,
                                        up: up_opt,
                                        is_freq_digraph: freq_digraph_flag(k_dict, false),
                                    });
                                }
                            }
                        }
                    }
                }

                // Push any remaining unmatched keydowns
                for (key_str, downs) in pending_downs {
                    for (d_val, stored) in downs {
                        raw.keystrokes.push(KeyPoint { t: d_val });
                        raw.detailed_keystrokes.push(DetailedKeystroke {
                            key: key_str.clone(),
                            down: d_val,
                            up: None,
                            is_freq_digraph: stored,
                        });
                    }
                }
            }
        }

        // 5. Mouse movements
        if let Ok(Some(mouse)) = dict.get_item("mouse_movements") {
            if let Ok(list) = mouse.cast::<PyList>() {
                for i in 0..list.len() {
                    if let Ok(item) = list.get_item(i) {
                        if let Ok(m_dict) = item.cast::<PyDict>() {
                            let x_res = m_dict.get_item("x").ok().flatten().and_then(|v| v.extract::<f64>().ok());
                            let y_res = m_dict.get_item("y").ok().flatten().and_then(|v| v.extract::<f64>().ok());
                            let t_res = m_dict.get_item("t").ok().flatten().and_then(|v| v.extract::<f64>().ok());

                            let (Some(x), Some(y), Some(t)) = (x_res, y_res, t_res) else {
                                continue;
                            };

                            if !x.is_finite() || !y.is_finite() || !t.is_finite() || x.abs() > 1e7 || y.abs() > 1e7 {
                                continue;
                            }

                            let r_obj = m_dict.get_item("r").ok().flatten();
                            let clean_r = if let Some(rv) = r_obj {
                                if let Ok(rf) = rv.extract::<f64>() {
                                    if !rf.is_finite() || rf.abs() > 1e7 {
                                        continue;
                                    }
                                    rf.max(0.0)
                                } else {
                                    continue;
                                }
                            } else {
                                0.0
                            };

                            let f_obj = m_dict.get_item("f").ok().flatten();
                            let clean_f = if let Some(fv) = f_obj {
                                if let Ok(ff) = fv.extract::<f64>() {
                                    if !ff.is_finite() || ff.abs() > 1e7 {
                                        continue;
                                    }
                                    ff.max(0.0)
                                } else {
                                    continue;
                                }
                            } else {
                                0.0
                            };

                            let is_touch_src = m_dict
                                .get_item("source")
                                .ok()
                                .flatten()
                                .and_then(|v| v.extract::<String>().ok())
                                .map(|s| s == "touch")
                                .unwrap_or(false);

                            raw.mouse_movements.push(MousePoint {
                                x,
                                y,
                                t,
                                r: clean_r,
                                f: clean_f,
                                is_touch_source: is_touch_src,
                            });
                        }
                    }
                }
            }
        }
    }
    raw
}

#[pyfunction]
fn is_rust_core_active() -> bool {
    true
}

#[pyfunction]
fn get_core_version() -> &'static str {
    "0.12.4-native-rust"
}

#[pyfunction]
fn extract_features_rs<'py>(py: Python<'py>, telemetry: &Bound<'py, PyAny>) -> PyResult<Bound<'py, PyDict>> {
    let raw = parse_python_telemetry(telemetry);
    let feat = compute_kinematics(&raw);
    features_to_pydict(py, &feat)
}

#[pyfunction]
fn evaluate_curvature_naturalness_rs<'py>(
    py: Python<'py>,
    x: Vec<f64>,
    y: Vec<f64>,
    t: Vec<f64>,
) -> PyResult<Bound<'py, PyDict>> {
    let cm = crate::curvature::evaluate_curvature_naturalness(&x, &y, &t);
    let dict = PyDict::new(py);
    dict.set_item("curvature_score", cm.curvature_score)?;
    dict.set_item("mean_curvature", cm.mean_curvature)?;
    dict.set_item("curvature_var", cm.curvature_var)?;
    dict.set_item("curvature_rate_var", cm.curvature_rate_var)?;
    Ok(dict)
}

#[pyfunction]
fn evaluate_curvature_zerocopy_rs<'py>(
    py: Python<'py>,
    x_obj: &Bound<'py, PyAny>,
    y_obj: &Bound<'py, PyAny>,
    t_obj: &Bound<'py, PyAny>,
) -> PyResult<Bound<'py, PyDict>> {
    let x_buf = x_obj.extract::<Vec<f64>>()?;
    let y_buf = y_obj.extract::<Vec<f64>>()?;
    let t_buf = t_obj.extract::<Vec<f64>>()?;

    let len = x_buf.len().min(y_buf.len()).min(t_buf.len());
    let dict = PyDict::new(py);
    if len < 4 {
        dict.set_item("curvature_score", 0.0)?;
        dict.set_item("mean_curvature", 0.0)?;
        dict.set_item("curvature_var", 0.0)?;
        dict.set_item("curvature_rate_var", 0.0)?;
        return Ok(dict);
    }

    let x_ptr = x_buf.as_ptr();
    let y_ptr = y_buf.as_ptr();
    let t_ptr = t_buf.as_ptr();

    let cm = unsafe { crate::curvature::evaluate_curvature_raw(x_ptr, y_ptr, t_ptr, len) };

    dict.set_item("curvature_score", cm.curvature_score)?;
    dict.set_item("mean_curvature", cm.mean_curvature)?;
    dict.set_item("curvature_var", cm.curvature_var)?;
    dict.set_item("curvature_rate_var", cm.curvature_rate_var)?;
    Ok(dict)
}

/// Reads the SDK's client-side `is_freq_digraph` flag (Zero-PII mode: raw keys are masked).
/// Mirrors features.py: typed down/up events use `k.get(...)` (an explicit None counts as absent);
/// untyped events use `"is_freq_digraph" in k` followed by `bool(...)` (an explicit None is False).
fn freq_digraph_flag(d: &Bound<'_, PyDict>, none_is_absent: bool) -> Option<bool> {
    match d.get_item("is_freq_digraph") {
        Ok(Some(v)) if v.is_none() => if none_is_absent { None } else { Some(false) },
        Ok(Some(v)) => v.is_truthy().ok(),
        _ => None,
    }
}

#[pyfunction]
fn evaluate_keystroke_dynamics_rs<'py>(
    py: Python<'py>,
    keystrokes: &Bound<'py, PyAny>,
) -> PyResult<Bound<'py, PyDict>> {
    let mut detailed = Vec::new();
    if let Ok(list) = keystrokes.cast::<PyList>() {
        for i in 0..list.len() {
            if let Ok(item) = list.get_item(i) {
                if let Ok(tuple) = item.extract::<(String, f64, Option<f64>)>() {
                    if tuple.1.is_finite() && tuple.2.map(|u| u.is_finite()).unwrap_or(true) {
                        detailed.push(DetailedKeystroke {
                            key: tuple.0,
                            down: tuple.1,
                            up: tuple.2,
                            is_freq_digraph: None,
                        });
                    }
                } else if let Ok(dict) = item.cast::<PyDict>() {
                    let is_up_event = dict
                        .get_item("type")
                        .ok()
                        .flatten()
                        .and_then(|v| v.extract::<String>().ok())
                        .map(|s| s == "up")
                        .unwrap_or(false);

                    if is_up_event {
                        continue;
                    }

                    let mut down_opt = None;
                    let mut has_non_finite = false;
                    for k in &["down", "t", "time"] {
                        if let Ok(Some(v)) = dict.get_item(k) {
                            if let Ok(f) = v.extract::<f64>() {
                                if !f.is_finite() {
                                    has_non_finite = true;
                                    break;
                                }
                                if down_opt.is_none() {
                                    down_opt = Some(f);
                                }
                            }
                        }
                    }
                    if has_non_finite {
                        continue;
                    }

                    let up_item = dict.get_item("up").ok().flatten();
                    let up_res = if let Some(uv) = up_item {
                        if let Ok(uf) = uv.extract::<f64>() {
                            if !uf.is_finite() {
                                continue;
                            }
                            Some(uf)
                        } else {
                            None
                        }
                    } else {
                        None
                    };

                    let dur_item = dict.get_item("duration_ms").ok().flatten();
                    let dur_res = if let Some(dv) = dur_item {
                        if let Ok(df) = dv.extract::<f64>() {
                            if !df.is_finite() {
                                continue;
                            }
                            Some(df)
                        } else {
                            None
                        }
                    } else {
                        None
                    };

                    if let Some(down) = down_opt {
                        let key_str = dict
                            .get_item("key")
                            .ok()
                            .flatten()
                            .and_then(|v| v.extract::<String>().ok())
                            .unwrap_or_else(|| "unknown".to_string());
                        let up_opt = up_res.or_else(|| dur_res.map(|d| down + d));
                        detailed.push(DetailedKeystroke {
                            key: key_str,
                            down,
                            up: up_opt,
                            is_freq_digraph: freq_digraph_flag(dict, false),
                        });
                    }
                }
            }
        }
    }

    let km = crate::keystrokes::evaluate_keystroke_dynamics(&detailed);
    let dict = PyDict::new(py);
    dict.set_item("key_count", km.key_count)?;
    dict.set_item("avg_dwell_time", km.avg_dwell_time)?;
    dict.set_item("dwell_time_var", km.dwell_time_var)?;
    dict.set_item("avg_flight_time", km.avg_flight_time)?;
    dict.set_item("flight_time_var", km.flight_time_var)?;
    dict.set_item("digraph_entropy", km.digraph_entropy)?;
    dict.set_item("keystroke_score", km.keystroke_score)?;
    Ok(dict)
}

#[pyfunction]
fn consume_nonce_rs(nonce: &str) -> bool {
    consume_nonce_global(nonce)
}

#[pyfunction]
fn is_ip_banned_rs(ip: &str) -> bool {
    is_ip_banned_global(ip)
}

#[pyfunction]
fn ban_ip_rs(ip: &str, duration_sec: u64) {
    ban_ip_global(ip, duration_sec);
}

#[pyfunction]
fn unban_ip_rs(ip: &str) {
    unban_ip_global(ip);
}

#[pyfunction]
fn hydrate_bans_rs(bans: Vec<(String, u64)>) {
    hydrate_bans_global(bans);
}

#[pyfunction]
fn clear_state_engine_rs() {
    clear_all_global();
}

#[pyfunction]
fn get_state_engine_stats_rs<'py>(py: Python<'py>) -> PyResult<Bound<'py, PyDict>> {
    let (curr, prev, bans, dropped_nonces, dropped_bans) = get_stats_global();
    let dict = PyDict::new(py);
    dict.set_item("current_bucket_nonces", curr)?;
    dict.set_item("previous_bucket_nonces", prev)?;
    dict.set_item("active_ip_bans", bans)?;
    dict.set_item("capacity_dropped_nonces", dropped_nonces)?;
    dict.set_item("capacity_dropped_bans", dropped_bans)?;
    Ok(dict)
}

#[pyfunction]
fn _set_state_engine_limits_for_tests_rs(max_bucket_nonces: usize, max_ip_bans: usize) {
    set_capacity_limits_global(max_bucket_nonces, max_ip_bans);
}

#[pyfunction]
fn _panic_for_tests_rs() {
    panic!("synapse test panic");
}

#[pyfunction]
fn trajectory_shape_hash_rs(
    py: Python<'_>,
    telemetry: &Bound<'_, PyAny>,
    planes_bytes: &Bound<'_, PyBytes>,
) -> PyResult<Option<String>> {
    hashing::trajectory_shape_hash_impl(py, telemetry, planes_bytes)
}

#[pyfunction]
fn trajectory_fingerprint_rs(
    telemetry: &Bound<'_, PyAny>,
    secret_key: &Bound<'_, PyBytes>,
) -> PyResult<Option<String>> {
    hashing::trajectory_fingerprint_impl(telemetry, secret_key)
}

#[pymodule]
fn synapse_core_rs(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add("PanicException", m.py().get_type::<pyo3::panic::PanicException>())?;
    m.add_function(wrap_pyfunction!(is_rust_core_active, m)?)?;
    m.add_function(wrap_pyfunction!(get_core_version, m)?)?;
    m.add_function(wrap_pyfunction!(extract_features_rs, m)?)?;
    m.add_function(wrap_pyfunction!(evaluate_curvature_naturalness_rs, m)?)?;
    m.add_function(wrap_pyfunction!(evaluate_curvature_zerocopy_rs, m)?)?;
    m.add_function(wrap_pyfunction!(evaluate_keystroke_dynamics_rs, m)?)?;
    m.add_function(wrap_pyfunction!(trajectory_shape_hash_rs, m)?)?;
    m.add_function(wrap_pyfunction!(trajectory_fingerprint_rs, m)?)?;
    m.add_function(wrap_pyfunction!(consume_nonce_rs, m)?)?;
    m.add_function(wrap_pyfunction!(is_ip_banned_rs, m)?)?;
    m.add_function(wrap_pyfunction!(ban_ip_rs, m)?)?;
    m.add_function(wrap_pyfunction!(unban_ip_rs, m)?)?;
    m.add_function(wrap_pyfunction!(hydrate_bans_rs, m)?)?;
    m.add_function(wrap_pyfunction!(clear_state_engine_rs, m)?)?;
    m.add_function(wrap_pyfunction!(get_state_engine_stats_rs, m)?)?;
    m.add_function(wrap_pyfunction!(_set_state_engine_limits_for_tests_rs, m)?)?;
    m.add_function(wrap_pyfunction!(_panic_for_tests_rs, m)?)?;
    Ok(())
}
