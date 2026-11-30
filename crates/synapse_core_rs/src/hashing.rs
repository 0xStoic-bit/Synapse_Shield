//! Native trajectory hashing: scale-invariant SimHash (`trajectory_shape_hash_rs`)
//! and keyed anti-replay fingerprint (`trajectory_fingerprint_rs`).

use hmac::{Hmac, Mac};
use pyo3::exceptions::{PyOverflowError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{PyBool, PyBytes, PyDict, PyFloat, PyInt, PyList};
use sha2::Sha256;

type HmacSha256 = Hmac<Sha256>;

const SHAPE_HASH_POINTS: usize = 32;
const SHAPE_HASH_MIN_POINTS: usize = 10;
const SHAPE_HASH_MIN_PATH_PX: f64 = 50.0;
const SHAPE_PLANES_ROWS: usize = 64;
const SHAPE_PLANES_COLS: usize = 3 * SHAPE_HASH_POINTS;
const SHAPE_PLANES_BYTES: usize = SHAPE_PLANES_ROWS * SHAPE_PLANES_COLS * 8;
const MAX_POINTS: usize = 5000;

const FP_MIN_POINTS: usize = 20;
const FP_MIN_PATH_PX: f64 = 100.0;
const FP_MIN_DISTINCT_DELTAS: usize = 5;
const FP_DOMAIN: &[u8] = b"traj\x1f";
const I64_SAFE_COORD_BOUND: f64 = 4.0e18;
const I128_SAFE_COORD_BOUND: f64 = 1.0e37;

#[inline]
fn write_i128_ascii(buf: &mut [u8], val: i128) -> usize {
    let mut pos = 0usize;
    let mut mag = val.unsigned_abs();
    if val < 0 {
        buf[pos] = b'-';
        pos += 1;
    }
    let start = pos;
    if mag == 0 {
        buf[pos] = b'0';
        return pos + 1;
    }
    while mag > 0 {
        buf[pos] = b'0' + (mag % 10) as u8;
        mag /= 10;
        pos += 1;
    }
    buf[start..pos].reverse();
    pos
}

#[inline]
fn interp_point(f0: f64, f1: f64, dl: f64, offset: f64) -> f64 {
    let slope = (f1 - f0) / dl;
    let v = f0 + offset * slope;
    if v.is_finite() { v } else { f1 }
}

/// Core SimHash computation on sanitized finite `(x, y, t)` points (already bounded `|x|,|y| <= 1e7`).
fn compute_shape_hash(pts: &[(f64, f64, f64)], planes_bytes: &[u8]) -> Option<String> {
    if pts.len() < SHAPE_HASH_MIN_POINTS || planes_bytes.len() != SHAPE_PLANES_BYTES {
        return None;
    }
    let n = pts.len();
    let mut l_arr = Vec::with_capacity(n);
    l_arr.push(0.0_f64);
    let mut acc = 0.0_f64;
    for i in 1..n {
        let dx = pts[i].0 - pts[i - 1].0;
        let dy = pts[i].1 - pts[i - 1].1;
        acc += dx.hypot(dy);
        l_arr.push(acc);
    }
    let total_len = l_arr[n - 1];
    if !total_len.is_finite() || total_len < SHAPE_HASH_MIN_PATH_PX {
        return None;
    }

    let step = total_len / ((SHAPE_HASH_POINTS - 1) as f64);
    let mut rx = [0.0_f64; SHAPE_HASH_POINTS];
    let mut ry = [0.0_f64; SHAPE_HASH_POINTS];
    let mut rt = [0.0_f64; SHAPE_HASH_POINTS];
    let mut j = 0usize;
    for k in 0..SHAPE_HASH_POINTS {
        let s_k = if k == SHAPE_HASH_POINTS - 1 {
            total_len
        } else {
            (k as f64) * step
        };
        if s_k >= total_len {
            rx[k] = pts[n - 1].0;
            ry[k] = pts[n - 1].1;
            rt[k] = pts[n - 1].2;
            continue;
        }
        while j + 1 < n && l_arr[j + 1] <= s_k {
            j += 1;
        }
        if s_k == l_arr[j] {
            rx[k] = pts[j].0;
            ry[k] = pts[j].1;
            rt[k] = pts[j].2;
        } else {
            let dl = l_arr[j + 1] - l_arr[j];
            let offset = s_k - l_arr[j];
            rx[k] = interp_point(pts[j].0, pts[j + 1].0, dl, offset);
            ry[k] = interp_point(pts[j].1, pts[j + 1].1, dl, offset);
            rt[k] = interp_point(pts[j].2, pts[j + 1].2, dl, offset);
        }
    }

    let t0 = rt[0];
    let dt_span = (rt[SHAPE_HASH_POINTS - 1] - t0).max(1e-9);
    for v in &mut rt {
        *v = (*v - t0) / dt_span - 0.5;
    }
    let mean_x = rx.iter().sum::<f64>() / (SHAPE_HASH_POINTS as f64);
    let mean_y = ry.iter().sum::<f64>() / (SHAPE_HASH_POINTS as f64);
    for v in &mut rx {
        *v -= mean_x;
    }
    for v in &mut ry {
        *v -= mean_y;
    }

    let mut sq_sum = 0.0_f64;
    for k in 0..SHAPE_HASH_POINTS {
        sq_sum += rx[k] * rx[k] + ry[k] * ry[k];
    }
    let rms_val = sq_sum / (SHAPE_HASH_POINTS as f64);
    if !rms_val.is_finite() || rms_val <= 0.0 {
        return None;
    }
    let rms = rms_val.sqrt();
    if !rms.is_finite() || rms <= 0.0 {
        return None;
    }

    let mut norm_vec = [0.0_f64; SHAPE_PLANES_COLS];
    for k in 0..SHAPE_HASH_POINTS {
        norm_vec[k] = rx[k] / rms;
        norm_vec[SHAPE_HASH_POINTS + k] = ry[k] / rms;
        norm_vec[2 * SHAPE_HASH_POINTS + k] = rt[k] * 2.0;
    }
    if !norm_vec.iter().all(|v| v.is_finite()) {
        return None;
    }

    let mut hash: u64 = 0;
    for (row, row_bytes) in planes_bytes.chunks_exact(SHAPE_PLANES_COLS * 8).enumerate() {
        let mut dot = 0.0_f64;
        for (col, chunk) in row_bytes.chunks_exact(8).enumerate() {
            let w = f64::from_le_bytes([
                chunk[0], chunk[1], chunk[2], chunk[3],
                chunk[4], chunk[5], chunk[6], chunk[7],
            ]);
            dot += w * norm_vec[col];
        }
        if dot > 0.0 {
            hash |= 1u64 << row;
        }
    }
    Some(format!("{hash:016x}"))
}

#[inline]
fn extract_shape_float(py: Python<'_>, dict: &Bound<'_, PyDict>, key: &str) -> Option<f64> {
    let v = dict.get_item(key).ok().flatten()?;
    if v.is_none() {
        return None;
    }
    if v.is_instance_of::<PyBool>() {
        return Some(if v.extract::<bool>().ok()? { 1.0 } else { 0.0 });
    }
    if v.is_instance_of::<PyFloat>() || v.is_instance_of::<PyInt>() {
        return v.extract::<f64>().ok();
    }
    // Delegate str/bytes/Decimal/numpy scalars/custom __float__ to Python's float() constructor
    let py_float = py.get_type::<PyFloat>().call1((v,)).ok()?;
    py_float.extract::<f64>().ok()
}

pub fn trajectory_shape_hash_impl(
    py: Python<'_>,
    telemetry: &Bound<'_, PyAny>,
    planes_bytes: &Bound<'_, PyBytes>,
) -> PyResult<Option<String>> {
    let planes_slice = planes_bytes.as_bytes();
    if planes_slice.len() != SHAPE_PLANES_BYTES {
        return Err(PyValueError::new_err(
            "planes_bytes must contain 64 * 96 little-endian f64 values",
        ));
    }
    let Ok(dict) = telemetry.cast::<PyDict>() else {
        return Ok(None);
    };
    let Ok(Some(moves_any)) = dict.get_item("mouse_movements") else {
        return Ok(None);
    };
    let Ok(moves) = moves_any.cast::<PyList>() else {
        return Ok(None);
    };
    if moves.len() < SHAPE_HASH_MIN_POINTS {
        return Ok(None);
    }

    let limit = moves.len().min(MAX_POINTS);
    let mut valid_pts = Vec::with_capacity(limit);
    for i in 0..limit {
        let Ok(item) = moves.get_item(i) else {
            continue;
        };
        let Ok(m_dict) = item.cast::<PyDict>() else {
            continue;
        };
        let Some(x) = extract_shape_float(py, &m_dict, "x") else {
            continue;
        };
        let Some(y) = extract_shape_float(py, &m_dict, "y") else {
            continue;
        };
        let Some(t) = extract_shape_float(py, &m_dict, "t") else {
            continue;
        };
        if !x.is_finite() || !y.is_finite() || !t.is_finite() {
            continue;
        }
        if x.abs() > 1e7 || y.abs() > 1e7 {
            continue;
        }
        valid_pts.push((x, y, t));
    }

    Ok(compute_shape_hash(&valid_pts, planes_slice))
}

#[inline]
fn extract_strict_num(dict: &Bound<'_, PyDict>, key: &str) -> PyResult<Option<f64>> {
    let Some(v) = dict.get_item(key)? else {
        return Ok(None);
    };
    if v.is_instance_of::<PyBool>() {
        return Ok(None);
    }
    if v.is_instance_of::<PyFloat>() || v.is_instance_of::<PyInt>() {
        let f = v.extract::<f64>()?;
        return Ok(if f.is_finite() { Some(f) } else { None });
    }
    Ok(None)
}

fn fingerprint_i64(pts: &[(i64, i64, i64)], secret_key: &[u8]) -> Option<String> {
    if pts.len() < FP_MIN_POINTS {
        return None;
    }
    let mut path = 0.0_f64;
    let mut seen = [(0i64, 0i64, 0i64); FP_MIN_DISTINCT_DELTAS];
    let mut distinct = 0usize;
    let mut prev = pts[0];
    for &cur in &pts[1..] {
        let d = (cur.0 - prev.0, cur.1 - prev.1, cur.2 - prev.2);
        prev = cur;
        path += (d.0 as f64).hypot(d.1 as f64);
        if distinct < FP_MIN_DISTINCT_DELTAS && !seen[..distinct].contains(&d) {
            seen[distinct] = d;
            distinct += 1;
        }
    }
    if path < FP_MIN_PATH_PX || distinct < FP_MIN_DISTINCT_DELTAS {
        return None;
    }

    let mut mac = HmacSha256::new_from_slice(secret_key).ok()?;
    mac.update(FP_DOMAIN);
    let mut buf = [0u8; 80];
    prev = pts[0];
    for (idx, &cur) in pts[1..].iter().enumerate() {
        let dx = cur.0 - prev.0;
        let dy = cur.1 - prev.1;
        let dt = cur.2 - prev.2;
        prev = cur;
        let mut pos = 0usize;
        if idx > 0 {
            buf[pos] = b';';
            pos += 1;
        }
        pos += write_i128_ascii(&mut buf[pos..], dx as i128);
        buf[pos] = b',';
        pos += 1;
        pos += write_i128_ascii(&mut buf[pos..], dy as i128);
        buf[pos] = b',';
        pos += 1;
        pos += write_i128_ascii(&mut buf[pos..], dt as i128);
        mac.update(&buf[..pos]);
    }
    let digest = mac.finalize().into_bytes();
    let tag = u64::from_be_bytes([
        digest[0], digest[1], digest[2], digest[3],
        digest[4], digest[5], digest[6], digest[7],
    ]);
    Some(format!("t_{tag:016x}"))
}

fn fingerprint_i128(pts: &[(i128, i128, i128)], secret_key: &[u8]) -> Option<String> {
    if pts.len() < FP_MIN_POINTS {
        return None;
    }
    let mut path = 0.0_f64;
    let mut seen = [(0i128, 0i128, 0i128); FP_MIN_DISTINCT_DELTAS];
    let mut distinct = 0usize;
    let mut prev = pts[0];
    for &cur in &pts[1..] {
        let d = (cur.0 - prev.0, cur.1 - prev.1, cur.2 - prev.2);
        prev = cur;
        path += (d.0 as f64).hypot(d.1 as f64);
        if distinct < FP_MIN_DISTINCT_DELTAS && !seen[..distinct].contains(&d) {
            seen[distinct] = d;
            distinct += 1;
        }
    }
    if path < FP_MIN_PATH_PX || distinct < FP_MIN_DISTINCT_DELTAS {
        return None;
    }

    let mut mac = HmacSha256::new_from_slice(secret_key).ok()?;
    mac.update(FP_DOMAIN);
    let mut buf = [0u8; 136];
    prev = pts[0];
    for (idx, &cur) in pts[1..].iter().enumerate() {
        let dx = cur.0 - prev.0;
        let dy = cur.1 - prev.1;
        let dt = cur.2 - prev.2;
        prev = cur;
        let mut pos = 0usize;
        if idx > 0 {
            buf[pos] = b';';
            pos += 1;
        }
        pos += write_i128_ascii(&mut buf[pos..], dx);
        buf[pos] = b',';
        pos += 1;
        pos += write_i128_ascii(&mut buf[pos..], dy);
        buf[pos] = b',';
        pos += 1;
        pos += write_i128_ascii(&mut buf[pos..], dt);
        mac.update(&buf[..pos]);
    }
    let digest = mac.finalize().into_bytes();
    let tag = u64::from_be_bytes([
        digest[0], digest[1], digest[2], digest[3],
        digest[4], digest[5], digest[6], digest[7],
    ]);
    Some(format!("t_{tag:016x}"))
}

pub fn trajectory_fingerprint_impl(
    telemetry: &Bound<'_, PyAny>,
    secret_key: &Bound<'_, PyBytes>,
) -> PyResult<Option<String>> {
    let Ok(dict) = telemetry.cast::<PyDict>() else {
        return Ok(None);
    };
    let Ok(Some(moves_any)) = dict.get_item("mouse_movements") else {
        return Ok(None);
    };
    let Ok(moves) = moves_any.cast::<PyList>() else {
        return Ok(None);
    };
    if moves.len() < FP_MIN_POINTS {
        return Ok(None);
    }

    let limit = moves.len().min(MAX_POINTS);
    let mut pts_i64 = Vec::with_capacity(limit);
    let mut pts_f64: Option<Vec<(f64, f64, f64)>> = None;

    for i in 0..limit {
        let item = moves.get_item(i)?;
        let Ok(m_dict) = item.cast::<PyDict>() else {
            return Ok(None);
        };
        let Some(x) = extract_strict_num(&m_dict, "x")? else {
            return Ok(None);
        };
        let Some(y) = extract_strict_num(&m_dict, "y")? else {
            return Ok(None);
        };
        let Some(t) = extract_strict_num(&m_dict, "t")? else {
            return Ok(None);
        };

        let fx = (x + 0.5).floor();
        let fy = (y + 0.5).floor();
        let ft = (t + 0.5).floor();

        if let Some(ref mut fpts) = pts_f64 {
            if fx.abs() > I128_SAFE_COORD_BOUND
                || fy.abs() > I128_SAFE_COORD_BOUND
                || ft.abs() > I128_SAFE_COORD_BOUND
            {
                return Err(PyOverflowError::new_err("coordinate exceeds i128 range"));
            }
            fpts.push((fx, fy, ft));
        } else if fx.abs() > I64_SAFE_COORD_BOUND
            || fy.abs() > I64_SAFE_COORD_BOUND
            || ft.abs() > I64_SAFE_COORD_BOUND
        {
            if fx.abs() > I128_SAFE_COORD_BOUND
                || fy.abs() > I128_SAFE_COORD_BOUND
                || ft.abs() > I128_SAFE_COORD_BOUND
            {
                return Err(PyOverflowError::new_err("coordinate exceeds i128 range"));
            }
            let mut fpts = Vec::with_capacity(limit);
            for &(px, py, pt) in &pts_i64 {
                fpts.push((px as f64, py as f64, pt as f64));
            }
            fpts.push((fx, fy, ft));
            pts_f64 = Some(fpts);
        } else {
            pts_i64.push((fx as i64, fy as i64, ft as i64));
        }
    }

    let key_bytes = secret_key.as_bytes();
    if let Some(fpts) = pts_f64 {
        let pts_128: Vec<(i128, i128, i128)> = fpts
            .into_iter()
            .map(|(x, y, t)| (x as i128, y as i128, t as i128))
            .collect();
        Ok(fingerprint_i128(&pts_128, key_bytes))
    } else {
        Ok(fingerprint_i64(&pts_i64, key_bytes))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn sha256_nist_vectors() {
        use sha2::Digest;
        assert_eq!(
            hex(&Sha256::digest(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            hex(&Sha256::digest(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            hex(&Sha256::digest(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq")),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
    }

    #[test]
    fn hmac_sha256_rfc4231_vectors() {
        // Test Case 1
        let mut mac = HmacSha256::new_from_slice(&[0x0b; 20]).expect("valid key");
        mac.update(b"Hi There");
        assert_eq!(
            hex(&mac.finalize().into_bytes()),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );

        // Test Case 6 (key > 64 bytes)
        let mut mac_long = HmacSha256::new_from_slice(&[0xaa; 131]).expect("valid key");
        mac_long.update(b"Test Using Larger Than Block-Size Key - Hash Key First");
        assert_eq!(
            hex(&mac_long.finalize().into_bytes()),
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
        );
    }

    #[test]
    fn shape_hash_rejects_short_stationary_and_wrong_planes() {
        let pts: Vec<(f64, f64, f64)> = (0..20)
            .map(|i| (100.0 + i as f64 * 5.0, 200.0 + i as f64 * 3.0, 1000.0 + i as f64 * 16.0))
            .collect();
        assert!(compute_shape_hash(&pts[..9], &[0u8; SHAPE_PLANES_BYTES]).is_none());
        assert!(compute_shape_hash(&pts, &[0u8; 16]).is_none());

        let stationary: Vec<(f64, f64, f64)> = (0..15)
            .map(|i| (100.0, 100.0, 1000.0 + i as f64 * 16.0))
            .collect();
        assert!(compute_shape_hash(&stationary, &[0u8; SHAPE_PLANES_BYTES]).is_none());
    }

    #[test]
    fn shape_hash_produces_16_hex_chars_for_valid_trace() {
        let pts: Vec<(f64, f64, f64)> = (0..30)
            .map(|i| {
                (
                    100.0 + i as f64 * 8.0,
                    100.0 + (i as f64 * 0.4).sin() * 20.0 + i as f64 * 4.0,
                    1000.0 + i as f64 * 16.0,
                )
            })
            .collect();
        let mut planes = vec![0u8; SHAPE_PLANES_BYTES];
        for (idx, chunk) in planes.chunks_exact_mut(8).enumerate() {
            let val = if idx % 3 == 0 { 1.0_f64 } else { -0.5_f64 };
            chunk.copy_from_slice(&val.to_le_bytes());
        }
        let h = compute_shape_hash(&pts, &planes).expect("valid trace must hash");
        assert_eq!(h.len(), 16);
        assert!(h.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn fingerprint_handles_gates_and_translation_invariance() {
        let pts_a: Vec<(i64, i64, i64)> = (0..25)
            .map(|i| (100 + i * 7 + (i % 5), 200 + i * 5 + (i % 7), 1000 + i * 16 + (i % 3)))
            .collect();
        let pts_b: Vec<(i64, i64, i64)> = pts_a
            .iter()
            .map(|&(x, y, t)| (x + 500, y - 300, t + 1_700_000_000_000))
            .collect();
        let fp_a = fingerprint_i64(&pts_a, b"secret").expect("valid fp");
        let fp_b = fingerprint_i64(&pts_b, b"secret").expect("translated fp");
        assert_eq!(fp_a, fp_b);
        assert!(fp_a.starts_with("t_") && fp_a.len() == 18);

        // Constant delta fails distinctness gate
        let linear: Vec<(i64, i64, i64)> = (0..30).map(|i| (i * 10, i * 10, i * 16)).collect();
        assert!(fingerprint_i64(&linear, b"secret").is_none());

        // Short path fails path gate
        let tiny: Vec<(i64, i64, i64)> = (0..30).map(|i| (i % 3, i % 2, i * 16)).collect();
        assert!(fingerprint_i64(&tiny, b"secret").is_none());
    }

    #[test]
    fn write_i128_ascii_handles_extremes() {
        let mut buf = [0u8; 48];
        let n0 = write_i128_ascii(&mut buf, 0);
        assert_eq!(&buf[..n0], b"0");
        let n_neg = write_i128_ascii(&mut buf, -42);
        assert_eq!(&buf[..n_neg], b"-42");
        let n_min = write_i128_ascii(&mut buf, i64::MIN as i128);
        assert_eq!(&buf[..n_min], b"-9223372036854775808");
    }
}
