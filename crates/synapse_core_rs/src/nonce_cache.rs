use std::collections::hash_map::RandomState;
use std::collections::{HashMap, HashSet};
use std::hash::{BuildHasher, Hasher};
use std::sync::RwLock;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub const DEFAULT_MAX_BUCKET_NONCES: usize = 1_000_000;
pub const DEFAULT_MAX_IP_BANS: usize = 100_000;

/// Two-Bucket (Çift Kova) In-Memory Nonce Cache & L1 IP Ban Engine
/// Provides sub-microsecond O(1) Replay Attack protection and zero-disk IP ban checking.
/// Memory-bounded: stores fixed 128-bit digests instead of unbounded strings, and enforces hard caps.
pub struct StateEngine {
    // 128-bit digest keys created once per StateEngine
    hasher_state_1: RandomState,
    hasher_state_2: RandomState,

    // Nonce Buckets: store 128-bit (u128) digests instead of String
    //
    // COLLISION PROBABILITY & SAFETY NOTE:
    // A 128-bit digest generated from two independent SipHash-1-3 keys has a collision
    // probability of ~ 1 / 2^128. For 1,000,000 nonces in a single bucket, the birthday bound
    // collision chance is ~ (10^6)^2 / (2 * 2^128) ≈ 1.47 * 10^-27, which is astronomically
    // negligible. Even in the virtually impossible event of a collision, it merely produces
    // a false 'seen' (rejecting as a replay attack), never an unauthorized bypass.
    current_bucket: HashSet<u128>,
    previous_bucket: HashSet<u128>,
    last_rotation: Instant,
    window_duration: Duration,
    max_bucket_nonces: usize,
    capacity_dropped_nonces: usize,

    // L1 In-Memory IP Ban Cache (IP -> expires_at_epoch_sec)
    ip_bans: HashMap<String, u64>,
    max_ip_bans: usize,
    capacity_dropped_bans: usize,
}

impl StateEngine {
    pub fn new(window_secs: u64) -> Self {
        Self::with_duration(Duration::from_secs(window_secs))
    }

    pub fn with_duration(duration: Duration) -> Self {
        Self {
            hasher_state_1: RandomState::new(),
            hasher_state_2: RandomState::new(),
            current_bucket: HashSet::with_capacity(8192),
            previous_bucket: HashSet::with_capacity(8192),
            last_rotation: Instant::now(),
            window_duration: duration,
            max_bucket_nonces: DEFAULT_MAX_BUCKET_NONCES,
            capacity_dropped_nonces: 0,
            ip_bans: HashMap::with_capacity(1024),
            max_ip_bans: DEFAULT_MAX_IP_BANS,
            capacity_dropped_bans: 0,
        }
    }

    #[inline]
    pub fn compute_nonce_digest(&self, nonce: &str) -> u128 {
        let mut h1 = self.hasher_state_1.build_hasher();
        h1.write(nonce.as_bytes());
        let part1 = h1.finish();

        let mut h2 = self.hasher_state_2.build_hasher();
        h2.write(nonce.as_bytes());
        let part2 = h2.finish();

        ((part1 as u128) << 64) | (part2 as u128)
    }

    pub fn set_capacity_limits(&mut self, max_bucket_nonces: usize, max_ip_bans: usize) {
        self.max_bucket_nonces = max_bucket_nonces;
        self.max_ip_bans = max_ip_bans;
    }

    /// Rotate buckets if the time window has elapsed.
    /// Drops the old previous bucket in O(1) time without iterating or disk locks.
    fn maybe_rotate(&mut self) {
        if self.last_rotation.elapsed() >= self.window_duration {
            self.previous_bucket = std::mem::replace(
                &mut self.current_bucket,
                HashSet::with_capacity(8192),
            );
            self.last_rotation = Instant::now();

            // Evict expired IP bans from memory to prevent memory bloat / OOM
            let now_epoch = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            self.ip_bans.retain(|_, &mut exp| exp > now_epoch);
        }
    }

    /// Records a nonce.
    /// Returns true if this is the first time the nonce is seen (VALID).
    /// Returns false if already consumed in current or previous bucket (REPLAY ATTACK).
    pub fn consume_nonce(&mut self, nonce: &str) -> bool {
        self.maybe_rotate();

        let digest = self.compute_nonce_digest(nonce);

        // 1. Check if present in either bucket
        if self.current_bucket.contains(&digest) || self.previous_bucket.contains(&digest) {
            return false;
        }

        // 2. Hard capacity cap check
        if self.current_bucket.len() >= self.max_bucket_nonces {
            // Bucket full: do not insert, count drop in stats, and return true (fresh)
            // so Python falls through to authoritative SQLite/Redis disk check.
            self.capacity_dropped_nonces += 1;
            return true;
        }

        // 3. Insert into current bucket
        self.current_bucket.insert(digest);
        true
    }

    /// Checks if an IP is currently banned in the L1 In-Memory Cache.
    pub fn is_ip_banned(&self, ip: &str, now_epoch: u64) -> bool {
        if let Some(&expires_at) = self.ip_bans.get(ip) {
            if now_epoch < expires_at {
                return true;
            }
        }
        false
    }

    /// Bans an IP in the L1 In-Memory Cache until expires_at_epoch.
    pub fn ban_ip(&mut self, ip: &str, expires_at_epoch: u64) {
        // If already present, update expiration
        if let Some(exp) = self.ip_bans.get_mut(ip) {
            *exp = expires_at_epoch;
            return;
        }

        // If at or over capacity, evict expired entries first
        if self.ip_bans.len() >= self.max_ip_bans {
            let now_epoch = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            self.ip_bans.retain(|_, &mut exp| exp > now_epoch);
        }

        // If still full after evicting expired entries, skip insert (still persisted on disk)
        if self.ip_bans.len() >= self.max_ip_bans {
            self.capacity_dropped_bans += 1;
            return;
        }

        self.ip_bans.insert(ip.to_string(), expires_at_epoch);
    }

    /// Removes an IP from the L1 In-Memory Cache.
    pub fn unban_ip(&mut self, ip: &str) {
        self.ip_bans.remove(ip);
    }

    /// Hydrates the L1 cache from SQLite on cold-start/restart.
    pub fn hydrate_bans(&mut self, bans: Vec<(String, u64)>) {
        let now_epoch = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        for (ip, expires_at) in bans {
            if expires_at > now_epoch {
                self.ban_ip(&ip, expires_at);
            }
        }
    }

    /// Clears both buckets and all IP bans (used for tests or admin reset).
    pub fn clear_all(&mut self) {
        self.current_bucket.clear();
        self.previous_bucket.clear();
        self.ip_bans.clear();
        self.capacity_dropped_nonces = 0;
        self.capacity_dropped_bans = 0;
        self.last_rotation = Instant::now();
    }

    /// Returns statistics for telemetry/benchmarks:
    /// (current_nonces, previous_nonces, active_bans, capacity_dropped_nonces, capacity_dropped_bans)
    pub fn get_stats(&self) -> (usize, usize, usize, usize, usize) {
        let now_epoch = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        let active_bans = self
            .ip_bans
            .values()
            .filter(|&&exp| exp > now_epoch)
            .count();

        (
            self.current_bucket.len(),
            self.previous_bucket.len(),
            active_bans,
            self.capacity_dropped_nonces,
            self.capacity_dropped_bans,
        )
    }
}

// Global thread-safe singleton
static GLOBAL_ENGINE: RwLock<Option<StateEngine>> = RwLock::new(None);

fn with_engine_write<F, R>(f: F) -> R
where
    F: FnOnce(&mut StateEngine) -> R,
{
    let mut lock = GLOBAL_ENGINE.write().expect("RwLock write poisoned");
    if lock.is_none() {
        *lock = Some(StateEngine::new(60)); // 60-second default rotation
    }
    f(lock.as_mut().unwrap())
}

fn with_engine_read<F, R>(f: F) -> R
where
    F: FnOnce(&StateEngine) -> R,
{
    // Fast path: try read lock
    {
        let lock = GLOBAL_ENGINE.read().expect("RwLock read poisoned");
        if let Some(ref engine) = *lock {
            return f(engine);
        }
    }
    // Cold path: initialize
    with_engine_write(|engine| f(engine))
}

// Exported high-level functions for PyO3
pub fn consume_nonce_global(nonce: &str) -> bool {
    with_engine_write(|engine| engine.consume_nonce(nonce))
}

pub fn is_ip_banned_global(ip: &str) -> bool {
    let now_epoch = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    with_engine_read(|engine| engine.is_ip_banned(ip, now_epoch))
}

pub fn ban_ip_global(ip: &str, duration_sec: u64) {
    let expires_at = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
        + duration_sec;
    with_engine_write(|engine| engine.ban_ip(ip, expires_at));
}

pub fn unban_ip_global(ip: &str) {
    with_engine_write(|engine| engine.unban_ip(ip));
}

pub fn hydrate_bans_global(bans: Vec<(String, u64)>) {
    with_engine_write(|engine| engine.hydrate_bans(bans));
}

pub fn clear_all_global() {
    with_engine_write(|engine| engine.clear_all());
}

pub fn get_stats_global() -> (usize, usize, usize, usize, usize) {
    with_engine_read(|engine| engine.get_stats())
}

pub fn set_capacity_limits_global(max_bucket_nonces: usize, max_ip_bans: usize) {
    with_engine_write(|engine| engine.set_capacity_limits(max_bucket_nonces, max_ip_bans));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_two_bucket_deduplication() {
        let mut engine = StateEngine::new(60);
        let n1 = "4f8a1234567890abcdef1234567890ab";
        let n2 = "5e9b1234567890abcdef1234567890cd";

        // First consume succeeds
        assert!(engine.consume_nonce(n1));
        assert!(engine.consume_nonce(n2));

        // Replay fails
        assert!(!engine.consume_nonce(n1));
        assert!(!engine.consume_nonce(n2));
    }

    #[test]
    fn test_bucket_rotation() {
        let mut engine = StateEngine::with_duration(Duration::from_millis(40));
        let n1 = "token_period_1";
        assert!(engine.consume_nonce(n1));
        assert!(!engine.consume_nonce(n1)); // Immediate replay fails

        // Sleep 50ms: triggers 1st rotation. n1 moves to previous_bucket
        std::thread::sleep(Duration::from_millis(50));
        let n2 = "token_period_2";
        assert!(engine.consume_nonce(n2)); // n2 in current_bucket

        // n1 is still in previous_bucket, so replay still fails!
        assert!(!engine.consume_nonce(n1));

        // Sleep 50ms: triggers 2nd rotation. n2 moves to previous_bucket, n1 is evicted!
        std::thread::sleep(Duration::from_millis(50));
        let n3 = "token_period_3";
        assert!(engine.consume_nonce(n3));

        // n2 is in previous_bucket, so replay fails
        assert!(!engine.consume_nonce(n2));
        // n1 was completely evicted after 2 full rotations, so it is treated as fresh
        assert!(engine.consume_nonce(n1));
    }

    #[test]
    fn test_l1_ip_ban() {
        let mut engine = StateEngine::new(60);
        let ip = "192.168.1.100";

        assert!(!engine.is_ip_banned(ip, 1000));

        // Ban until 2000
        engine.ban_ip(ip, 2000);
        assert!(engine.is_ip_banned(ip, 1000));
        assert!(engine.is_ip_banned(ip, 1999));
        assert!(!engine.is_ip_banned(ip, 2000)); // Expired

        // Unban
        engine.unban_ip(ip);
        assert!(!engine.is_ip_banned(ip, 1500));
    }

    #[test]
    fn test_cap_reached_skips_insert_and_counts_in_stats() {
        let mut engine = StateEngine::new(60);
        engine.set_capacity_limits(3, 10);

        assert!(engine.consume_nonce("nonce_1"));
        assert!(engine.consume_nonce("nonce_2"));
        assert!(engine.consume_nonce("nonce_3"));

        // Capacity reached: 4th nonce returns true (so Python falls through to DB),
        // but is NOT stored in current_bucket, and capacity_dropped_nonces is incremented.
        assert!(engine.consume_nonce("nonce_4"));
        assert!(engine.consume_nonce("nonce_5"));

        let (curr, _, _, dropped_nonces, _) = engine.get_stats();
        assert_eq!(curr, 3, "Bucket should cap at 3 nonces");
        assert_eq!(dropped_nonces, 2, "2 nonces should be counted as dropped");

        // Stored nonces still reject replays
        assert!(!engine.consume_nonce("nonce_1"));
        assert!(!engine.consume_nonce("nonce_2"));
        assert!(!engine.consume_nonce("nonce_3"));
    }

    #[test]
    fn test_expired_bans_evicted_before_skipping() {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        let mut engine = StateEngine::new(60);
        engine.set_capacity_limits(100, 2);

        // Add 2 bans: ip1 expires at epoch now + 100, ip2 expires at epoch now + 300
        engine.ban_ip("10.0.0.1", now + 100);
        engine.ban_ip("10.0.0.2", now + 300);

        let (_, _, active, _, dropped_bans) = engine.get_stats();
        assert_eq!(active, 2);
        assert_eq!(dropped_bans, 0);

        // If time advances past epoch, adding ip3 should evict ip1 first
        // and successfully insert ip3 without dropping
        let mut engine_small = StateEngine::new(60);
        engine_small.set_capacity_limits(100, 2);
        // Expiration in the past (1 is in the past)
        engine_small.ban_ip("1.1.1.1", 1);
        engine_small.ban_ip("2.2.2.2", now + 99999);

        // Capacity is 2. Inserting 3.3.3.3 will evict 1.1.1.1 (expired) and succeed
        engine_small.ban_ip("3.3.3.3", now + 99999);
        let (_, _, active_small, _, dropped_small) = engine_small.get_stats();
        assert_eq!(active_small, 2, "Active bans should be 2 after evicting expired");
        assert_eq!(dropped_small, 0, "No ban should be dropped because one was evicted");

        // Now both active bans are unexpired. Inserting 4.4.4.4 will hit cap and be dropped
        engine_small.ban_ip("4.4.4.4", now + 99999);
        let (_, _, _, _, dropped_after) = engine_small.get_stats();
        assert_eq!(dropped_after, 1, "4th ban should be dropped due to cap");
    }

    #[test]
    fn test_very_long_nonce_strings_take_constant_memory() {
        let mut engine = StateEngine::new(60);

        let short_nonce = "abc";
        let long_nonce = "x".repeat(100_000);

        // Digest is always u128 (16 bytes)
        assert_eq!(std::mem::size_of::<u128>(), 16);

        let d1 = engine.compute_nonce_digest(short_nonce);
        let d2 = engine.compute_nonce_digest(&long_nonce);
        assert_ne!(d1, d2);

        // Replay of long nonce still works flawlessly
        assert!(engine.consume_nonce(&long_nonce));
        assert!(!engine.consume_nonce(&long_nonce));
    }
}
