//! Token-bucket async bandwidth rate limiter and byte counters for uploads/downloads.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

struct BucketState {
    tokens: f64,
    last_refill: Instant,
}

/// Token-bucket bandwidth rate limiter (bytes/sec). A rate of `0` means unlimited.
/// Uses a fast synchronous `std::sync::Mutex` (never held across `.await`) so hot paths can
/// take a zero-async-overhead fast path via [`RateLimiter::try_acquire_now`].
pub struct RateLimiter {
    rate_bps: AtomicU64,
    total_bytes: AtomicU64,
    bucket: Mutex<BucketState>,
    rate_changed: tokio::sync::Notify,
}

impl RateLimiter {
    pub fn new(rate_bps: u64) -> Self {
        let initial = if rate_bps == 0 {
            0.0
        } else {
            (rate_bps as f64).max(65_536.0)
        };
        Self {
            rate_bps: AtomicU64::new(rate_bps),
            total_bytes: AtomicU64::new(0),
            bucket: Mutex::new(BucketState {
                tokens: initial,
                last_refill: Instant::now(),
            }),
            rate_changed: tokio::sync::Notify::new(),
        }
    }

    pub fn rate_bps(&self) -> u64 {
        self.rate_bps.load(Ordering::Relaxed)
    }

    pub fn set_rate_bps(&self, rate_bps: u64) {
        let prev = self.rate_bps.swap(rate_bps, Ordering::Relaxed);
        if prev != rate_bps {
            let mut state = self.bucket.lock().unwrap_or_else(|e| e.into_inner());
            let now = Instant::now();
            if prev == 0 && rate_bps > 0 {
                // Transitioning from unlimited to capped: do not credit idle elapsed time since
                // the previous capped era as a fresh full burst.
                state.last_refill = now;
                let max_burst = (rate_bps as f64).max(65_536.0);
                state.tokens = state.tokens.min(max_burst);
            } else if rate_bps > 0 {
                let max_burst = (rate_bps as f64).max(65_536.0);
                state.tokens = state.tokens.min(max_burst);
            }
            drop(state);
            if rate_bps == 0 || rate_bps > prev {
                self.rate_changed.notify_waiters();
            }
        }
    }

    pub fn total_bytes(&self) -> u64 {
        self.total_bytes.load(Ordering::Relaxed)
    }

    /// Non-blocking zero-async fast path: returns `true` and accounts `bytes` immediately if
    /// unlimited or sufficient tokens are available right now; returns `false` without mutating
    /// counters if the caller must sleep via [`RateLimiter::acquire`].
    pub fn try_acquire_now(&self, bytes: usize) -> bool {
        let rate = self.rate_bps.load(Ordering::Relaxed);
        if rate == 0 || bytes == 0 {
            self.total_bytes.fetch_add(bytes as u64, Ordering::Relaxed);
            return true;
        }
        let need = bytes as f64;
        // Uniform bucket ceiling independent of caller request size so concurrent small callers
        // never truncate the bucket below another caller's threshold.
        let max_burst = (rate as f64).max(65_536.0);
        let mut state = self.bucket.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        let elapsed = now
            .saturating_duration_since(state.last_refill)
            .as_secs_f64();
        state.tokens = (state.tokens + elapsed * rate as f64).min(max_burst);
        state.last_refill = now;
        if state.tokens >= need {
            state.tokens -= need;
            self.total_bytes.fetch_add(bytes as u64, Ordering::Relaxed);
            true
        } else {
            false
        }
    }

    /// Whether demand is at or near the configured rate: after refilling, less than a quarter
    /// of the burst is left. Always `false` when unlimited. Consumes nothing.
    pub fn is_contended(&self) -> bool {
        let rate = self.rate_bps.load(Ordering::Relaxed);
        if rate == 0 {
            return false;
        }
        let max_burst = (rate as f64).max(65_536.0);
        let mut state = self.bucket.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        let elapsed = now
            .saturating_duration_since(state.last_refill)
            .as_secs_f64();
        state.tokens = (state.tokens + elapsed * rate as f64).min(max_burst);
        state.last_refill = now;
        state.tokens < max_burst / 4.0
    }

    /// Consume `bytes` from the bucket, sleeping asynchronously if needed to honor `rate_bps`.
    /// Chunks waits into `<= 65_536`-byte steps and drains partial tokens on wake so large
    /// batches (e.g., 256 KiB upload or 1 MiB download batches) never livelock or starve
    /// against concurrent small callers even when `bytes > rate_bps`.
    pub async fn acquire(&self, bytes: usize) {
        if self.try_acquire_now(bytes) {
            return;
        }
        if bytes == 0 {
            return;
        }
        self.acquire_chunked(bytes, true).await;
    }

    /// Consume `bytes` from the token bucket without incrementing `total_bytes` telemetry
    /// (used to pace internal CPU/disk work such as uncached BEP-52 leaf hashing).
    /// Chunks waits into `<= 65_536`-byte steps and drains partial tokens on wake so large
    /// charges never livelock against concurrent small uploaders.
    pub async fn acquire_uncounted(&self, bytes: usize) {
        if bytes == 0 || self.rate_bps.load(Ordering::Relaxed) == 0 {
            return;
        }
        self.acquire_chunked(bytes, false).await;
    }

    async fn acquire_chunked(&self, bytes: usize, count_telemetry: bool) {
        const MAX_STEP_BYTES: usize = 65_536;
        let mut remaining = bytes;
        while remaining > 0 {
            let rate = self.rate_bps.load(Ordering::Relaxed);
            if rate == 0 {
                if count_telemetry {
                    self.total_bytes
                        .fetch_add(remaining as u64, Ordering::Relaxed);
                }
                return;
            }
            let step = remaining.min(MAX_STEP_BYTES);
            let need = step as f64;
            let max_burst = (rate as f64).max(MAX_STEP_BYTES as f64);
            let sleep_for = {
                let mut state = self.bucket.lock().unwrap_or_else(|e| e.into_inner());
                let now = Instant::now();
                let elapsed = now
                    .saturating_duration_since(state.last_refill)
                    .as_secs_f64();
                state.tokens = (state.tokens + elapsed * rate as f64).min(max_burst);
                state.last_refill = now;
                if state.tokens >= need {
                    state.tokens -= need;
                    remaining -= step;
                    if count_telemetry {
                        self.total_bytes.fetch_add(step as u64, Ordering::Relaxed);
                    }
                    continue;
                }
                if state.tokens >= 1.0 {
                    let take = (state.tokens.floor() as usize).min(step);
                    state.tokens -= take as f64;
                    remaining -= take;
                    if count_telemetry {
                        self.total_bytes.fetch_add(take as u64, Ordering::Relaxed);
                    }
                    if remaining == 0 {
                        return;
                    }
                }
                let next_need = remaining.min(MAX_STEP_BYTES) as f64;
                let deficit = (next_need - state.tokens).max(1.0);
                Duration::from_secs_f64((deficit / rate as f64).max(0.002))
            };
            let notified = self.rate_changed.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.rate_bps.load(Ordering::Relaxed) != rate {
                continue;
            }
            tokio::select! {
                _ = tokio::time::sleep(sleep_for) => {}
                _ = notified => {}
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    #[tokio::test]
    async fn unlimited_tracks_bytes_without_sleeping() {
        let rl = RateLimiter::new(0);
        let start = Instant::now();
        rl.acquire(1024 * 1024).await;
        assert_eq!(rl.total_bytes(), 1024 * 1024);
        assert!(start.elapsed() < Duration::from_millis(200));
    }

    #[test]
    fn contention_means_the_bucket_is_running_low() {
        let unlimited = RateLimiter::new(0);
        assert!(!unlimited.is_contended());
        let limited = RateLimiter::new(1_000_000);
        assert!(!limited.is_contended());
        assert!(limited.try_acquire_now(700_000));
        assert!(!limited.is_contended());
        assert!(limited.try_acquire_now(100_000));
        assert!(limited.is_contended());
    }

    #[tokio::test]
    async fn limited_throttles_after_burst() {
        // 100 KB/s rate -> burst = 100 KB; acquiring 120 KB should wait ~200ms
        let rl = RateLimiter::new(100_000);
        rl.acquire(100_000).await;
        let start = Instant::now();
        rl.acquire(20_000).await;
        assert!(start.elapsed() >= Duration::from_millis(120));
        assert_eq!(rl.total_bytes(), 120_000);
    }

    #[tokio::test]
    async fn acquire_uncounted_paces_without_inflating_total_bytes_or_livelocking() {
        // 200 KB/s rate: drain initial burst first, then race a large 160 KB uncounted
        // compute charge against concurrent 16 KiB real uploaders. The uncounted charge
        // must finish without livelocking and must NEVER inflate `total_bytes()`.
        let rl = Arc::new(RateLimiter::new(200_000));
        rl.acquire(200_000).await;
        assert_eq!(rl.total_bytes(), 200_000);

        let rl_small = rl.clone();
        let small_uploader = tokio::spawn(async move {
            for _ in 0..8 {
                rl_small.acquire(16_384).await;
            }
        });

        let rl_big = rl.clone();
        let start = Instant::now();
        tokio::time::timeout(Duration::from_secs(5), rl_big.acquire_uncounted(160_000))
            .await
            .expect("large acquire_uncounted charge must not livelock against small uploaders");
        let elapsed = start.elapsed();
        small_uploader.await.unwrap();

        // Both real small uploads (8 * 16 KiB = 131_072 B) and the 160_000 B uncounted charge
        // shared the 200 KB/s bucket, so total elapsed time must reflect real pacing, while
        // `total_bytes()` records ONLY real counted transfers.
        assert!(
            elapsed >= Duration::from_millis(400),
            "acquire_uncounted must still honor bucket pacing (elapsed={elapsed:?})"
        );
        assert_eq!(
            rl.total_bytes(),
            200_000 + 8 * 16_384,
            "acquire_uncounted must never inflate total_bytes telemetry"
        );
    }

    #[tokio::test]
    async fn large_acquire_does_not_livelock_against_small_callers_below_batch_rate() {
        // 120 KB/s rate < 256 KiB batch: previously a concurrent 16 KiB caller truncated
        // `state.tokens` to `120_000.0`, permanently livelocking `acquire(262_144)`.
        let rl = Arc::new(RateLimiter::new(120_000));
        rl.acquire(120_000).await;

        let rl_small = rl.clone();
        let small = tokio::spawn(async move {
            for _ in 0..8 {
                rl_small.acquire(16_384).await;
            }
        });

        let rl_big = rl.clone();
        tokio::time::timeout(Duration::from_secs(6), rl_big.acquire(262_144))
            .await
            .expect("large acquire (> rate_bps) must not livelock against small callers");
        small.await.unwrap();
        assert_eq!(rl.total_bytes(), 120_000 + 262_144 + 8 * 16_384);
    }
}
