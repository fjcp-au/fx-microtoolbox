//! A clock for audit durations that keeps counting while the Mac sleeps (191031).
//!
//! `std::time::Instant` reads `CLOCK_UPTIME_RAW` on macOS, which stops in sleep, so a duration
//! timed with it reads short when the Mac slept inside the call.

use std::time::Duration;

/// `CLOCK_MONOTONIC` counts sleep on macOS; on Linux it stops in suspend, so `CLOCK_BOOTTIME` is used there
#[cfg(target_os = "linux")]
const CLOCK: libc::clockid_t = libc::CLOCK_BOOTTIME;
#[cfg(not(target_os = "linux"))]
const CLOCK: libc::clockid_t = libc::CLOCK_MONOTONIC;

/// a point on a clock that keeps counting while the Mac sleeps, for a duration that is wall time
#[derive(Clone, Copy, Debug)]
pub struct WallInstant(Duration);

impl WallInstant {
    /// now; `Duration::ZERO` if the clock cannot be read (it fails only for a bad clock id)
    pub fn now() -> Self {
        let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
        // SAFETY: `ts` is a valid, writable timespec for the call
        let ok = unsafe { libc::clock_gettime(CLOCK, &mut ts) } == 0;
        if !ok {
            return Self(Duration::ZERO);
        }
        let secs = u64::try_from(ts.tv_sec).unwrap_or(0);
        let nanos = u32::try_from(ts.tv_nsec).unwrap_or(0);
        Self(Duration::new(secs, nanos))
    }

    /// the time since this point; never negative
    pub fn elapsed(&self) -> Duration {
        Self::now().0.saturating_sub(self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn it_reads_a_clock_that_moves_forward() {
        let start = WallInstant::now();
        assert!(start.0 > Duration::ZERO, "the clock could not be read");
        std::thread::sleep(Duration::from_millis(20));
        let elapsed = start.elapsed();
        assert!(elapsed >= Duration::from_millis(20), "{elapsed:?}");
        assert!(elapsed < Duration::from_secs(5), "{elapsed:?}");
    }
}
