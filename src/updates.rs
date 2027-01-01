//! Update scheduling policy. No network transport or background scheduler is bundled.
use std::time::Duration;
pub const CHECK_INTERVAL: Duration = Duration::from_secs(3600);
pub const MAX_RETRY: Duration = Duration::from_secs(3600);
pub const MAX_AGE: Duration = Duration::from_secs(86400);
#[derive(Debug, PartialEq, Eq)]
pub enum Health { Unconfigured, Unknown, Fresh, Stale }
#[derive(Debug, Default)]
pub struct UpdatePolicy {
    last_verified: Option<Duration>,
    next_check: Duration,
    failures: u32,
}
impl UpdatePolicy {
    pub fn due(&self, elapsed: Duration) -> bool { elapsed >= self.next_check }
    pub fn health(&self, configured: bool, elapsed: Duration) -> Health {
        if !configured { return Health::Unconfigured; }
        match self.last_verified {
            None => Health::Unknown,
            Some(t) if elapsed.checked_sub(t).is_some_and(|age| age < MAX_AGE) => Health::Fresh,
            _ => Health::Stale,
        }
    }
    /// Call only after the trusted source adapter confirms authenticity and freshness.
    /// This method is a scheduling input, not a cryptographic verifier.
    pub fn record_verified(&mut self, elapsed: Duration) {
        self.last_verified = Some(elapsed);
        self.failures = 0;
        self.next_check = elapsed.saturating_add(CHECK_INTERVAL);
    }
    pub fn record_failure(&mut self, elapsed: Duration) {
        self.failures = self.failures.saturating_add(1);
        let delay = Duration::from_secs(60 * (1u64 << self.failures.saturating_sub(1).min(6))).min(MAX_RETRY);
        self.next_check = elapsed.saturating_add(delay);
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn starts_unconfigured() {
        let p = UpdatePolicy::default();
        assert!(p.due(Duration::ZERO));
        assert_eq!(p.health(false, Duration::ZERO), Health::Unconfigured);
        assert_eq!(p.health(true, Duration::ZERO), Health::Unknown);
    }
    #[test] fn verified_expires() {
        let mut p = UpdatePolicy::default();
        p.record_verified(Duration::ZERO);
        assert_eq!(p.health(true, Duration::ZERO), Health::Fresh);
        assert_eq!(p.health(true, MAX_AGE), Health::Stale);
        assert!(!p.due(Duration::ZERO));
        assert!(p.due(CHECK_INTERVAL));
    }
    #[test] fn failures_do_not_refresh() {
        let mut p = UpdatePolicy::default();
        p.record_verified(Duration::ZERO);
        p.record_failure(MAX_AGE);
        assert_eq!(p.health(true, MAX_AGE), Health::Stale);
        assert!(!p.due(MAX_AGE));
        assert!(p.due(MAX_AGE + Duration::from_secs(60)));
    }
    #[test] fn retry_is_bounded() {
        let mut p = UpdatePolicy::default();
        for _ in 0..100 { p.record_failure(Duration::ZERO); }
        assert!(p.due(MAX_RETRY));
    }
}
