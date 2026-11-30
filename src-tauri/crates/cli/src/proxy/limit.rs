//! The rate limit: a token bucket per grant.

use std::collections::HashMap;
use std::time::Instant;

use http::StatusCode;

use super::{Refusal, State, RATE_PER_MINUTE};

/// One token from the grant's bucket, or 429 saying when one is back, and
/// whether one was taken. A bucket is made only for a grant id the host has
/// `accepted` — one a placeholder just resolved under — so an id the caller
/// made up never takes a place in the map. Before the resolve, a grant with
/// no bucket yet takes nothing, and its first token is taken once the
/// resolve has proved it real; a grant that has one is held to it before
/// anything is resolved under it again.
pub(super) fn take_token(state: &State, grant: &str, accepted: bool) -> Result<bool, Refusal> {
    let mut buckets = state.buckets.lock().unwrap_or_else(|e| e.into_inner());
    buckets
        .take(grant, accepted, Instant::now())
        .map_err(|secs| Refusal {
            retry_after_secs: Some(secs),
            ..Refusal::new(
                StatusCode::TOO_MANY_REQUESTS,
                "rate_limited",
                format!("at most {RATE_PER_MINUTE} requests a minute under one grant"),
            )
        })
}

/// The grants' buckets. A bucket that has refilled to the brim says nothing
/// a new one would not — a grant with none starts full — so every take first
/// forgets the full ones: the map holds only the grants a token was taken
/// under in the last [`RATE_PER_MINUTE`] seconds, the time an emptied bucket
/// takes to refill, however long the proxy runs and however many grants pass
/// through it. A sweep is a walk of the map, which that bound keeps short.
#[derive(Default)]
pub(super) struct Buckets(pub(super) HashMap<String, Bucket>);

impl Buckets {
    /// One token from `grant`'s bucket at `now` — whether one was taken, or
    /// in how many whole seconds one will be there (see [`take_token`]).
    fn take(&mut self, grant: &str, accepted: bool, now: Instant) -> Result<bool, u64> {
        self.0.retain(|_, bucket| !bucket.is_full_at(now));
        let bucket = match self.0.get_mut(grant) {
            Some(bucket) => bucket,
            None if accepted => self
                .0
                .entry(grant.to_string())
                .or_insert_with(|| Bucket::full_at(now)),
            None => return Ok(false),
        };
        bucket.take(now).map(|()| true)
    }
}

/// A token bucket: [`RATE_PER_MINUTE`] deep, refilled one a second.
pub(super) struct Bucket {
    tokens: f64,
    at: Instant,
}

impl Bucket {
    fn full_at(at: Instant) -> Self {
        Self {
            tokens: RATE_PER_MINUTE as f64,
            at,
        }
    }

    /// What the bucket holds at `now`, refilled since it was last taken from.
    fn tokens_at(&self, now: Instant) -> f64 {
        let refill = now.saturating_duration_since(self.at).as_secs_f64();
        (self.tokens + refill).min(RATE_PER_MINUTE as f64)
    }

    fn is_full_at(&self, now: Instant) -> bool {
        self.tokens_at(now) >= RATE_PER_MINUTE as f64
    }

    /// Take one, or say in how many whole seconds one will be there.
    fn take(&mut self, now: Instant) -> Result<(), u64> {
        self.tokens = self.tokens_at(now);
        self.at = now;
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            Ok(())
        } else {
            Err((1.0 - self.tokens).ceil().max(1.0) as u64)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_bucket_holds_sixty_and_refills_one_a_second() {
        let start = Instant::now();
        let mut bucket = Bucket {
            tokens: RATE_PER_MINUTE as f64,
            at: start,
        };
        for _ in 0..RATE_PER_MINUTE {
            assert_eq!(bucket.take(start), Ok(()));
        }
        assert_eq!(bucket.take(start), Err(1));
        assert_eq!(
            bucket.take(start + std::time::Duration::from_millis(1500)),
            Ok(())
        );
        assert_eq!(
            bucket.take(start + std::time::Duration::from_millis(1500)),
            Err(1)
        );
        assert_eq!(
            bucket.take(start + std::time::Duration::from_secs(1000)),
            Ok(())
        );
        assert_eq!(bucket.tokens, (RATE_PER_MINUTE - 1) as f64);
    }

    // The map forgets a grant once its bucket has refilled, and never sooner:
    // within the window the limit still holds, across a sweep and for a
    // grant only ever seen before the resolve.
    #[test]
    fn a_bucket_is_forgotten_once_it_has_refilled_and_not_before() {
        use std::time::Duration;
        let start = Instant::now();
        let at = |secs: u64| start + Duration::from_secs(secs);
        let mut buckets = Buckets::default();
        assert_eq!(buckets.take("made-up", false, start), Ok(false));
        assert!(buckets.0.is_empty(), "an id never accepted takes no place");

        for _ in 0..RATE_PER_MINUTE {
            assert_eq!(buckets.take("busy", true, start), Ok(true));
        }
        assert_eq!(buckets.take("idle", true, start), Ok(true));
        assert_eq!(buckets.take("busy", false, start), Err(1));

        // A minute on, the idle grant's bucket is full again and goes; the
        // busy one, emptied at the start, is one token short and stays.
        assert_eq!(buckets.take("other", true, at(59)), Ok(true));
        let mut kept: Vec<&String> = buckets.0.keys().collect();
        kept.sort();
        assert_eq!(kept, ["busy", "other"]);
        for _ in 0..(RATE_PER_MINUTE - 1) {
            assert_eq!(buckets.take("busy", false, at(59)), Ok(true));
        }
        assert_eq!(buckets.take("busy", false, at(59)), Err(1), "still held");

        // Idle for a full refill, every bucket is forgotten.
        assert_eq!(buckets.take("made-up", false, at(59 + 60)), Ok(false));
        assert!(buckets.0.is_empty());
    }
}
