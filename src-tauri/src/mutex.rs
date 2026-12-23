//! A mutex a panic does not close.
//!
//! `std`'s mutex poisons: once a thread panics holding it, every later
//! `lock()` is an error, and the `.unwrap()` on that error panics in turn. One
//! failed request becomes a lock nobody can take again — and where that lock
//! is one ending a session goes through, a vault that can no longer be
//! sealed, its key in memory until the app quits.
//!
//! So the app's state, and everything else a lock takes on its way, is behind
//! this type: a panic under one costs the request that panicked and nothing
//! after it. What the panicking holder had half-written stays as it left it,
//! which sealing does not depend on — it overwrites the session and the
//! keyring whatever it finds there.
//!
//! The guard is `std`'s own, so it passes wherever one is expected.

use std::sync::{MutexGuard, PoisonError};

#[derive(Debug, Default)]
pub struct Mutex<T>(std::sync::Mutex<T>);

impl<T> Mutex<T> {
    pub const fn new(value: T) -> Self {
        Self(std::sync::Mutex::new(value))
    }

    pub fn lock(&self) -> MutexGuard<'_, T> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_panic_under_the_guard_leaves_the_lock_usable() {
        let lock = Mutex::new(1);
        let panicked = std::thread::scope(|scope| {
            scope
                .spawn(|| {
                    let mut held = lock.lock();
                    *held = 2;
                    panic!("under the guard");
                })
                .join()
        });
        assert!(panicked.is_err());
        assert_eq!(*lock.lock(), 2);
    }
}
