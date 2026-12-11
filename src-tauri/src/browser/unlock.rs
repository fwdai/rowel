//! Unlocking from the browser: the extension's Unlock button, clicked by a
//! person in its popup, puts up the biometric prompt with the app left where
//! it is ([`Host::biometric_unlock_requested`](super::actions::Host)).
//!
//! Rust decides whether to ask and the lock screen does the unlocking, on the
//! one path its own Touch ID button takes (`useUnlock`): the re-entry rule,
//! the backoff, sync on unlock and the way into the vault stay where they
//! are. An ask is a value with a lifecycle, owned here:
//!
//! - **None standing.** A request asks — `browser:unlock`, with an id of its
//!   own — when biometric unlock is offered and the platform's prompt shows
//!   over the browser; otherwise, and for the cool-down after a cancelled
//!   prompt, it brings the window forward, as a plain unlock request does.
//! - **One standing.** Every request is ignored, so a page or a looping
//!   extension cannot stack prompts. It ends when the lock screen answers
//!   under its id ([`finished`]), or after [`ASK_TTL`] with no answer — no
//!   lock screen was there to take it.
//! - **Answered.** `unlocked` is the end of it. `cancelled` brings the window
//!   forward and starts the cool-down. `failed` — anything else, the lock
//!   screen busy or the master password due included — brings the window
//!   forward.

use std::sync::Mutex;
use std::time::{Duration, Instant};

use serde::Deserialize;
use tauri::AppHandle;

use crate::{commands, events, window};

/// How long an ask waits for the lock screen's answer before the next request
/// may ask again: longer than anyone leaves the prompt up, short enough that
/// an ask no lock screen took does not hold the button off for long.
const ASK_TTL: Duration = Duration::from_secs(60);
/// After a cancelled prompt, how long a request brings the window forward
/// instead of putting the prompt up again.
const COOL_DOWN: Duration = Duration::from_secs(10);

static PROMPTS: Mutex<Prompts> = Mutex::new(Prompts {
    asked: None,
    quiet_until: None,
});

/// How the lock screen's attempt ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Outcome {
    Unlocked,
    Cancelled,
    Failed,
}

#[derive(Debug, PartialEq, Eq)]
enum Next {
    Ask(String),
    Ignore,
    Raise,
}

struct Prompts {
    /// The ask standing, and when it was made.
    asked: Option<(String, Instant)>,
    /// No prompt before this: the last one was cancelled.
    quiet_until: Option<Instant>,
}

impl Prompts {
    fn request(&mut self, now: Instant, id: String) -> Next {
        if self
            .asked
            .as_ref()
            .is_some_and(|(_, at)| now.duration_since(*at) < ASK_TTL)
        {
            return Next::Ignore;
        }
        if self.quiet_until.is_some_and(|until| now < until) {
            self.asked = None;
            return Next::Raise;
        }
        self.asked = Some((id.clone(), now));
        Next::Ask(id)
    }

    /// The answer to the ask `id`: whether the window comes forward. An
    /// answer to an ask that is not the one standing is nobody's.
    fn finish(&mut self, id: &str, outcome: Outcome, now: Instant) -> bool {
        if self.asked.as_ref().is_none_or(|(asked, _)| asked != id) {
            return false;
        }
        self.asked = None;
        match outcome {
            Outcome::Unlocked => false,
            Outcome::Cancelled => {
                self.quiet_until = Some(now + COOL_DOWN);
                true
            }
            Outcome::Failed => true,
        }
    }
}

fn prompts() -> std::sync::MutexGuard<'static, Prompts> {
    PROMPTS.lock().unwrap_or_else(|e| e.into_inner())
}

/// A person clicked Unlock in the extension's popup while the vault is
/// locked.
pub fn requested(app: &AppHandle) {
    if !in_place(app) {
        return window::raise(app);
    }
    let next = prompts().request(Instant::now(), crate::crypto::random_hex_id());
    match next {
        Next::Ask(id) => events::browser_unlock(app, &id),
        Next::Ignore => {}
        Next::Raise => window::raise(app),
    }
}

/// The lock screen's answer to the ask `id`.
pub fn finished(app: &AppHandle, id: &str, outcome: Outcome) {
    if prompts().finish(id, outcome, Instant::now()) {
        window::raise(app);
    }
}

// Whether the unlock can run with the window where it is: biometric unlock is
// offered and not refused for the master password falling due, and the
// platform's prompt comes up in front of the browser. macOS's does, as a
// system panel. Windows Hello's has not been seen to from an app in the
// background, so there the window comes forward as before.
fn in_place(app: &AppHandle) -> bool {
    cfg!(target_os = "macos") && commands::app::biometric_unlock_offered(app)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fresh() -> Prompts {
        Prompts {
            asked: None,
            quiet_until: None,
        }
    }

    #[test]
    fn one_request_asks_and_the_next_is_ignored_while_it_stands() {
        let mut prompts = fresh();
        let now = Instant::now();
        assert_eq!(prompts.request(now, "a".into()), Next::Ask("a".into()));
        assert_eq!(prompts.request(now, "b".into()), Next::Ignore);
        assert_eq!(
            prompts.request(now + ASK_TTL - Duration::from_millis(1), "c".into()),
            Next::Ignore
        );
    }

    #[test]
    fn an_ask_nobody_answers_lapses_and_its_late_answer_does_nothing() {
        let mut prompts = fresh();
        let now = Instant::now();
        prompts.request(now, "a".into());
        let later = now + ASK_TTL;
        assert_eq!(prompts.request(later, "b".into()), Next::Ask("b".into()));
        assert!(
            !prompts.finish("a", Outcome::Failed, later),
            "not the one standing"
        );
        assert_eq!(prompts.request(later, "c".into()), Next::Ignore, "b stands");
    }

    #[test]
    fn an_unlock_ends_the_ask_and_raises_nothing() {
        let mut prompts = fresh();
        let now = Instant::now();
        prompts.request(now, "a".into());
        assert!(!prompts.finish("a", Outcome::Unlocked, now));
        assert_eq!(prompts.request(now, "b".into()), Next::Ask("b".into()));
    }

    #[test]
    fn a_failure_brings_the_window_forward_and_the_next_click_asks_again() {
        let mut prompts = fresh();
        let now = Instant::now();
        prompts.request(now, "a".into());
        assert!(prompts.finish("a", Outcome::Failed, now));
        assert!(!prompts.finish("a", Outcome::Failed, now), "answered once");
        assert_eq!(prompts.request(now, "b".into()), Next::Ask("b".into()));
    }

    #[test]
    fn a_cancel_brings_the_window_forward_and_holds_the_prompt_off_for_the_cool_down() {
        let mut prompts = fresh();
        let now = Instant::now();
        prompts.request(now, "a".into());
        assert!(prompts.finish("a", Outcome::Cancelled, now));
        assert_eq!(prompts.request(now, "b".into()), Next::Raise);
        assert_eq!(
            prompts.request(now + COOL_DOWN - Duration::from_millis(1), "c".into()),
            Next::Raise
        );
        assert!(
            !prompts.finish("b", Outcome::Unlocked, now),
            "b never asked"
        );
        assert_eq!(
            prompts.request(now + COOL_DOWN, "d".into()),
            Next::Ask("d".into())
        );
    }
}
