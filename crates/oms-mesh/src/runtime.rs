//! Locks, background work, and pauses between attempts.

use std::{
    future::Future,
    sync::{Mutex, MutexGuard, PoisonError},
    time::Duration,
};

use tokio::task::{JoinHandle, spawn_blocking};

use crate::{error::MeshError, report::Report, token::MeshToken};

/// Shortest time between two attempts.
const FIRST_PAUSE: Duration = Duration::from_millis(250);
/// Longest time between two attempts.
const LONGEST_PAUSE: Duration = Duration::from_secs(30);

/// Locks state that no holder can leave half changed.
pub(crate) fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Runs work with files where it holds up no other task. It is finished even if the caller gives up.
pub(crate) async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> Result<T, MeshError> + Send + 'static,
) -> Result<T, MeshError> {
    // The task can only be missing if the runtime shuts down.
    spawn_blocking(work).await.map_err(|_| MeshError::Closed)?
}

/// A background task that ends together with its owner.
#[derive(Debug)]
pub(crate) struct Background(JoinHandle<()>);

impl Background {
    pub(crate) fn spawn(work: impl Future<Output = ()> + Send + 'static) -> Self {
        Self(tokio::spawn(work))
    }
}

impl Drop for Background {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// The attempts to do something that fails again and again.
#[derive(Debug)]
pub(crate) struct Backoff {
    next_pause: Duration,
    reported: Option<String>,
}

impl Backoff {
    pub(crate) const fn new() -> Self {
        Self {
            next_pause: FIRST_PAUSE,
            reported: None,
        }
    }

    /// Notes a failure and returns how long to wait before the next attempt. A problem that stays is
    /// reported once, and after that it is only a detail.
    pub(crate) fn failed(&mut self, report: &Report, what: &str, error: &MeshError) -> Duration {
        let problem = error.to_string();
        if self.reported.as_ref() == Some(&problem) {
            report.detail(what, error);
        } else {
            report.problem(what, error);
            self.reported = Some(problem);
        }
        let pause = self.next_pause;
        self.next_pause = pause.saturating_mul(2).min(LONGEST_PAUSE);
        pause
    }
}

/// When a credential should be renewed: after half of the time that is left.
pub(crate) fn refresh_after(token: &MeshToken, now_ms: u64) -> Duration {
    let left = token.not_after_ms().saturating_sub(now_ms);
    Duration::from_millis(left / 2).max(FIRST_PAUSE)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::report::Severity;

    #[test]
    fn a_problem_that_stays_is_reported_once_and_tried_less_and_less_often() {
        let problems = Arc::new(Mutex::new(Vec::new()));
        let list = Arc::clone(&problems);
        let report = Report::new(move |severity, text| {
            if severity == Severity::Problem {
                lock(&list).push(text);
            }
        });
        let mut backoff = Backoff::new();
        let pauses = [
            MeshError::Closed,
            MeshError::NotConnected,
            MeshError::NotConnected,
        ]
        .map(|error| backoff.failed(&report, "alone", &error));
        assert!(pauses.is_sorted_by(|one, next| one < next), "{pauses:?}");
        assert_eq!(
            *lock(&problems),
            [
                format!("alone: {}", MeshError::Closed),
                format!("alone: {}", MeshError::NotConnected),
            ]
        );
    }
}
