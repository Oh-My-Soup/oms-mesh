//! Where background tasks say what goes wrong, because nobody waits for their result.

use std::{fmt, sync::Arc};

use crate::error::MeshError;

/// How much a report matters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    /// Something that is normal, but helps to find the cause of a problem.
    Detail,
    /// Something does not work, and the program tries it again.
    Problem,
}

type Listener = dyn Fn(Severity, String) + Send + Sync;

/// Receives what background tasks have to say.
#[derive(Clone)]
pub struct Report(Arc<Listener>);

impl fmt::Debug for Report {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Report")
    }
}

impl Report {
    pub fn new(listener: impl Fn(Severity, String) + Send + Sync + 'static) -> Self {
        Self(Arc::new(listener))
    }

    /// Drops everything.
    pub fn silent() -> Self {
        Self::new(|_, _| {})
    }

    pub(crate) fn problem(&self, what: &str, error: &MeshError) {
        (self.0)(Severity::Problem, format!("{what}: {error}"));
    }

    pub(crate) fn detail(&self, what: &str, error: &MeshError) {
        (self.0)(Severity::Detail, format!("{what}: {error}"));
    }

    pub(crate) fn note(&self, text: &str) {
        (self.0)(Severity::Detail, text.to_owned());
    }
}
