//! Per-subagent request-count and wall-clock runtime budget enforcement (`CS-36`, `CS-37`).

use std::{fmt, sync::Arc};

use oms_sdk::Clock;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::structured::StructuredError;

/// Hard upper ceiling on a subagent's request budget (`CS-37`).
pub const MAX_SUBAGENT_REQUEST_BUDGET: u32 = 1_000;
/// Hard upper ceiling on a subagent's wall-clock runtime budget (24 hours, `CS-37`).
pub const MAX_SUBAGENT_RUNTIME_MS: u64 = 24 * 60 * 60 * 1_000;

/// Per-subagent request-count and wall-clock runtime limits.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubagentBudget {
    /// Soft model request count where a wrap-up steering notice is injected.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub soft_request_budget: Option<u32>,
    /// Hard model request ceiling where execution stops fail-closed.
    ///
    /// When `None` and `soft_request_budget` is `Some(soft)`, defaults to `ceil(soft * 1.5)`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hard_request_limit: Option<u32>,
    /// Whether to emit a wrap-up notice when `soft_request_budget` is reached.
    #[serde(default)]
    pub emit_wrap_up_notice: bool,
    /// Maximum wall-clock runtime in milliseconds (`None` disables wall-clock cap).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_runtime_ms: Option<u64>,
}

impl SubagentBudget {
    /// Create an unbounded default budget (no soft/hard request or wall-clock caps).
    pub const fn unlimited() -> Self {
        Self {
            soft_request_budget: None,
            hard_request_limit: None,
            emit_wrap_up_notice: false,
            max_runtime_ms: None,
        }
    }

    /// Create a budget with explicit soft request budget (hard cap defaults to `ceil(1.5x)`)
    /// and wall-clock runtime cap.
    pub const fn with_limits(
        soft_request_budget: Option<u32>,
        max_runtime_ms: Option<u64>,
    ) -> Self {
        Self {
            soft_request_budget,
            hard_request_limit: None,
            emit_wrap_up_notice: soft_request_budget.is_some(),
            max_runtime_ms,
        }
    }

    /// Validate all configured budget values fail-closed (`CS-34`, `CS-37`).
    pub fn validate(&self) -> Result<(), StructuredError> {
        if let Some(soft) = self.soft_request_budget {
            if soft == 0 || soft > MAX_SUBAGENT_REQUEST_BUDGET {
                return Err(StructuredError::invalid(
                    "soft_request_budget",
                    format!("must be in 1..={MAX_SUBAGENT_REQUEST_BUDGET}"),
                ));
            }
        }
        if let Some(hard) = self.hard_request_limit {
            if hard == 0 || hard > MAX_SUBAGENT_REQUEST_BUDGET {
                return Err(StructuredError::invalid(
                    "hard_request_limit",
                    format!("must be in 1..={MAX_SUBAGENT_REQUEST_BUDGET}"),
                ));
            }
            if let Some(soft) = self.soft_request_budget {
                if hard < soft {
                    return Err(StructuredError::invalid(
                        "hard_request_limit",
                        format!("hard limit ({hard}) must be >= soft_request_budget ({soft})"),
                    ));
                }
            }
        }
        if let Some(runtime_ms) = self.max_runtime_ms {
            if runtime_ms == 0 || runtime_ms > MAX_SUBAGENT_RUNTIME_MS {
                return Err(StructuredError::invalid(
                    "max_runtime_ms",
                    format!("must be in 1..={MAX_SUBAGENT_RUNTIME_MS}"),
                ));
            }
        }
        Ok(())
    }

    /// Resolve the effective hard request limit (`hard_request_limit`, or `ceil(soft * 1.5)`).
    pub fn effective_hard_request_limit(&self) -> Option<u32> {
        if let Some(hard) = self.hard_request_limit {
            return Some(hard);
        }
        let soft = self.soft_request_budget?;
        let scaled = soft.saturating_mul(3);
        Some(scaled.div_ceil(2).min(MAX_SUBAGENT_REQUEST_BUDGET))
    }

    /// Intersect two budgets so every effective request and runtime ceiling is tightened
    /// (never widened or erased).
    pub(super) fn intersect(self, other: Self) -> Self {
        let max_runtime_ms = match (self.max_runtime_ms, other.max_runtime_ms) {
            (Some(lhs), Some(rhs)) => Some(lhs.min(rhs)),
            (Some(val), None) | (None, Some(val)) => Some(val),
            (None, None) => None,
        };
        let hard_request_limit = match (
            self.effective_hard_request_limit(),
            other.effective_hard_request_limit(),
        ) {
            (Some(lhs), Some(rhs)) => Some(lhs.min(rhs)),
            (Some(val), None) | (None, Some(val)) => Some(val),
            (None, None) => None,
        };
        let raw_soft = match (self.soft_request_budget, other.soft_request_budget) {
            (Some(lhs), Some(rhs)) => Some(lhs.min(rhs)),
            (Some(val), None) | (None, Some(val)) => Some(val),
            (None, None) => None,
        };
        let soft_request_budget = match (raw_soft, hard_request_limit) {
            (Some(soft), Some(hard)) => Some(soft.min(hard)),
            (soft, _) => soft,
        };
        let emit_wrap_up_notice = soft_request_budget.is_some()
            && (self.emit_wrap_up_notice || other.emit_wrap_up_notice);
        Self {
            soft_request_budget,
            hard_request_limit,
            emit_wrap_up_notice,
            max_runtime_ms,
        }
    }
}

/// Specific reason a subagent's budget was exceeded.
#[derive(Debug, Clone, PartialEq, Eq, Error, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum BudgetExceededReason {
    /// Subagent reached or exceeded its hard model-request limit.
    #[error("request budget exceeded ({used} requests; limit {limit})")]
    RequestLimitExceeded { used: u32, limit: u32 },
    /// Subagent exceeded its configured wall-clock runtime limit.
    #[error("wall-clock runtime limit exceeded ({elapsed_ms}ms elapsed; limit {limit_ms}ms)")]
    WallClockExceeded { elapsed_ms: u64, limit_ms: u64 },
}

/// Decision returned when checking or consuming budget before/during a subagent turn.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BudgetDecision {
    /// Within all configured limits; proceed normally.
    Allow,
    /// Soft request budget reached; inject `notice` so the subagent wraps up before hard stop.
    SoftLimitWrapUp {
        used: u32,
        soft_limit: u32,
        hard_limit: u32,
        notice: String,
    },
    /// Hard request or wall-clock budget exceeded; stop execution immediately.
    Exceeded(BudgetExceededReason),
}

/// Serializable point-in-time snapshot of a subagent's budget usage.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BudgetSnapshot {
    pub started_at_ms: u64,
    pub elapsed_ms: u64,
    pub requests_used: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub soft_request_budget: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hard_request_limit: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_runtime_ms: Option<u64>,
    pub wrap_up_notice_emitted: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exceeded: Option<BudgetExceededReason>,
}

/// Mutable runtime tracker enforcing [`SubagentBudget`] using an injectable [`Clock`].
pub struct BudgetTracker {
    budget: SubagentBudget,
    clock: Arc<dyn Clock>,
    started_at_ms: u64,
    requests_used: u32,
    wrap_up_notice_emitted: bool,
    exceeded: Option<BudgetExceededReason>,
}

impl fmt::Debug for BudgetTracker {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BudgetTracker")
            .field("budget", &self.budget)
            .field("started_at_ms", &self.started_at_ms)
            .field("requests_used", &self.requests_used)
            .field("wrap_up_notice_emitted", &self.wrap_up_notice_emitted)
            .field("exceeded", &self.exceeded)
            .finish_non_exhaustive()
    }
}

impl BudgetTracker {
    /// Start tracking a new subagent run against `budget` from `clock.now_unix_ms()`.
    pub fn start(budget: SubagentBudget, clock: Arc<dyn Clock>) -> Result<Self, StructuredError> {
        budget.validate()?;
        let started_at_ms = clock.now_unix_ms();
        Ok(Self {
            budget,
            clock,
            started_at_ms,
            requests_used: 0,
            wrap_up_notice_emitted: false,
            exceeded: None,
        })
    }

    /// Return elapsed wall-clock milliseconds since [`Self::start`].
    pub fn elapsed_ms(&self) -> u64 {
        self.clock.now_unix_ms().saturating_sub(self.started_at_ms)
    }

    /// Return remaining wall-clock milliseconds, or `None` when unbounded.
    pub fn remaining_runtime_ms(&self) -> Option<u64> {
        let limit = self.budget.max_runtime_ms?;
        Some(limit.saturating_sub(self.elapsed_ms()))
    }

    /// Return remaining requests before hard stop, or `None` when unbounded.
    pub fn remaining_requests(&self) -> Option<u32> {
        let limit = self.budget.effective_hard_request_limit()?;
        Some(limit.saturating_sub(self.requests_used))
    }

    /// Check wall-clock runtime budget without consuming a request slot.
    pub fn check_runtime(&mut self) -> BudgetDecision {
        if let Some(reason) = &self.exceeded {
            return BudgetDecision::Exceeded(reason.clone());
        }
        if let Some(limit_ms) = self.budget.max_runtime_ms {
            let elapsed_ms = self.elapsed_ms();
            if elapsed_ms >= limit_ms {
                let reason = BudgetExceededReason::WallClockExceeded {
                    elapsed_ms,
                    limit_ms,
                };
                self.exceeded = Some(reason.clone());
                return BudgetDecision::Exceeded(reason);
            }
        }
        BudgetDecision::Allow
    }

    /// Consume one model request and evaluate both wall-clock and request-count limits.
    pub fn record_request(&mut self) -> BudgetDecision {
        if let BudgetDecision::Exceeded(reason) = self.check_runtime() {
            return BudgetDecision::Exceeded(reason);
        }

        let next_used = self.requests_used.saturating_add(1);
        if let Some(hard_limit) = self.budget.effective_hard_request_limit() {
            if next_used > hard_limit {
                let reason = BudgetExceededReason::RequestLimitExceeded {
                    used: next_used,
                    limit: hard_limit,
                };
                self.requests_used = next_used;
                self.exceeded = Some(reason.clone());
                return BudgetDecision::Exceeded(reason);
            }
        }
        self.requests_used = next_used;

        if self.budget.emit_wrap_up_notice && !self.wrap_up_notice_emitted {
            if let Some(soft_limit) = self.budget.soft_request_budget {
                if self.requests_used >= soft_limit {
                    self.wrap_up_notice_emitted = true;
                    let hard_limit = self
                        .budget
                        .effective_hard_request_limit()
                        .unwrap_or(soft_limit);
                    let remaining = hard_limit.saturating_sub(self.requests_used);
                    return BudgetDecision::SoftLimitWrapUp {
                        used: self.requests_used,
                        soft_limit,
                        hard_limit,
                        notice: format!(
                            "Soft request budget reached ({}/{soft_limit}). Wrap up and submit your final result via `yield` within {remaining} remaining request(s).",
                            self.requests_used
                        ),
                    };
                }
            }
        }

        BudgetDecision::Allow
    }

    /// Record an async wall-clock timeout expiration so subsequent runtime checks and snapshots
    /// report [`BudgetExceededReason::WallClockExceeded`] even when an injected [`Clock`] has not
    /// advanced past `max_runtime_ms`.
    pub(super) fn record_wall_clock_timeout(&mut self) -> BudgetExceededReason {
        if let Some(reason) = &self.exceeded {
            return reason.clone();
        }
        let limit_ms = self.budget.max_runtime_ms.unwrap_or(0);
        let elapsed_ms = self.elapsed_ms().max(limit_ms);
        let reason = BudgetExceededReason::WallClockExceeded {
            elapsed_ms,
            limit_ms,
        };
        self.exceeded = Some(reason.clone());
        reason
    }

    /// Record a [`BudgetExceededReason`] reported by an inner runner if none is recorded yet.
    pub(super) fn record_exceeded(&mut self, reason: BudgetExceededReason) {
        if self.exceeded.is_none() {
            self.exceeded = Some(reason);
        }
    }

    /// Capture a serializable [`BudgetSnapshot`].
    pub fn snapshot(&self) -> BudgetSnapshot {
        let elapsed_ms = match &self.exceeded {
            Some(BudgetExceededReason::WallClockExceeded { elapsed_ms, .. }) => {
                self.elapsed_ms().max(*elapsed_ms)
            }
            Some(BudgetExceededReason::RequestLimitExceeded { .. }) | None => self.elapsed_ms(),
        };
        BudgetSnapshot {
            started_at_ms: self.started_at_ms,
            elapsed_ms,
            requests_used: self.requests_used,
            soft_request_budget: self.budget.soft_request_budget,
            hard_request_limit: self.budget.effective_hard_request_limit(),
            max_runtime_ms: self.budget.max_runtime_ms,
            wrap_up_notice_emitted: self.wrap_up_notice_emitted,
            exceeded: self.exceeded.clone(),
        }
    }
}
