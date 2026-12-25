//! Bounded-concurrency worker pool (`WorkPool`) queuing tasks across N workers.
//!
//! Supports both keep-alive worker reuse (`fresh_workers: false`, dispatching queued items to the
//! least-loaded idle worker or round-robin once all N workers are active) and fresh-worker mode
//! (`fresh_workers: true`, spawning a clean worker per item while strictly respecting
//! `max_workers`). Enforces bounded queues (`CS-37`), optional [`OutputSchemaSpec`] validation,
//! per-item [`SubagentBudget`] enforcement, and cooperative close/cancellation.

use std::{
    collections::VecDeque,
    fmt,
    pin::pin,
    str::FromStr,
    sync::{Arc, Mutex},
    time::Duration,
};

use async_trait::async_trait;
use oms_sdk::{CancelSignal, Clock};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::{
    sync::{Notify, Semaphore, watch},
    task::JoinHandle,
};

use crate::{
    address::serde_as_text,
    runtime::lock,
    structured::{
        BudgetDecision, BudgetTracker, OutputSchemaMode, OutputSchemaSpec, StructuredError,
        SubagentBudget, sanitize_and_redact,
    },
    text::Body,
};

/// Maximum concurrent workers permitted in a single [`WorkPool`] (`CS-37`).
pub const MAX_WORKPOOL_WORKERS: usize = 64;
/// Maximum queued + retained items permitted in a single [`WorkPool`] (`CS-37`).
pub const MAX_WORKPOOL_QUEUE: usize = 4_096;
/// Maximum UTF-8 byte length of a [`WorkPool`] name (`CS-37`).
pub const MAX_WORKPOOL_NAME_BYTES: usize = 64;
/// Maximum UTF-8 byte length of a [`WorkPoolItemId`] (`<pool>#<u64>`, `CS-37`).
const MAX_WORKPOOL_ITEM_ID_BYTES: usize = MAX_WORKPOOL_NAME_BYTES + 1 + 20;

/// Stable identifier of one queued work item (`<pool>#<seq>`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WorkPoolItemId(String);

impl WorkPoolItemId {
    /// Validate and parse a [`WorkPoolItemId`] (`<pool>#<seq>`).
    pub fn parse(raw: &str) -> Result<Self, StructuredError> {
        if raw.is_empty() || raw.len() > MAX_WORKPOOL_ITEM_ID_BYTES {
            return Err(StructuredError::invalid(
                "workpool_item_id",
                format!("must be 1..={MAX_WORKPOOL_ITEM_ID_BYTES} bytes"),
            ));
        }
        let Some((pool, seq_str)) = raw.split_once('#') else {
            return Err(StructuredError::invalid(
                "workpool_item_id",
                "must have `<pool>#<seq>` format",
            ));
        };
        if pool.is_empty() || pool.len() > MAX_WORKPOOL_NAME_BYTES {
            return Err(StructuredError::invalid(
                "workpool_item_id",
                format!("pool prefix must be 1..={MAX_WORKPOOL_NAME_BYTES} bytes"),
            ));
        }
        if !pool
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        {
            return Err(StructuredError::invalid(
                "workpool_item_id",
                "pool prefix must contain only ASCII letters, digits, `-`, or `_`",
            ));
        }
        if seq_str.is_empty()
            || seq_str.starts_with('0')
            || !seq_str.bytes().all(|byte| byte.is_ascii_digit())
            || seq_str.parse::<u64>().is_err()
        {
            return Err(StructuredError::invalid(
                "workpool_item_id",
                "sequence suffix must be a positive base-10 integer",
            ));
        }
        Ok(Self(raw.to_owned()))
    }

    /// Borrow the underlying item identifier string.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for WorkPoolItemId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for WorkPoolItemId {
    type Err = StructuredError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        Self::parse(raw)
    }
}

serde_as_text!(WorkPoolItemId);

/// Lifecycle state of an individual queued work item.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkPoolItemStatus {
    Queued,
    Running,
    Completed,
    Failed,
    Cancelled,
}

/// Lifecycle state of a worker slot inside a [`WorkPool`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkPoolWorkerState {
    Idle,
    Running,
    Dead,
}

/// Configuration for creating a [`WorkPool`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkPoolConfig {
    /// Pool identifier used to prefix item IDs (`<name>#1`) and worker IDs (`<name>-1`).
    pub name: String,
    /// Maximum concurrent active workers (`1..=MAX_WORKPOOL_WORKERS`).
    pub max_workers: usize,
    /// Maximum total items permitted in the pool (`1..=MAX_WORKPOOL_QUEUE`).
    pub max_queue_len: usize,
    /// When `false` (default), reuse keep-alive idle workers across queued tasks.
    /// When `true`, allocate a fresh worker ID for every task while respecting `max_workers`.
    #[serde(default)]
    pub fresh_workers: bool,
    /// Default request-count and wall-clock runtime budget applied to each task.
    #[serde(default)]
    pub default_budget: SubagentBudget,
    /// Optional structured output schema validated on each task's JSON deliverable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_schema: Option<OutputSchemaSpec>,
    /// Strict vs permissive validation when `output_schema` is set.
    #[serde(default)]
    pub schema_mode: OutputSchemaMode,
}

impl WorkPoolConfig {
    /// Create a validated keep-alive [`WorkPoolConfig`] with `name` and `max_workers`.
    pub fn new(name: impl Into<String>, max_workers: usize) -> Result<Self, StructuredError> {
        let config = Self {
            name: name.into(),
            max_workers,
            max_queue_len: MAX_WORKPOOL_QUEUE,
            fresh_workers: false,
            default_budget: SubagentBudget::unlimited(),
            output_schema: None,
            schema_mode: OutputSchemaMode::Strict,
        };
        config.validate()?;
        Ok(config)
    }

    /// Validate all pool bounds fail-closed (`CS-34`, `CS-37`).
    pub fn validate(&self) -> Result<(), StructuredError> {
        if self.name.is_empty() || self.name.len() > MAX_WORKPOOL_NAME_BYTES {
            return Err(StructuredError::invalid(
                "workpool.name",
                format!("must be 1..={MAX_WORKPOOL_NAME_BYTES} bytes"),
            ));
        }
        if !self
            .name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        {
            return Err(StructuredError::invalid(
                "workpool.name",
                "must contain only ASCII letters, digits, `-`, or `_`",
            ));
        }
        if self.max_workers == 0 || self.max_workers > MAX_WORKPOOL_WORKERS {
            return Err(StructuredError::invalid(
                "workpool.max_workers",
                format!("must be in 1..={MAX_WORKPOOL_WORKERS}"),
            ));
        }
        if self.max_queue_len == 0 || self.max_queue_len > MAX_WORKPOOL_QUEUE {
            return Err(StructuredError::invalid(
                "workpool.max_queue_len",
                format!("must be in 1..={MAX_WORKPOOL_QUEUE}"),
            ));
        }
        self.default_budget.validate()?;
        Ok(())
    }
}

/// One task submitted into a [`WorkPool`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkPoolTask {
    /// Prompt or work specification delivered to the worker.
    pub prompt: Body,
    /// Optional per-item budget overriding [`WorkPoolConfig::default_budget`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub budget: Option<SubagentBudget>,
}

impl WorkPoolTask {
    /// Construct a [`WorkPoolTask`] inheriting the pool's default budget.
    pub fn new(prompt: Body) -> Self {
        Self {
            prompt,
            budget: None,
        }
    }

    /// Override the per-item [`SubagentBudget`].
    pub fn with_budget(mut self, budget: SubagentBudget) -> Self {
        self.budget = Some(budget);
        self
    }
}

/// Output produced by [`WorkPoolRunner::run_item`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WorkPoolTurnOutput {
    pub text: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output: Option<Value>,
}

/// Settled result of one item processed by a [`WorkPool`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WorkPoolItemResult {
    pub id: WorkPoolItemId,
    pub seq: u64,
    pub status: WorkPoolItemStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worker_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output: Option<Value>,
    pub text: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub duration_ms: u64,
}

/// Snapshot of one worker in [`WorkPoolStatus`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkPoolWorkerSnapshot {
    pub id: String,
    pub state: WorkPoolWorkerState,
    pub turns: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_item: Option<WorkPoolItemId>,
}

/// Aggregate item counters in [`WorkPoolStatus`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkPoolItemCounts {
    pub queued: usize,
    pub running: usize,
    pub completed: usize,
    pub failed: usize,
    pub cancelled: usize,
}

/// Live activity snapshot returned by [`WorkPool::status`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkPoolStatus {
    pub name: String,
    pub max_workers: usize,
    pub closed: bool,
    pub fresh_workers: bool,
    pub workers: Vec<WorkPoolWorkerSnapshot>,
    pub items: WorkPoolItemCounts,
}

/// One settled or running item view inside [`WorkPoolPeekResult`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WorkPoolPeekBatch {
    pub item_id: WorkPoolItemId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worker_id: Option<String>,
    pub status: WorkPoolItemStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output: Option<Value>,
}

/// Non-consuming progress snapshot returned by [`WorkPool::peek`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WorkPoolPeekResult {
    pub items: Vec<WorkPoolPeekBatch>,
    pub pending: usize,
}

/// Final aggregate report returned by [`WorkPool::drain`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WorkPoolDrainReport {
    pub name: String,
    pub counts: WorkPoolItemCounts,
    pub results: Vec<WorkPoolItemResult>,
}

/// Async worker execution callback plugged into [`WorkPool`].
#[async_trait]
pub trait WorkPoolRunner: Send + Sync {
    /// Process `task` on `worker_id` (carrying the 0-based `turn_index` for this worker).
    async fn run_item(
        &self,
        worker_id: &str,
        turn_index: u64,
        item_id: &WorkPoolItemId,
        task: &WorkPoolTask,
        cancel: CancelSignal,
    ) -> Result<WorkPoolTurnOutput, StructuredError>;
}

struct StoredItem {
    id: WorkPoolItemId,
    seq: u64,
    task: WorkPoolTask,
    status: WorkPoolItemStatus,
    worker_id: Option<String>,
    output: Option<Value>,
    text: String,
    error: Option<String>,
    duration_ms: u64,
}

struct WorkerSlot {
    id: String,
    state: WorkPoolWorkerState,
    turns: u64,
    current_item: Option<WorkPoolItemId>,
}

struct PoolState {
    closed: bool,
    next_seq: u64,
    next_worker_index: u64,
    items: Vec<StoredItem>,
    pending_indices: VecDeque<usize>,
    workers: Vec<WorkerSlot>,
    handles: Vec<JoinHandle<()>>,
}

impl PoolState {
    fn counts(&self) -> WorkPoolItemCounts {
        let mut counts = WorkPoolItemCounts::default();
        for item in &self.items {
            match item.status {
                WorkPoolItemStatus::Queued => counts.queued = counts.queued.saturating_add(1),
                WorkPoolItemStatus::Running => counts.running = counts.running.saturating_add(1),
                WorkPoolItemStatus::Completed => {
                    counts.completed = counts.completed.saturating_add(1);
                }
                WorkPoolItemStatus::Failed => counts.failed = counts.failed.saturating_add(1),
                WorkPoolItemStatus::Cancelled => {
                    counts.cancelled = counts.cancelled.saturating_add(1);
                }
            }
        }
        counts
    }

    fn is_drained(&self) -> bool {
        !self.items.iter().any(|item| {
            matches!(
                item.status,
                WorkPoolItemStatus::Queued | WorkPoolItemStatus::Running
            )
        })
    }

    fn acquire_worker(
        &mut self,
        pool_name: &str,
        fresh_workers: bool,
        item_id: &WorkPoolItemId,
    ) -> (usize, String, u64) {
        if !fresh_workers {
            // Reuse least-loaded idle worker (fewest completed turns).
            if let Some((slot_idx, slot)) = self
                .workers
                .iter_mut()
                .enumerate()
                .filter(|(_, worker)| worker.state == WorkPoolWorkerState::Idle)
                .min_by_key(|(_, worker)| worker.turns)
            {
                slot.state = WorkPoolWorkerState::Running;
                slot.current_item = Some(item_id.clone());
                return (slot_idx, slot.id.clone(), slot.turns);
            }
        }
        let worker_num = self.next_worker_index;
        self.next_worker_index = self.next_worker_index.saturating_add(1);
        let worker_id = format!("{pool_name}-{worker_num}");
        let slot_idx = self.workers.len();
        self.workers.push(WorkerSlot {
            id: worker_id.clone(),
            state: WorkPoolWorkerState::Running,
            turns: 0,
            current_item: Some(item_id.clone()),
        });
        (slot_idx, worker_id, 0)
    }
}

struct WorkPoolInner {
    config: WorkPoolConfig,
    runner: Arc<dyn WorkPoolRunner>,
    clock: Arc<dyn Clock>,
    permits: Arc<Semaphore>,
    state: Mutex<PoolState>,
    drained: Notify,
    cancel_tx: watch::Sender<bool>,
    cancel_signal: CancelSignal,
}

/// Bounded-concurrency worker pool distributing queued tasks across at most `max_workers`
/// concurrent workers.
#[derive(Clone)]
pub struct WorkPool {
    inner: Arc<WorkPoolInner>,
}

impl fmt::Debug for WorkPool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let guard = lock(&self.inner.state);
        f.debug_struct("WorkPool")
            .field("name", &self.inner.config.name)
            .field("max_workers", &self.inner.config.max_workers)
            .field("closed", &guard.closed)
            .field("items", &guard.items.len())
            .finish()
    }
}

impl WorkPool {
    /// Create a new bounded [`WorkPool`].
    pub fn new(
        config: WorkPoolConfig,
        runner: Arc<dyn WorkPoolRunner>,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, StructuredError> {
        config.validate()?;
        let max_workers = config.max_workers;
        let (cancel_tx, cancel_signal) = CancelSignal::channel();
        Ok(Self {
            inner: Arc::new(WorkPoolInner {
                config,
                runner,
                clock,
                permits: Arc::new(Semaphore::new(max_workers)),
                state: Mutex::new(PoolState {
                    closed: false,
                    next_seq: 1,
                    next_worker_index: 1,
                    items: Vec::new(),
                    pending_indices: VecDeque::new(),
                    workers: Vec::new(),
                    handles: Vec::new(),
                }),
                drained: Notify::new(),
                cancel_tx,
                cancel_signal,
            }),
        })
    }

    /// Pool name.
    pub fn name(&self) -> &str {
        &self.inner.config.name
    }

    /// Configured maximum concurrent worker limit.
    pub fn max_workers(&self) -> usize {
        self.inner.config.max_workers
    }

    /// Enqueue tasks and spawn bounded background dispatch tasks to execute them.
    pub fn push(&self, tasks: Vec<WorkPoolTask>) -> Result<Vec<WorkPoolItemId>, StructuredError> {
        if tasks.is_empty() {
            return Ok(Vec::new());
        }
        for task in &tasks {
            if let Some(budget) = task.budget {
                budget.validate()?;
            }
        }

        let mut queued_ids = Vec::with_capacity(tasks.len());
        let spawn_count = {
            let mut guard = lock(&self.inner.state);
            if guard.closed {
                return Err(StructuredError::Closed { what: "workpool" });
            }
            let total_after = guard.items.len().saturating_add(tasks.len());
            if total_after > self.inner.config.max_queue_len {
                return Err(StructuredError::LimitReached {
                    what: "workpool queue",
                    limit: self.inner.config.max_queue_len,
                });
            }
            for task in tasks {
                let seq = guard.next_seq;
                guard.next_seq = guard.next_seq.saturating_add(1);
                let id = WorkPoolItemId(format!("{}#{seq}", self.inner.config.name));
                let item_idx = guard.items.len();
                guard.items.push(StoredItem {
                    id: id.clone(),
                    seq,
                    task,
                    status: WorkPoolItemStatus::Queued,
                    worker_id: None,
                    output: None,
                    text: String::new(),
                    error: None,
                    duration_ms: 0,
                });
                guard.pending_indices.push_back(item_idx);
                queued_ids.push(id);
            }
            queued_ids.len().min(self.inner.config.max_workers)
        };

        for _ in 0..spawn_count {
            let inner = Arc::clone(&self.inner);
            let handle = tokio::spawn(async move {
                run_worker_loop(inner).await;
            });
            let mut guard = lock(&self.inner.state);
            guard.handles.retain(|existing| !existing.is_finished());
            guard.handles.push(handle);
        }

        Ok(queued_ids)
    }

    /// Snapshot live worker states and aggregate item counts.
    pub fn status(&self) -> WorkPoolStatus {
        let guard = lock(&self.inner.state);
        WorkPoolStatus {
            name: self.inner.config.name.clone(),
            max_workers: self.inner.config.max_workers,
            closed: guard.closed,
            fresh_workers: self.inner.config.fresh_workers,
            workers: guard
                .workers
                .iter()
                .map(|worker| WorkPoolWorkerSnapshot {
                    id: worker.id.clone(),
                    state: worker.state,
                    turns: worker.turns,
                    current_item: worker.current_item.clone(),
                })
                .collect(),
            items: guard.counts(),
        }
    }

    /// Inspect current and settled items without blocking or closing the pool.
    pub fn peek(&self) -> WorkPoolPeekResult {
        let guard = lock(&self.inner.state);
        let counts = guard.counts();
        let items = guard
            .items
            .iter()
            .map(|item| WorkPoolPeekBatch {
                item_id: item.id.clone(),
                worker_id: item.worker_id.clone(),
                status: item.status,
                output: item.output.clone(),
            })
            .collect();
        WorkPoolPeekResult {
            items,
            pending: counts.queued.saturating_add(counts.running),
        }
    }

    /// Stop accepting new tasks and cancel all items still waiting in the queue.
    pub fn close(&self) -> Vec<WorkPoolItemId> {
        let mut guard = lock(&self.inner.state);
        guard.closed = true;
        let mut dropped = Vec::new();
        while let Some(idx) = guard.pending_indices.pop_front() {
            if let Some(item) = guard.items.get_mut(idx) {
                if item.status == WorkPoolItemStatus::Queued {
                    item.status = WorkPoolItemStatus::Cancelled;
                    item.error = Some("pool closed before dispatch".to_owned());
                    dropped.push(item.id.clone());
                }
            }
        }
        let is_drained = guard.is_drained();
        drop(guard);
        if is_drained {
            self.inner.drained.notify_waiters();
        }
        dropped
    }

    /// Close the pool, cancel all queued items, and signal cancellation to in-flight workers.
    pub fn cancel_all(&self) -> Vec<WorkPoolItemId> {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "receiver is owned by WorkPoolInner"
        )]
        let _ = self.inner.cancel_tx.send(true);
        self.close()
    }

    /// Wait until every queued and running item has settled and return the aggregate report.
    pub async fn drain(&self) -> WorkPoolDrainReport {
        loop {
            let mut notified = pin!(self.inner.drained.notified());
            notified.as_mut().enable();
            if lock(&self.inner.state).is_drained() {
                break;
            }
            notified.await;
        }

        loop {
            let handles: Vec<JoinHandle<()>> = {
                let mut guard = lock(&self.inner.state);
                std::mem::take(&mut guard.handles)
            };
            if handles.is_empty() {
                break;
            }
            for handle in handles {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "worker tasks report failures into StoredItem state"
                )]
                let _ = handle.await;
            }
        }

        let guard = lock(&self.inner.state);
        let counts = guard.counts();
        let results = guard
            .items
            .iter()
            .map(|item| WorkPoolItemResult {
                id: item.id.clone(),
                seq: item.seq,
                status: item.status,
                worker_id: item.worker_id.clone(),
                output: item.output.clone(),
                text: item.text.clone(),
                error: item.error.clone(),
                duration_ms: item.duration_ms,
            })
            .collect();
        WorkPoolDrainReport {
            name: self.inner.config.name.clone(),
            counts,
            results,
        }
    }
}

async fn run_worker_loop(inner: Arc<WorkPoolInner>) {
    loop {
        let Ok(permit) = Arc::clone(&inner.permits).acquire_owned().await else {
            return;
        };

        let assignment = {
            let mut guard = lock(&inner.state);
            let mut next_work = None;
            while let Some(item_idx) = guard.pending_indices.pop_front() {
                if let Some(item) = guard.items.get_mut(item_idx) {
                    if item.status == WorkPoolItemStatus::Queued {
                        if inner.cancel_signal.is_cancelled() {
                            item.status = WorkPoolItemStatus::Cancelled;
                            item.error = Some("workpool cancelled".to_owned());
                            continue;
                        }
                        item.status = WorkPoolItemStatus::Running;
                        let item_id = item.id.clone();
                        let task = item.task.clone();
                        let (worker_slot_idx, worker_id, turn_index) = guard.acquire_worker(
                            &inner.config.name,
                            inner.config.fresh_workers,
                            &item_id,
                        );
                        if let Some(running_item) = guard.items.get_mut(item_idx) {
                            running_item.worker_id = Some(worker_id.clone());
                        }
                        next_work = Some((
                            item_idx,
                            item_id,
                            task,
                            worker_slot_idx,
                            worker_id,
                            turn_index,
                        ));
                        break;
                    }
                }
            }
            if next_work.is_none() && guard.is_drained() {
                drop(guard);
                inner.drained.notify_waiters();
                drop(permit);
                return;
            }
            next_work
        };

        let Some((item_idx, item_id, task, worker_slot_idx, worker_id, turn_index)) = assignment
        else {
            drop(permit);
            return;
        };

        let effective_budget = task.budget.unwrap_or(inner.config.default_budget);
        let started_ms = inner.clock.now_unix_ms();
        let mut in_flight = InFlightItemGuard {
            inner: Arc::clone(&inner),
            item_idx,
            worker_slot_idx,
            started_ms,
            settled: false,
        };
        let outcome = execute_pool_item(
            &inner,
            &worker_id,
            turn_index,
            &item_id,
            &task,
            effective_budget,
        )
        .await;
        let duration_ms = inner.clock.now_unix_ms().saturating_sub(started_ms);
        in_flight.settled = true;

        {
            let mut guard = lock(&inner.state);
            if let Some(item) = guard.items.get_mut(item_idx) {
                item.status = outcome.status;
                item.output = outcome.output;
                item.text = outcome.text;
                item.error = outcome.error;
                item.duration_ms = duration_ms;
            }
            if let Some(worker) = guard.workers.get_mut(worker_slot_idx) {
                worker.turns = worker.turns.saturating_add(1);
                worker.current_item = None;
                worker.state = if inner.config.fresh_workers {
                    WorkPoolWorkerState::Dead
                } else {
                    WorkPoolWorkerState::Idle
                };
            }
            if guard.is_drained() {
                inner.drained.notify_waiters();
            }
        }
        drop(in_flight);
        drop(permit);
    }
}

/// Ensures any panic or abort inside [`WorkPoolRunner::run_item`] marks the in-flight item
/// [`WorkPoolItemStatus::Failed`], retires the worker slot, and either notifies `drained` or
/// spawns a replacement worker loop so [`WorkPool::drain`] can never deadlock.
struct InFlightItemGuard {
    inner: Arc<WorkPoolInner>,
    item_idx: usize,
    worker_slot_idx: usize,
    started_ms: u64,
    settled: bool,
}

impl Drop for InFlightItemGuard {
    fn drop(&mut self) {
        if self.settled {
            return;
        }
        let duration_ms = self
            .inner
            .clock
            .now_unix_ms()
            .saturating_sub(self.started_ms);
        let mut respawn = false;
        {
            let mut guard = lock(&self.inner.state);
            if let Some(item) = guard.items.get_mut(self.item_idx) {
                if item.status == WorkPoolItemStatus::Running {
                    item.status = WorkPoolItemStatus::Failed;
                    item.error = Some("workpool worker panicked while executing item".to_owned());
                    item.duration_ms = duration_ms;
                }
            }
            if let Some(worker) = guard.workers.get_mut(self.worker_slot_idx) {
                worker.turns = worker.turns.saturating_add(1);
                worker.current_item = None;
                worker.state = WorkPoolWorkerState::Dead;
            }
            if guard.is_drained() {
                self.inner.drained.notify_waiters();
            } else if !guard.pending_indices.is_empty() {
                respawn = true;
            }
        }
        if respawn {
            if let Ok(rt) = tokio::runtime::Handle::try_current() {
                let inner = Arc::clone(&self.inner);
                let handle = rt.spawn(async move {
                    run_worker_loop(inner).await;
                });
                let mut guard = lock(&self.inner.state);
                guard.handles.retain(|existing| !existing.is_finished());
                guard.handles.push(handle);
            } else {
                let mut guard = lock(&self.inner.state);
                while let Some(idx) = guard.pending_indices.pop_front() {
                    if let Some(item) = guard.items.get_mut(idx) {
                        if item.status == WorkPoolItemStatus::Queued {
                            item.status = WorkPoolItemStatus::Cancelled;
                            item.error =
                                Some("workpool runtime unavailable after worker panic".to_owned());
                        }
                    }
                }
                if guard.is_drained() {
                    self.inner.drained.notify_waiters();
                }
            }
        }
    }
}

struct ItemExecOutcome {
    status: WorkPoolItemStatus,
    output: Option<Value>,
    text: String,
    error: Option<String>,
}

async fn execute_pool_item(
    inner: &WorkPoolInner,
    worker_id: &str,
    turn_index: u64,
    item_id: &WorkPoolItemId,
    task: &WorkPoolTask,
    budget: SubagentBudget,
) -> ItemExecOutcome {
    let mut tracker = match BudgetTracker::start(budget, Arc::clone(&inner.clock)) {
        Ok(tr) => tr,
        Err(error) => {
            return ItemExecOutcome {
                status: WorkPoolItemStatus::Failed,
                output: None,
                text: String::new(),
                error: Some(error.to_string()),
            };
        }
    };

    if let BudgetDecision::Exceeded(reason) = tracker.record_request() {
        return ItemExecOutcome {
            status: WorkPoolItemStatus::Failed,
            output: None,
            text: String::new(),
            error: Some(reason.to_string()),
        };
    }

    let run_res = if let Some(remaining_ms) = tracker.remaining_runtime_ms() {
        match tokio::time::timeout(
            Duration::from_millis(remaining_ms),
            inner.runner.run_item(
                worker_id,
                turn_index,
                item_id,
                task,
                inner.cancel_signal.clone(),
            ),
        )
        .await
        {
            Ok(res) => res,
            Err(_) => Err(StructuredError::BudgetExceeded {
                reason: tracker.record_wall_clock_timeout(),
            }),
        }
    } else {
        inner
            .runner
            .run_item(
                worker_id,
                turn_index,
                item_id,
                task,
                inner.cancel_signal.clone(),
            )
            .await
    };

    if let BudgetDecision::Exceeded(reason) = tracker.check_runtime() {
        return ItemExecOutcome {
            status: WorkPoolItemStatus::Failed,
            output: None,
            text: String::new(),
            error: Some(reason.to_string()),
        };
    }

    match run_res {
        Ok(turn) => {
            if let Some(schema) = &inner.config.output_schema {
                let candidate = turn.output.as_ref().unwrap_or(&Value::Null);
                let check = schema.validate(candidate);
                if !check.is_valid() && inner.config.schema_mode == OutputSchemaMode::Strict {
                    return ItemExecOutcome {
                        status: WorkPoolItemStatus::Failed,
                        output: turn.output,
                        text: sanitize_and_redact(&turn.text, 2048),
                        error: Some(format!(
                            "workpool item output violated outputSchema: {}",
                            check.format_issues()
                        )),
                    };
                }
            }
            ItemExecOutcome {
                status: WorkPoolItemStatus::Completed,
                output: turn.output,
                text: sanitize_and_redact(&turn.text, 4096),
                error: None,
            }
        }
        Err(StructuredError::Cancelled { reason }) => ItemExecOutcome {
            status: WorkPoolItemStatus::Cancelled,
            output: None,
            text: String::new(),
            error: Some(sanitize_and_redact(&reason, 512)),
        },
        Err(error) => ItemExecOutcome {
            status: WorkPoolItemStatus::Failed,
            output: None,
            text: String::new(),
            error: Some(sanitize_and_redact(&error.to_string(), 512)),
        },
    }
}
