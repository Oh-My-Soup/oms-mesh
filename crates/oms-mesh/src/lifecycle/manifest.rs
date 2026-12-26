//! Persisted subagent state manifests for cross-restart cold revival and `/seance` inspection.
//!
//! Uses [`oms_platform_fs_safe::SafeDir`] atomic writes and bounded reads inside an owner-only
//! directory so manifests are cross-platform safe (Linux, macOS, Windows), symlink-proof, and
//! never leave open handles blocking cleanup.

use std::{
    fs, io,
    path::{Path, PathBuf},
};

use oms_contracts::{BranchId, RelativeResourcePath, SessionId};
use oms_platform_fs_safe::{EntryKind, FsSafeError, SafeDir};
use oms_platform_user::private;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::{
    address::MemberId,
    data_dir::check_private,
    lifecycle::{LifecycleError, SubagentLifecycleState},
    profiles::AgentProfileName,
    structured::{
        BudgetSnapshot, MAX_STEP_TEXT_BYTES, OutputSchemaSpec, StepProgress, StructuredError,
        sanitize_and_redact, sanitize_and_redact_json_value, sanitize_and_redact_label,
    },
    text::Label,
};

/// Current on-disk schema version for [`SubagentManifest`].
pub const SUBAGENT_MANIFEST_SCHEMA_VERSION: u32 = 1;
/// Maximum serialized byte size of a single persisted [`SubagentManifest`] (`CS-37`).
pub const MAX_MANIFEST_BYTES: usize = 256 * 1024;
/// Maximum persisted transcript tail entries stored inside one manifest (`CS-37`).
pub const MAX_PERSISTED_TRANSCRIPT_ENTRIES: usize = 512;
/// Maximum UTF-8 bytes retained per persisted transcript record (`CS-37`).
pub const MAX_TRANSCRIPT_RECORD_BYTES: usize = 4 * 1024;
/// Maximum manifest files loaded during a directory scan (`CS-37`).
pub const MAX_PERSISTED_MANIFESTS: usize = 512;

const MAX_TRANSCRIPT_ROLE_BYTES: usize = 64;
const MANIFEST_SUFFIX: &str = ".manifest.json";

/// Bounded, sanitized, redacted transcript entry persisted for cold revival and `/seance`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PersistedTranscriptRecord {
    pub seq: u64,
    pub timestamp_ms: u64,
    pub role: String,
    pub content: String,
}

/// Persisted subagent state manifest supporting cold revival across process restarts.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SubagentManifest {
    pub schema_version: u32,
    pub agent_id: MemberId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_id: Option<MemberId>,
    pub root_session_id: SessionId,
    pub branch_id: BranchId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<AgentProfileName>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<Label>,
    pub state: SubagentLifecycleState,
    pub read_only: bool,
    pub task_summary: Label,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_schema: Option<OutputSchemaSpec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub step_progress: Option<StepProgress>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub budget_snapshot: Option<BudgetSnapshot>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transcript_ref: Option<RelativeResourcePath>,
    #[serde(default)]
    pub transcript_tail: Vec<PersistedTranscriptRecord>,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parked_at_ms: Option<u64>,
    #[serde(default)]
    pub revival_count: u32,
    #[serde(default)]
    pub tombstoned: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub final_output: Option<Value>,
}

impl SubagentManifest {
    /// Validate manifest schema version, state/tombstone invariants, `step_progress`, and
    /// collection bounds fail-closed (`CS-34`, `CS-37`).
    pub fn validate(&self) -> Result<(), LifecycleError> {
        if self.schema_version != SUBAGENT_MANIFEST_SCHEMA_VERSION {
            return Err(LifecycleError::invalid(
                "schema_version",
                format!(
                    "unsupported manifest schema version {} (expected {SUBAGENT_MANIFEST_SCHEMA_VERSION})",
                    self.schema_version
                ),
            ));
        }
        if self.tombstoned && self.state != SubagentLifecycleState::Killed {
            return Err(LifecycleError::invalid(
                "tombstoned",
                format!(
                    "tombstoned manifest must be in `killed` state, found `{}`",
                    self.state
                ),
            ));
        }
        if !self.tombstoned && self.state == SubagentLifecycleState::Killed {
            return Err(LifecycleError::invalid(
                "tombstoned",
                "manifest in `killed` state must set `tombstoned = true`",
            ));
        }
        if let Some(progress) = &self.step_progress {
            progress.validate().map_err(map_structured_error)?;
        }
        if self.transcript_tail.len() > MAX_PERSISTED_TRANSCRIPT_ENTRIES {
            return Err(LifecycleError::LimitReached {
                what: "transcript_tail entries",
                limit: MAX_PERSISTED_TRANSCRIPT_ENTRIES,
            });
        }
        for record in &self.transcript_tail {
            if record.role.len() > MAX_TRANSCRIPT_ROLE_BYTES {
                return Err(LifecycleError::TooLarge {
                    what: "transcript record role",
                    size: record.role.len(),
                    limit: MAX_TRANSCRIPT_ROLE_BYTES,
                });
            }
            if record.content.len() > MAX_TRANSCRIPT_RECORD_BYTES {
                return Err(LifecycleError::TooLarge {
                    what: "transcript record content",
                    size: record.content.len(),
                    limit: MAX_TRANSCRIPT_RECORD_BYTES,
                });
            }
        }
        Ok(())
    }

    /// Sanitize and redact persisted metadata, step prompts, transcript tail entries, and
    /// structured final output in place (`CS-54`, `CS-55`, `R19`).
    pub(super) fn sanitize_metadata(&mut self) {
        self.task_summary = sanitize_and_redact_label(&self.task_summary);
        self.model = self.model.as_ref().map(sanitize_and_redact_label);
        if let Some(progress) = &mut self.step_progress {
            for prompt in &mut progress.prompts {
                *prompt = sanitize_and_redact(prompt, MAX_STEP_TEXT_BYTES);
            }
        }
        for record in &mut self.transcript_tail {
            record.role = sanitize_and_redact(&record.role, MAX_TRANSCRIPT_ROLE_BYTES);
            record.content = sanitize_and_redact(&record.content, MAX_TRANSCRIPT_RECORD_BYTES);
        }
        if let Some(output) = &mut self.final_output {
            sanitize_and_redact_json_value(output, MAX_MANIFEST_BYTES);
        }
    }

    /// Append a sanitized, redacted transcript record, evicting the oldest if at capacity.
    pub fn push_transcript_record(
        &mut self,
        timestamp_ms: u64,
        role: &str,
        content: &str,
    ) -> PersistedTranscriptRecord {
        let next_seq = self
            .transcript_tail
            .last()
            .map_or(1, |last| last.seq.saturating_add(1));
        let entry = PersistedTranscriptRecord {
            seq: next_seq,
            timestamp_ms,
            role: sanitize_and_redact(role, MAX_TRANSCRIPT_ROLE_BYTES),
            content: sanitize_and_redact(content, MAX_TRANSCRIPT_RECORD_BYTES),
        };
        if self.transcript_tail.len() >= MAX_PERSISTED_TRANSCRIPT_ENTRIES {
            self.transcript_tail.remove(0);
        }
        self.transcript_tail.push(entry.clone());
        self.updated_at_ms = timestamp_ms;
        entry
    }
}

/// Confined on-disk manifest store backed by [`SafeDir`].
#[derive(Debug, Clone)]
pub struct SubagentManifestStore {
    root_dir: PathBuf,
}

impl SubagentManifestStore {
    /// Open or create a private owner-only manifest store directory (`CS-34`).
    pub fn open(dir: &Path) -> Result<Self, LifecycleError> {
        ensure_private_dir(dir)?;
        // Verify SafeDir opens cleanly without symlinks.
        let _safe = SafeDir::open(dir).map_err(|error| map_fs_error(dir, error))?;
        Ok(Self {
            root_dir: dir.to_path_buf(),
        })
    }

    /// Path to the manifest store directory.
    pub fn root_dir(&self) -> &Path {
        &self.root_dir
    }

    /// Atomically persist `manifest` with owner-only permissions (`0o600` on Unix, owner-only ACL
    /// on Windows, `CS-49`) after validating invariants and redacting metadata labels (`CS-54`).
    pub fn save(&self, manifest: &SubagentManifest) -> Result<(), LifecycleError> {
        manifest.validate()?;
        let mut sanitized = manifest.clone();
        sanitized.sanitize_metadata();
        sanitized.validate()?;
        let encoded = serde_json::to_vec_pretty(&sanitized)
            .map_err(|error| LifecycleError::invalid("manifest", error.to_string()))?;
        if encoded.len() > MAX_MANIFEST_BYTES {
            return Err(LifecycleError::TooLarge {
                what: "subagent manifest",
                size: encoded.len(),
                limit: MAX_MANIFEST_BYTES,
            });
        }
        ensure_private_dir(&self.root_dir)?;
        let safe =
            SafeDir::open(&self.root_dir).map_err(|error| map_fs_error(&self.root_dir, error))?;
        let file_name = manifest_file_name(&sanitized.agent_id);
        let target_path = self.root_dir.join(&file_name);
        match safe.stat_entry(&file_name) {
            Ok(info) if info.kind == EntryKind::File => {}
            Ok(info) if info.kind == EntryKind::Symlink => {
                return Err(LifecycleError::UnsafePath {
                    path: target_path,
                    reason: "symlink blocked".to_owned(),
                });
            }
            Ok(info) => {
                return Err(LifecycleError::UnsafePath {
                    path: target_path,
                    reason: format!("expected regular file, found {:?}", info.kind),
                });
            }
            Err(FsSafeError::NotFound { .. }) => {}
            Err(error) => return Err(map_fs_error(&target_path, error)),
        }
        private::replace_file(&target_path, &encoded).map_err(|error| {
            if error.kind() == io::ErrorKind::InvalidInput && error.to_string().contains("symlink")
            {
                LifecycleError::UnsafePath {
                    path: target_path,
                    reason: error.to_string(),
                }
            } else {
                LifecycleError::Io(error)
            }
        })?;
        Ok(())
    }

    /// Load a single subagent manifest from disk, returning `Ok(None)` when absent.
    pub fn load(&self, agent_id: &MemberId) -> Result<Option<SubagentManifest>, LifecycleError> {
        ensure_private_dir(&self.root_dir)?;
        let safe =
            SafeDir::open(&self.root_dir).map_err(|error| map_fs_error(&self.root_dir, error))?;
        let file_name = manifest_file_name(agent_id);
        let read = match safe.read_file_bounded(&file_name, MAX_MANIFEST_BYTES) {
            Ok(data) => data,
            Err(FsSafeError::NotFound { .. }) => return Ok(None),
            Err(error) => return Err(map_fs_error(&self.root_dir.join(&file_name), error)),
        };
        if read.truncated {
            return Err(LifecycleError::TooLarge {
                what: "subagent manifest",
                size: usize::try_from(read.total_size_bytes).unwrap_or(usize::MAX),
                limit: MAX_MANIFEST_BYTES,
            });
        }
        let mut manifest: SubagentManifest = serde_json::from_slice(&read.bytes)
            .map_err(|error| LifecycleError::invalid("manifest", error.to_string()))?;
        manifest.validate()?;
        if !manifest
            .agent_id
            .as_str()
            .eq_ignore_ascii_case(agent_id.as_str())
        {
            return Err(LifecycleError::invalid(
                "manifest.agent_id",
                format!(
                    "manifest file `{file_name}` belonged to `{}` instead of `{agent_id}`",
                    manifest.agent_id
                ),
            ));
        }
        manifest.sanitize_metadata();
        manifest.validate()?;
        Ok(Some(manifest))
    }

    /// Scan and load all valid persisted manifests in deterministic order (bounded by
    /// [`MAX_PERSISTED_MANIFESTS`]). Fails closed on directory truncation, mismatched manifest
    /// filenames, or symlinked manifest entries (`CS-34`, `CS-37`).
    pub fn list_all(&self) -> Result<Vec<SubagentManifest>, LifecycleError> {
        ensure_private_dir(&self.root_dir)?;
        let safe =
            SafeDir::open(&self.root_dir).map_err(|error| map_fs_error(&self.root_dir, error))?;
        let max_scan = MAX_PERSISTED_MANIFESTS.saturating_mul(2);
        let listing = safe
            .list_dir_page_bounded("", max_scan)
            .map_err(|error| map_fs_error(&self.root_dir, error))?;
        if listing.truncated {
            return Err(LifecycleError::LimitReached {
                what: "manifest directory entries",
                limit: max_scan,
            });
        }
        let mut manifests = Vec::new();
        for entry in listing.entries {
            if !entry.name.ends_with(MANIFEST_SUFFIX) {
                continue;
            }
            if entry.kind == EntryKind::Symlink {
                return Err(LifecycleError::UnsafePath {
                    path: self.root_dir.join(&entry.name),
                    reason: "manifest file must not be a symlink".to_owned(),
                });
            }
            if entry.kind != EntryKind::File {
                return Err(LifecycleError::UnsafePath {
                    path: self.root_dir.join(&entry.name),
                    reason: format!("expected regular manifest file, found {:?}", entry.kind),
                });
            }
            if manifests.len() >= MAX_PERSISTED_MANIFESTS {
                return Err(LifecycleError::LimitReached {
                    what: "persisted subagent manifests",
                    limit: MAX_PERSISTED_MANIFESTS,
                });
            }
            let read = safe
                .read_file_bounded(&entry.name, MAX_MANIFEST_BYTES)
                .map_err(|error| map_fs_error(&self.root_dir.join(&entry.name), error))?;
            if read.truncated {
                return Err(LifecycleError::TooLarge {
                    what: "subagent manifest",
                    size: usize::try_from(read.total_size_bytes).unwrap_or(usize::MAX),
                    limit: MAX_MANIFEST_BYTES,
                });
            }
            let mut manifest: SubagentManifest = serde_json::from_slice(&read.bytes)
                .map_err(|error| LifecycleError::invalid("manifest", error.to_string()))?;
            manifest.validate()?;
            let expected_name = manifest_file_name(&manifest.agent_id);
            if entry.name != expected_name {
                return Err(LifecycleError::invalid(
                    "manifest.agent_id",
                    format!(
                        "manifest file `{}` does not match canonical filename `{expected_name}` for `{}`",
                        entry.name, manifest.agent_id
                    ),
                ));
            }
            manifest.sanitize_metadata();
            manifest.validate()?;
            manifests.push(manifest);
        }
        Ok(manifests)
    }

    /// Delete the persisted manifest file for `agent_id`, ignoring missing files.
    pub fn delete(&self, agent_id: &MemberId) -> Result<(), LifecycleError> {
        ensure_private_dir(&self.root_dir)?;
        let safe =
            SafeDir::open(&self.root_dir).map_err(|error| map_fs_error(&self.root_dir, error))?;
        let file_name = manifest_file_name(agent_id);
        match safe.remove_file(&file_name) {
            Ok(()) | Err(FsSafeError::NotFound { .. }) => Ok(()),
            Err(error) => Err(map_fs_error(&self.root_dir.join(&file_name), error)),
        }
    }
}

/// Deterministic, collision-free, Windows-safe manifest filename (`<slug>-<16hex>.manifest.json`).
fn manifest_file_name(agent_id: &MemberId) -> String {
    let lower = agent_id.as_str().to_ascii_lowercase();
    let digest = Sha256::digest(lower.as_bytes());
    let mut short_hash = String::with_capacity(16);
    for byte in digest.iter().take(8) {
        use std::fmt::Write as _;
        #[expect(
            clippy::let_underscore_must_use,
            reason = "writing hex digits into a String cannot fail"
        )]
        let _ = write!(&mut short_hash, "{byte:02x}");
    }
    let slug: String = lower
        .chars()
        .take(32)
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
                ch
            } else {
                '_'
            }
        })
        .collect();
    format!("agent-{slug}-{short_hash}{MANIFEST_SUFFIX}")
}

fn ensure_private_dir(dir: &Path) -> Result<(), LifecycleError> {
    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(LifecycleError::UnsafePath {
                    path: dir.to_path_buf(),
                    reason: "manifest directory must not be a symlink".to_owned(),
                });
            }
            if !meta.file_type().is_dir() {
                return Err(LifecycleError::UnsafePath {
                    path: dir.to_path_buf(),
                    reason: "manifest path exists and is not a directory".to_owned(),
                });
            }
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            private::create_dir_all(dir)?;
        }
        Err(error) => return Err(LifecycleError::Io(error)),
    }
    check_private(dir).map_err(|error| LifecycleError::UnsafePath {
        path: dir.to_path_buf(),
        reason: error.to_string(),
    })?;
    Ok(())
}

fn map_structured_error(error: StructuredError) -> LifecycleError {
    match error {
        StructuredError::Invalid { field, reason } => LifecycleError::invalid(field, reason),
        StructuredError::LimitReached { what, limit } => {
            LifecycleError::LimitReached { what, limit }
        }
        StructuredError::TooLarge { what, size, limit } => {
            LifecycleError::TooLarge { what, size, limit }
        }
        other => LifecycleError::invalid("step_progress", other.to_string()),
    }
}

fn map_fs_error(path: &Path, error: FsSafeError) -> LifecycleError {
    match error {
        FsSafeError::SymlinkBlocked { path: reason_path } => LifecycleError::UnsafePath {
            path: PathBuf::from(reason_path),
            reason: "symlink blocked".to_owned(),
        },
        FsSafeError::PathEscape { path: escaped } => LifecycleError::UnsafePath {
            path: PathBuf::from(escaped),
            reason: "path escape blocked".to_owned(),
        },
        FsSafeError::NotARegularFile { kind, .. } => LifecycleError::UnsafePath {
            path: path.to_path_buf(),
            reason: format!("expected regular file, found {kind}"),
        },
        FsSafeError::NotADirectory { .. } => LifecycleError::UnsafePath {
            path: path.to_path_buf(),
            reason: "expected directory".to_owned(),
        },
        other => LifecycleError::FsSafe(other),
    }
}
