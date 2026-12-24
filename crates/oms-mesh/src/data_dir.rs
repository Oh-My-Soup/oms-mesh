//! The private directory in which a mesh program keeps its keys, its state and its transcript.

use std::{
    fs::{self, File, TryLockError},
    io::{self, ErrorKind},
    path::{self, Path, PathBuf},
    sync::Arc,
};

use oms_platform_user::private;
use serde::{Deserialize, Serialize, de::DeserializeOwned};

use crate::{
    control_plane::ControlPlane,
    error::MeshError,
    identity::{MeshIdentity, NodeId},
    protocol::RouterAddress,
    transport::Endpoint,
};

/// How a node reaches its mesh again after a restart.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Membership {
    pub(crate) control_plane: NodeId,
    pub(crate) endpoint: Endpoint,
    /// Set if the node uses one particular router.
    pub(crate) router: Option<RouterAddress>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Session {
    last: u64,
}

/// A data directory that no other program uses at the same time.
///
/// Copies share one lock, which ends with the last of them. Whatever writes to the directory keeps a
/// copy until it is done.
#[derive(Debug, Clone)]
pub(crate) struct DataDir(Arc<Locked>);

#[derive(Debug)]
struct Locked {
    /// Absolute, because other programs read paths that are made from it.
    path: PathBuf,
    lock: File,
}

impl DataDir {
    /// Opens the directory, and creates it if it is missing. Fails if other users can access it.
    pub(crate) fn open(path: &Path) -> Result<Self, MeshError> {
        let path = path::absolute(path)?;
        private::create_dir_all(&path)?;
        check_private(&path)?;
        let lock = private::open_or_create_file(&path.join("lock"))?;
        lock.try_lock().map_err(|error| match error {
            TryLockError::WouldBlock => MeshError::Busy(format!(
                "`{}` is used by another program, so it",
                path.display()
            )),
            TryLockError::Error(error) => error.into(),
        })?;
        Ok(Self(Arc::new(Locked { path, lock })))
    }

    pub(crate) fn node_identity(&self) -> Result<MeshIdentity, MeshError> {
        node_identity(&self.0.path)
    }

    pub(crate) fn transcript(&self) -> PathBuf {
        self.0.path.join("transcript.db")
    }

    /// Where programs of the same user reach the control plane in this directory.
    pub(crate) fn socket(&self) -> Endpoint {
        Endpoint::Local(self.0.path.join("mesh.sock"))
    }

    /// The key of the control plane and the file with its state. Creates both for a new mesh.
    ///
    /// Fails if only the state is missing. Without it, all revocations would be forgotten.
    pub(crate) fn control_plane(&self) -> Result<(MeshIdentity, PathBuf), MeshError> {
        let (key, state) = (
            self.0.path.join("control-plane.key"),
            self.0.path.join("control-plane.json"),
        );
        if !key.try_exists()? {
            if !state.try_exists()? {
                ControlPlane::create_state(&state)?;
            }
            MeshIdentity::generate()?.save_new(&key)?;
        } else if !state.try_exists()? {
            return Err(MeshError::invalid(
                "data directory",
                format!(
                    "`{}` is missing, and without it revoked nodes could come back",
                    state.display()
                ),
            ));
        }
        Ok((MeshIdentity::load(&key)?, state))
    }

    /// A number that is higher than in every earlier run, even if the clock was set back.
    pub(crate) fn next_session(&self, now_ms: u64) -> Result<u64, MeshError> {
        let path = self.0.path.join("session.json");
        let last = read_json::<Session>(&path)?.map_or(0, |session| session.last);
        let next = oms_mesh_kernel::next_sequence(last)
            .map_err(MeshError::Credential)?
            .max(now_ms);
        write_json(&path, &Session { last: next })?;
        Ok(next)
    }

    pub(crate) fn membership(&self) -> Result<Option<Membership>, MeshError> {
        membership(&self.0.path)
    }

    pub(crate) fn save_membership(&self, membership: &Membership) -> Result<(), MeshError> {
        write_json(&self.0.path.join("mesh.json"), membership)
    }
}

impl Drop for Locked {
    /// Closing the file is not enough. While another thread starts a program, that program has a
    /// copy of every open file for a moment, and the copy would keep the lock.
    #[expect(
        clippy::let_underscore_must_use,
        reason = "the lock ends in any case when the last copy of the file is closed"
    )]
    fn drop(&mut self) {
        let _ = self.lock.unlock();
    }
}

/// Fails if other users can access a file or directory. The error names a command that closes it to
/// them.
pub(crate) fn check_private(path: &Path) -> Result<(), MeshError> {
    private::check_private(path).map_err(|error| {
        if error.kind() != ErrorKind::PermissionDenied {
            return error.into();
        }
        // The command does not help with a file of somebody else.
        let advice = if private::is_owned_by_user(path).unwrap_or(false) {
            format!(
                ". This command closes it to them: {}",
                closing_command(path)
            )
        } else {
            String::new()
        };
        let text = format!("`{}`: {error}{advice}", path.display());
        io::Error::new(error.kind(), text).into()
    })
}

fn closing_command(path: &Path) -> String {
    let shown = path.display().to_string();
    if cfg!(windows) {
        let inherited = if path.is_dir() { "(OI)(CI)" } else { "" };
        // The three numbers are Everyone, Authenticated Users and Users in every language.
        format!(
            "icacls \"{shown}\" /inheritance:r /remove:g *S-1-1-0 *S-1-5-11 *S-1-5-32-545 \
             /grant:r \"%USERNAME%:{inherited}F\""
        )
    } else {
        format!("chmod go= '{}'", shown.replace('\'', r"'\''"))
    }
}

/// The identity of the node in a directory, which another program may be using.
pub(crate) fn node_identity(dir: &Path) -> Result<MeshIdentity, MeshError> {
    MeshIdentity::load_or_create(&dir.join("node.key"))
}

/// The mesh of the node in a directory, which another program may be using.
pub(crate) fn membership(dir: &Path) -> Result<Option<Membership>, MeshError> {
    read_json(&dir.join("mesh.json"))
}

fn read_json<T: DeserializeOwned>(path: &Path) -> Result<Option<T>, MeshError> {
    let json = match fs::read(path) {
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
        read => read?,
    };
    private::check_owner_only(path)?;
    serde_json::from_slice(&json).map(Some).map_err(|error| {
        MeshError::invalid("data directory", format!("`{}`: {error}", path.display()))
    })
}

fn write_json<T: Serialize>(path: &Path, value: &T) -> Result<(), MeshError> {
    let json =
        serde_json::to_vec_pretty(value).map_err(|error| MeshError::malformed("state", &error))?;
    private::replace_file(path, &json)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use tempfile::TempDir;

    use super::*;

    #[test]
    fn a_second_program_cannot_use_the_directory() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("mesh");
        let first = DataDir::open(&path).unwrap();
        assert!(matches!(DataDir::open(&path), Err(MeshError::Busy(_))));
        let copy = first.0.lock.try_clone().unwrap();
        drop(first);
        DataDir::open(&path).unwrap();
        drop(copy);
    }

    #[test]
    fn the_directory_is_free_after_the_last_copy_is_gone() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("mesh");
        let first = DataDir::open(&path).unwrap();
        let writer = first.clone();
        drop(first);
        assert!(matches!(DataDir::open(&path), Err(MeshError::Busy(_))));
        drop(writer);
        DataDir::open(&path).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn a_directory_that_others_can_access_is_refused_with_the_command_that_helps() {
        use std::os::unix::fs::PermissionsExt;

        let dir = TempDir::new().unwrap();
        let path = dir.path().join("it's mine");
        drop(DataDir::open(&path).unwrap());
        for mode in [0o755, 0o775, 0o710] {
            fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
            let error = DataDir::open(&path).unwrap_err().to_string();
            let command = format!("chmod go= '{}/it'\\''s mine'", dir.path().display());
            assert!(error.ends_with(&command), "{mode:o}: {error}");
        }
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        DataDir::open(&path).unwrap();
    }

    #[cfg(windows)]
    #[test]
    fn a_directory_that_others_can_read_is_refused_with_the_command_that_helps() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("mesh");
        drop(DataDir::open(&path).unwrap());
        let changed = std::process::Command::new("icacls")
            .arg(&path)
            .args(["/grant", "*S-1-5-32-545:(OI)(CI)R"])
            .output()
            .unwrap();
        assert!(changed.status.success(), "{changed:?}");
        let error = DataDir::open(&path).unwrap_err().to_string();
        assert!(error.contains("icacls"), "{error}");
    }

    #[test]
    fn a_session_is_always_higher_than_the_last_one() {
        let dir = TempDir::new().unwrap();
        let dir = DataDir::open(&dir.path().join("mesh")).unwrap();
        assert_eq!(dir.next_session(1_000).unwrap(), 1_000);
        assert_eq!(dir.next_session(1_000).unwrap(), 1_001);
        assert_eq!(dir.next_session(500).unwrap(), 1_002, "the clock went back");
        assert_eq!(dir.next_session(5_000).unwrap(), 5_000);
    }

    #[test]
    fn a_control_plane_without_its_state_does_not_start() {
        let dir = TempDir::new().unwrap();
        let dir = DataDir::open(&dir.path().join("mesh")).unwrap();
        let (identity, state) = dir.control_plane().unwrap();
        assert_eq!(dir.control_plane().unwrap().0.node_id(), identity.node_id());
        fs::remove_file(state).unwrap();
        let error = dir.control_plane().unwrap_err();
        assert!(error.to_string().contains("revoked"), "{error}");
    }
}
