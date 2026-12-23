//! The private directory in which a mesh program keeps its keys, its state and its transcript.

use std::{
    fs::{self, File, TryLockError},
    io::ErrorKind,
    path::{Path, PathBuf},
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
#[derive(Debug)]
pub(crate) struct DataDir {
    path: PathBuf,
    lock: File,
}

impl DataDir {
    /// Opens the directory, and creates it if it is missing.
    pub(crate) fn open(path: &Path) -> Result<Self, MeshError> {
        private::create_dir_all(path)?;
        private::check_owner_only(path)?;
        let lock = private::open_or_create_file(&path.join("lock"))?;
        lock.try_lock().map_err(|error| match error {
            TryLockError::WouldBlock => MeshError::Busy(format!(
                "`{}` is used by another program, so it",
                path.display()
            )),
            TryLockError::Error(error) => error.into(),
        })?;
        Ok(Self {
            path: path.to_owned(),
            lock,
        })
    }

    pub(crate) fn node_identity(&self) -> Result<MeshIdentity, MeshError> {
        node_identity(&self.path)
    }

    pub(crate) fn transcript(&self) -> PathBuf {
        self.path.join("transcript.db")
    }

    /// Where programs of the same user reach the control plane in this directory.
    pub(crate) fn socket(&self) -> Endpoint {
        Endpoint::Local(self.path.join("mesh.sock"))
    }

    /// The key of the control plane and the file with its state. Creates both for a new mesh.
    ///
    /// Fails if only the state is missing. Without it, all revocations would be forgotten.
    pub(crate) fn control_plane(&self) -> Result<(MeshIdentity, PathBuf), MeshError> {
        let (key, state) = (
            self.path.join("control-plane.key"),
            self.path.join("control-plane.json"),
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
        let path = self.path.join("session.json");
        let last = read_json::<Session>(&path)?.map_or(0, |session| session.last);
        let next = oms_mesh_kernel::next_sequence(last)
            .map_err(MeshError::Credential)?
            .max(now_ms);
        write_json(&path, &Session { last: next })?;
        Ok(next)
    }

    pub(crate) fn membership(&self) -> Result<Option<Membership>, MeshError> {
        membership(&self.path)
    }

    pub(crate) fn save_membership(&self, membership: &Membership) -> Result<(), MeshError> {
        write_json(&self.path.join("mesh.json"), membership)
    }
}

impl Drop for DataDir {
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
        let copy = first.lock.try_clone().unwrap();
        drop(first);
        DataDir::open(&path).unwrap();
        drop(copy);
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
