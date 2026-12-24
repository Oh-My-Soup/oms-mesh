//! Ed25519 identities of nodes and agents, and the private files that hold them.
//!
//! An identity is a signing key. Its [`NodeId`] is the SHA-256 digest of the public key, so nobody
//! can choose it, and whoever claims one has to prove that they hold the key.

use std::{
    ffi::OsString,
    fmt,
    fs::{self, File},
    io::{self, ErrorKind, Read, Write},
    path::Path,
    str::FromStr,
};

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use oms_mesh_kernel::PrincipalId;
use oms_platform_user::{TEMP_FILE_PREFIX, private, sync_directory};
use zeroize::Zeroizing;

use crate::{
    address::{printable, serde_as_text},
    canonical::Canonical,
    data_dir::check_private,
    error::MeshError,
};

/// The text before the digits of a node ID.
const NODE_ID_PREFIX: &str = "node:";
/// A key file holds 64 hexadecimal digits and a line feed. Longer files are something else.
const MAX_KEY_FILE_BYTES: u64 = 128;

/// The identity of a node or of an agent with a key of its own.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NodeId([u8; 32]);

impl NodeId {
    /// The ID that belongs to a public key.
    pub fn of(key: &PublicKey) -> Self {
        Self(Canonical::new("node-id").bytes(key.0.as_bytes()).digest())
    }

    /// The 64 digits without the prefix.
    pub fn to_hex(&self) -> String {
        hex::encode(self.0)
    }

    /// The first 12 digits, to show to people. Never compare or look up this form.
    pub fn short(&self) -> String {
        self.to_hex().chars().take(12).collect()
    }

    /// The same 256 bits as the kernel sees them.
    pub(crate) const fn principal(&self) -> PrincipalId {
        PrincipalId::new(self.0)
    }

    pub(crate) const fn from_principal(principal: PrincipalId) -> Self {
        Self(principal.0)
    }
}

impl fmt::Display for NodeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{NODE_ID_PREFIX}{}", self.to_hex())
    }
}

impl fmt::Debug for NodeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl FromStr for NodeId {
    type Err = MeshError;

    fn from_str(text: &str) -> Result<Self, MeshError> {
        let digits = text.strip_prefix(NODE_ID_PREFIX).unwrap_or(text);
        decode_hex("node ID", digits).map(Self)
    }
}

serde_as_text!(NodeId);

/// Reads exactly `N` bytes from hexadecimal digits.
pub(crate) fn decode_hex<const N: usize>(
    what: &'static str,
    digits: &str,
) -> Result<[u8; N], MeshError> {
    let mut bytes = [0; N];
    hex::decode_to_slice(digits, &mut bytes)
        .map_err(|error| MeshError::invalid(what, format!("`{}`: {error}", printable(digits))))?;
    Ok(bytes)
}

/// Fills an array from the random number generator of the system.
pub(crate) fn random_bytes<const N: usize>() -> Result<[u8; N], MeshError> {
    let mut bytes = [0; N];
    getrandom::fill(&mut bytes).map_err(MeshError::Random)?;
    Ok(bytes)
}

/// The public half of an identity.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct PublicKey(VerifyingKey);

impl PublicKey {
    pub(crate) fn from_bytes(bytes: &[u8; 32]) -> Result<Self, MeshError> {
        VerifyingKey::from_bytes(bytes)
            .map(Self)
            .map_err(|error| MeshError::invalid("public key", error.to_string()))
    }

    /// Checks a signature. `what` names the signed value in the error.
    pub(crate) fn verify(
        &self,
        what: &'static str,
        message: &Canonical,
        signature: &MeshSignature,
    ) -> Result<(), MeshError> {
        self.0
            .verify_strict(message.as_bytes(), &Signature::from_bytes(&signature.0))
            .map_err(|_| MeshError::BadSignature(what))
    }

    pub fn node_id(&self) -> NodeId {
        NodeId::of(self)
    }

    pub(crate) fn as_bytes(&self) -> &[u8; 32] {
        self.0.as_bytes()
    }
}

impl fmt::Display for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&hex::encode(self.0.as_bytes()))
    }
}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl FromStr for PublicKey {
    type Err = MeshError;

    fn from_str(text: &str) -> Result<Self, MeshError> {
        Self::from_bytes(&decode_hex("public key", text)?)
    }
}

serde_as_text!(PublicKey);

/// An Ed25519 signature.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct MeshSignature([u8; 64]);

impl MeshSignature {
    pub(crate) fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Display for MeshSignature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&hex::encode(self.0))
    }
}

/// A signature is part of a credential, so it does not belong in a log.
impl fmt::Debug for MeshSignature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<signature>")
    }
}

impl FromStr for MeshSignature {
    type Err = MeshError;

    fn from_str(text: &str) -> Result<Self, MeshError> {
        decode_hex("signature", text).map(Self)
    }
}

serde_as_text!(MeshSignature);

/// The key pair of a node, or of an agent that signs for itself.
#[derive(Clone)]
pub struct MeshIdentity {
    signing_key: SigningKey,
    public_key: PublicKey,
    node_id: NodeId,
}

impl fmt::Debug for MeshIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MeshIdentity")
            .field("node_id", &self.node_id)
            .field("signing_key", &"<redacted>")
            .finish_non_exhaustive()
    }
}

impl MeshIdentity {
    pub fn generate() -> Result<Self, MeshError> {
        let secret = Zeroizing::new(random_bytes()?);
        Ok(Self::from_secret_bytes(&secret))
    }

    pub fn from_secret_bytes(secret: &[u8; 32]) -> Self {
        let signing_key = SigningKey::from_bytes(secret);
        let public_key = PublicKey(signing_key.verifying_key());
        Self {
            signing_key,
            public_key,
            node_id: public_key.node_id(),
        }
    }

    pub fn node_id(&self) -> NodeId {
        self.node_id
    }

    pub fn public_key(&self) -> PublicKey {
        self.public_key
    }

    pub(crate) fn sign(&self, message: &Canonical) -> MeshSignature {
        MeshSignature(self.signing_key.sign(message.as_bytes()).to_bytes())
    }

    /// Reads a key that [`Self::save_new`] wrote. Fails if other users can read or change it.
    pub fn load(path: &Path) -> Result<Self, MeshError> {
        check_private(path)?;
        let mut text = Zeroizing::new(String::new());
        File::open(path)?
            .take(MAX_KEY_FILE_BYTES)
            .read_to_string(&mut text)?;
        // Not `decode_hex`: its error would quote the content.
        let mut secret = Zeroizing::new([0; 32]);
        hex::decode_to_slice(text.trim_end(), &mut *secret).map_err(|_| {
            MeshError::invalid("key file", format!("`{}` holds no key", path.display()))
        })?;
        Ok(Self::from_secret_bytes(&secret))
    }

    /// Writes the key to a new file that only the current user can read. Never replaces a file, and
    /// leaves none behind if it fails.
    pub fn save_new(&self, path: &Path) -> Result<(), MeshError> {
        let digits = Zeroizing::new(hex::encode(self.signing_key.as_bytes()));
        write_new(path, |file| {
            file.write_all(digits.as_bytes())?;
            file.write_all(b"\n")
        })
    }

    /// Reads the key, or creates one if the file is missing.
    pub fn load_or_create(path: &Path) -> Result<Self, MeshError> {
        match Self::load(path) {
            Err(MeshError::Io(error)) if error.kind() == ErrorKind::NotFound => {
                let identity = Self::generate()?;
                identity.save_new(path)?;
                Ok(identity)
            }
            loaded => loaded,
        }
    }
}

/// Creates a private file that appears under its name only when it is complete.
fn write_new(
    path: &Path,
    write: impl FnOnce(&mut File) -> io::Result<()>,
) -> Result<(), MeshError> {
    let file_name = path
        .file_name()
        .ok_or_else(|| MeshError::invalid("key file", "the path has no file name"))?;
    let mut temp_name = OsString::from(TEMP_FILE_PREFIX);
    temp_name.push(file_name);
    temp_name.push(format!("-{}", hex::encode(random_bytes::<8>()?)));
    let temp_path = path.with_file_name(temp_name);

    let file = private::create_new_file(&temp_path)?;
    let published = publish(file, &temp_path, path, write);
    let removed = fs::remove_file(&temp_path);
    published?;
    removed?;
    let parent = path.parent().filter(|dir| !dir.as_os_str().is_empty());
    sync_directory(parent.unwrap_or_else(|| Path::new(".")))?;
    Ok(())
}

fn publish(
    mut file: File,
    temp_path: &Path,
    path: &Path,
    write: impl FnOnce(&mut File) -> io::Result<()>,
) -> io::Result<()> {
    write(&mut file)?;
    file.sync_all()?;
    drop(file);
    // Unlike a rename, a second name for the file never replaces another file.
    fs::hard_link(temp_path, path)
}

#[cfg(test)]
mod tests {
    use tempfile::TempDir;

    use super::*;

    #[test]
    fn the_id_follows_from_the_key_and_survives_its_text_form() {
        let one = MeshIdentity::from_secret_bytes(&[1; 32]);
        assert_eq!(
            one.node_id(),
            MeshIdentity::from_secret_bytes(&[1; 32]).node_id()
        );
        assert_ne!(
            one.node_id(),
            MeshIdentity::from_secret_bytes(&[2; 32]).node_id()
        );
        let text = one.node_id().to_string();
        assert!(text.starts_with("node:") && text.len() == 69, "{text}");
        assert_eq!(text.parse::<NodeId>().unwrap(), one.node_id());
        assert!(text.get(..68).unwrap().parse::<NodeId>().is_err());
    }

    #[test]
    fn a_signature_is_bound_to_its_key_its_message_and_its_domain() {
        let signer = MeshIdentity::from_secret_bytes(&[1; 32]);
        let message = Canonical::new("test").text("hello");
        let signature = signer.sign(&message);
        signer
            .public_key()
            .verify("message", &message, &signature)
            .unwrap();

        let other = MeshIdentity::from_secret_bytes(&[2; 32]).public_key();
        assert!(other.verify("message", &message, &signature).is_err());
        for changed in [
            Canonical::new("test").text("hallo"),
            Canonical::new("other").text("hello"),
        ] {
            assert!(
                signer
                    .public_key()
                    .verify("message", &changed, &signature)
                    .is_err()
            );
        }
    }

    #[test]
    fn debug_output_does_not_contain_the_secret() {
        let identity = MeshIdentity::from_secret_bytes(&[0xab; 32]);
        let shown = format!("{identity:?} {identity:#?}");
        assert!(shown.contains("<redacted>"));
        assert!(!shown.contains("abab") && !shown.contains("171, 171"));
    }

    #[test]
    fn a_saved_key_is_private_and_is_never_overwritten() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("node.key");
        let created = MeshIdentity::load_or_create(&path).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        let loaded = MeshIdentity::load_or_create(&path).unwrap();
        assert_eq!(loaded.node_id(), created.node_id());
        let other = MeshIdentity::generate().unwrap();
        assert!(other.save_new(&path).is_err());
        assert_eq!(
            MeshIdentity::load(&path).unwrap().node_id(),
            created.node_id()
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_key_that_others_can_read_is_refused() {
        use std::os::unix::fs::PermissionsExt;

        let dir = TempDir::new().unwrap();
        let path = dir.path().join("node.key");
        MeshIdentity::generate().unwrap().save_new(&path).unwrap();
        MeshIdentity::load(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o640)).unwrap();
        let error = MeshIdentity::load(&path).unwrap_err();
        assert!(
            error.to_string().contains("other users can access"),
            "{error}"
        );
        assert!(error.to_string().contains("chmod go= "), "{error}");
    }

    #[test]
    fn a_key_that_was_not_written_completely_leaves_no_file() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("node.key");
        let failed = write_new(&path, |file| {
            file.write_all(b"abc")?;
            Err(ErrorKind::StorageFull.into())
        });
        assert!(matches!(failed, Err(MeshError::Io(_))), "{failed:?}");
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);

        let created = MeshIdentity::load_or_create(&path).unwrap();
        let loaded = MeshIdentity::load(&path).unwrap();
        assert_eq!(loaded.node_id(), created.node_id());
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    #[test]
    fn the_error_for_a_broken_key_file_does_not_quote_it() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("node.key");
        let mut file = private::create_new_file(&path).unwrap();
        file.write_all(b"abc-not-a-real-key").unwrap();
        drop(file);
        let error = MeshIdentity::load(&path).unwrap_err().to_string();
        assert!(!error.contains("abc-not-a-real-key"), "{error}");
    }
}
