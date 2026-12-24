//! Invitations: how a new node gets its first credential.
//!
//! An invitation can be used once and only for a limited time. Its text names the identity of the
//! control plane, so the new node knows whom it has to reach before it reveals the secret.

use std::{borrow::Cow, fmt, str::FromStr};

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::{
    address::serde_as_text,
    canonical::Canonical,
    error::MeshError,
    identity::{NodeId, decode_hex, random_bytes},
};

const INVITE_PREFIX: &str = "omsmesh-invite1";

/// Hides every invitation in a text, also one with a mistake in it. For errors and logs, which can
/// quote what somebody has typed in the wrong place.
pub fn redact(text: &str) -> Cow<'_, str> {
    let mut pieces = text.split(INVITE_PREFIX);
    let mut shown = Cow::Borrowed(pieces.next().unwrap_or_default());
    for piece in pieces {
        let shown = shown.to_mut();
        shown.push_str(INVITE_PREFIX);
        let secret = piece
            .strip_prefix('-')
            .filter(|rest| rest.starts_with(|ch: char| ch.is_ascii_alphanumeric()));
        let Some(secret) = secret else {
            shown.push_str(piece);
            continue;
        };
        shown.push_str("-<redacted>");
        let end = secret.find(|ch: char| ch.is_whitespace() || matches!(ch, '"' | '\'' | '`'));
        shown.push_str(end.and_then(|end| secret.get(end..)).unwrap_or_default());
    }
    shown
}

/// Tells invitations apart. It is no secret.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct InviteId([u8; 8]);

impl fmt::Display for InviteId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&hex::encode(self.0))
    }
}

impl fmt::Debug for InviteId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl FromStr for InviteId {
    type Err = MeshError;

    fn from_str(text: &str) -> Result<Self, MeshError> {
        decode_hex("invitation", text).map(Self)
    }
}

serde_as_text!(InviteId);

/// The part of an invitation that has to stay secret.
#[derive(Clone)]
pub struct InviteSecret(Zeroizing<[u8; 32]>);

impl InviteSecret {
    /// What the control plane stores. The secret cannot be computed from it.
    pub(crate) fn digest(&self) -> [u8; 32] {
        Canonical::new("invite-secret").bytes(&*self.0).digest()
    }
}

impl fmt::Debug for InviteSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}

/// Only for the encrypted connection to the control plane.
impl Serialize for InviteSecret {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&Zeroizing::new(hex::encode(*self.0)))
    }
}

impl<'de> Deserialize<'de> for InviteSecret {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let digits = Zeroizing::new(String::deserialize(deserializer)?);
        let mut secret = Zeroizing::new([0; 32]);
        // The digits are not part of the error, because they are the secret.
        hex::decode_to_slice(&*digits, &mut *secret)
            .map_err(|_| serde::de::Error::custom("the secret of the invitation is malformed"))?;
        Ok(Self(secret))
    }
}

/// An invitation to join a mesh.
#[derive(Debug, Clone)]
pub struct Invite {
    /// The control plane that issued the invitation.
    pub control_plane: NodeId,
    pub id: InviteId,
    pub(crate) secret: InviteSecret,
}

impl Invite {
    pub(crate) fn new(control_plane: NodeId) -> Result<Self, MeshError> {
        Ok(Self {
            control_plane,
            id: InviteId(random_bytes()?),
            secret: InviteSecret(Zeroizing::new(random_bytes()?)),
        })
    }

    /// The text to hand over to the new node. Whoever has it can join the mesh in its place.
    pub fn reveal(&self) -> String {
        format!(
            "{INVITE_PREFIX}-{}-{}-{}",
            self.control_plane.to_hex(),
            self.id,
            hex::encode(*self.secret.0)
        )
    }
}

/// Only for the encrypted connection to whoever may invite nodes.
impl Serialize for Invite {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&Zeroizing::new(self.reveal()))
    }
}

impl<'de> Deserialize<'de> for Invite {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Zeroizing::new(String::deserialize(deserializer)?)
            .parse()
            .map_err(serde::de::Error::custom)
    }
}

impl FromStr for Invite {
    type Err = MeshError;

    fn from_str(text: &str) -> Result<Self, MeshError> {
        // The text can contain a valid secret, so no error quotes it.
        let malformed = || {
            MeshError::invalid(
                "invitation",
                format!(
                    "it does not have the form `{INVITE_PREFIX}-<control plane>-<ID>-<secret>`"
                ),
            )
        };
        let mut parts = text.trim().split('-');
        let mut next = || parts.next().ok_or_else(malformed);
        let prefix = [next()?, next()?].join("-");
        let (control_plane, id, secret) = (next()?, next()?, next()?);
        if prefix != INVITE_PREFIX || parts.next().is_some() {
            return Err(malformed());
        }
        let mut bytes = Zeroizing::new([0; 32]);
        hex::decode_to_slice(secret, &mut *bytes).map_err(|_| malformed())?;
        Ok(Self {
            control_plane: control_plane.parse().map_err(|_| malformed())?,
            id: id.parse().map_err(|_| malformed())?,
            secret: InviteSecret(bytes),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::MeshIdentity;

    #[test]
    fn the_text_form_is_complete_and_no_other_form_shows_the_secret() {
        let control_plane = MeshIdentity::from_secret_bytes(&[1; 32]).node_id();
        let invite = Invite::new(control_plane).unwrap();
        let text = invite.reveal();
        let read: Invite = text.parse().unwrap();
        assert_eq!(read.control_plane, control_plane);
        assert_eq!(read.id, invite.id);
        assert_eq!(read.secret.digest(), invite.secret.digest());

        let secret = text.rsplit('-').next().unwrap();
        assert!(!format!("{invite:?}").contains(secret));
        let broken = format!("{text}-extra").parse::<Invite>().unwrap_err();
        assert!(!broken.to_string().contains(secret), "{broken}");
        let short = text.strip_suffix(|_: char| true).unwrap();
        let broken = short.parse::<Invite>().unwrap_err().to_string();
        assert!(!broken.contains(secret.get(..60).unwrap()), "{broken}");
    }

    #[test]
    fn invitations_are_hidden_wherever_they_stand_in_a_text() {
        assert_eq!(redact("nothing to hide"), "nothing to hide");
        let form = "it is not `omsmesh-invite1-<control plane>-<ID>-<secret>`";
        assert_eq!(redact(form), form);
        assert_eq!(
            redact("'\"omsmesh-invite1-ab-cd-ef\"' and omsmesh-invite1-12-34-56-x, then"),
            "'\"omsmesh-invite1-<redacted>\"' and omsmesh-invite1-<redacted> then"
        );
    }
}
