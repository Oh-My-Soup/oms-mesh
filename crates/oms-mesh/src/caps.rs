//! What a credential, a policy rule or a member may do.

use std::{fmt, ops::BitOr, str::FromStr};

use oms_mesh_kernel::CapSet;

use crate::{
    address::{printable, serde_as_text},
    error::MeshError,
};

/// A set of capabilities.
#[derive(Clone, Copy, PartialEq, Eq, Default, Hash)]
pub struct MeshCap(u32);

impl MeshCap {
    /// Change the policy, invite nodes and revoke them.
    pub const ADMIN_POLICY: Self = Self(1 << 6);
    /// Everything.
    pub const ALL: Self = Self((1 << 7) - 1);
    /// Learn that a member or a service exists.
    pub const DISCOVER: Self = Self(1);
    /// Offer a service to other nodes.
    pub const EXPOSE_SERVICE: Self = Self(1 << 4);
    /// Call a tool or another service.
    pub const INVOKE_TOOL: Self = Self(1 << 1);
    const NAMES: [(Self, &'static str); 7] = [
        (Self::DISCOVER, "discover"),
        (Self::INVOKE_TOOL, "invoke-tool"),
        (Self::SEND_A2A, "send-a2a"),
        (Self::SPAWN_WORKER, "spawn-worker"),
        (Self::EXPOSE_SERVICE, "expose-service"),
        (Self::ROUTE_RELAY, "route-relay"),
        (Self::ADMIN_POLICY, "admin-policy"),
    ];
    pub const NONE: Self = Self(0);
    /// Relay messages between other nodes.
    pub const ROUTE_RELAY: Self = Self(1 << 5);
    /// Send messages to members and channels, and receive those of a channel.
    pub const SEND_A2A: Self = Self(1 << 2);
    /// Start, steer and stop workers.
    pub const SPAWN_WORKER: Self = Self(1 << 3);

    /// What a member of a swarm needs to take part: see others and talk to them.
    pub const fn worker() -> Self {
        Self::DISCOVER.union(Self::SEND_A2A)
    }

    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    pub fn is_empty(self) -> bool {
        self == Self::NONE
    }

    /// Whether every capability of `other` is in this set.
    pub fn contains(self, other: Self) -> bool {
        other.kernel().subset_of(self.kernel())
    }

    /// The capabilities that are in both sets.
    pub fn intersection(self, other: Self) -> Self {
        Self(self.kernel().intersect(other.kernel()).bits())
    }

    pub(crate) const fn kernel(self) -> CapSet {
        CapSet::new(self.0)
    }

    fn names(self) -> impl Iterator<Item = &'static str> {
        Self::NAMES
            .into_iter()
            .filter(move |(cap, _)| self.contains(*cap))
            .map(|(_, name)| name)
    }
}

impl BitOr for MeshCap {
    type Output = Self;

    fn bitor(self, rhs: Self) -> Self {
        self.union(rhs)
    }
}

/// The names with commas between them, or `none`.
impl fmt::Display for MeshCap {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.is_empty() {
            return f.write_str("none");
        }
        for (index, name) in self.names().enumerate() {
            if index > 0 {
                f.write_str(",")?;
            }
            f.write_str(name)?;
        }
        Ok(())
    }
}

impl fmt::Debug for MeshCap {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "MeshCap({self})")
    }
}

impl FromStr for MeshCap {
    type Err = MeshError;

    /// Accepts names with commas between them, `all` and `none`. An unknown name is an error, so a
    /// newer capability is never dropped without notice.
    fn from_str(text: &str) -> Result<Self, MeshError> {
        match text {
            "all" => return Ok(Self::ALL),
            "none" => return Ok(Self::NONE),
            _ => {}
        }
        text.split(',').try_fold(Self::NONE, |set, name| {
            Self::NAMES
                .iter()
                .find(|(_, known)| *known == name.trim())
                .map(|(cap, _)| set | *cap)
                .ok_or_else(|| {
                    let known: Vec<_> = Self::ALL.names().collect();
                    MeshError::invalid(
                        "capability",
                        format!("`{}` is none of {}", printable(name), known.join(", ")),
                    )
                })
        })
    }
}

serde_as_text!(MeshCap);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_text_form_names_every_capability_and_nothing_else() {
        let some = MeshCap::SEND_A2A | MeshCap::DISCOVER;
        assert_eq!(some.to_string(), "discover,send-a2a");
        for set in [MeshCap::ALL, MeshCap::NONE, some] {
            assert_eq!(set.to_string().parse::<MeshCap>().unwrap(), set);
        }
        assert_eq!("all".parse::<MeshCap>().unwrap(), MeshCap::ALL);
        assert!("discover,fly".parse::<MeshCap>().is_err());
        assert!("".parse::<MeshCap>().is_err());
    }

    #[test]
    fn a_set_contains_only_what_it_has_completely() {
        let some = MeshCap::SEND_A2A | MeshCap::DISCOVER;
        assert!(some.contains(MeshCap::DISCOVER));
        assert!(!some.contains(MeshCap::DISCOVER | MeshCap::ADMIN_POLICY));
        assert_eq!(
            some.intersection(MeshCap::DISCOVER | MeshCap::ADMIN_POLICY),
            MeshCap::DISCOVER
        );
    }
}
