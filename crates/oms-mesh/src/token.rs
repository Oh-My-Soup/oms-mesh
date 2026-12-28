//! Credentials that any node can check without asking anybody, and that their holders can narrow.
//!
//! The control plane signs a [`RootGrant`] for one node. The holder may pass it on by adding an
//! [`AttenuationBlock`], which names the next holder and what is left of the grant. A block is
//! signed with the key of the holder before it, over everything that comes before it. Whoever holds
//! the last key can therefore use the credential, and nobody else can, also not after stealing it.
//!
//! This module checks the signatures. Whether each block only narrows what it got, and whether the
//! credential is expired or revoked, is decided by `oms-mesh-kernel`.

use std::{fmt, str::FromStr};

use oms_mesh_kernel as kernel;
use serde::{Deserialize, Serialize};

use crate::{
    address::{MemberAddress, MemberId, NodeName},
    canonical::Canonical,
    caps::MeshCap,
    error::MeshError,
    identity::{MeshIdentity, MeshSignature, NodeId, PublicKey},
    policy::{TargetPattern, kernel_text},
    text::utc,
};

/// Most times that a credential can be passed on.
pub const MAX_TOKEN_HOPS: usize = 8;
/// Most target patterns in one grant. A worker gets one for each of its channels.
pub const MAX_SCOPE_PATTERNS: usize = 40;
/// Most delegating members recorded on a single delegation hop.
pub const MAX_DELEGATORS_PER_HOP: usize = 64;
/// Version 2 credentials sign the list of delegators on every hop.
const TOKEN_PREFIX: &str = "omsmesh-token2-";
/// Longest encoded token. The largest valid one has about 130 KiB.
const MAX_TOKEN_TEXT_BYTES: usize = 256 * 1024;

/// What the control plane grants to one node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RootGrant {
    /// The control plane that signed the grant.
    pub issuer: NodeId,
    pub subject: NodeId,
    pub name: NodeName,
    pub caps: MeshCap,
    /// The targets that the grant covers. Without a pattern it covers nothing.
    pub scope: Vec<TargetPattern>,
    pub not_before_ms: u64,
    pub not_after_ms: u64,
    pub policy_epoch: u64,
    pub revocation_epoch: u64,
    /// How often the grant may be passed on.
    pub max_hops: usize,
}

impl RootGrant {
    fn canonical(&self) -> Canonical {
        Canonical::new("token-root")
            .display(&self.issuer)
            .display(&self.subject)
            .display(&self.name)
            .display(&self.caps)
            .list(&self.scope)
            .number(self.not_before_ms)
            .number(self.not_after_ms)
            .number(self.policy_epoch)
            .number(self.revocation_epoch)
            .display(&self.max_hops)
    }
}

/// What a holder passes on. Each part is at most as wide as what the holder has.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Attenuation {
    /// The next holder. It can be the holder itself, which then only narrows its own credential.
    pub delegate: NodeId,
    /// Set if the delegate is the key of an agent on the node that signs. The delegate then speaks
    /// for this member of that node, and for nobody else.
    pub agent: Option<MemberId>,
    pub caps: MeshCap,
    pub scope: Vec<TargetPattern>,
    pub not_after_ms: u64,
}

impl Attenuation {
    fn canonical(&self, parent: &[u8; 32], delegators: &[MemberId]) -> Canonical {
        Canonical::new("token-block")
            .bytes(parent)
            .display(&self.delegate)
            .optional(self.agent.as_ref().map(MemberId::as_str))
            .list(delegators)
            .display(&self.caps)
            .list(&self.scope)
            .number(self.not_after_ms)
    }
}

/// One signed step of a delegation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttenuationBlock {
    pub rights: Attenuation,
    /// Members of `signer` on whose behalf this delegation was created. Any policy deny rule for
    /// one of them applies to every use of the resulting chain.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    delegators: Vec<MemberId>,
    /// The key of the holder that signed the block.
    signer: PublicKey,
    signature: MeshSignature,
}

impl AttenuationBlock {
    /// Members of the signing node recorded as delegators on this hop.
    pub fn delegators(&self) -> &[MemberId] {
        &self.delegators
    }
}

/// The digest that the next block signs, so a block fits nowhere else.
fn link(signed: &Canonical, signature: &MeshSignature) -> [u8; 32] {
    Canonical::new("token-link")
        .bytes(signed.as_bytes())
        .bytes(signature.as_bytes())
        .digest()
}

/// A credential: a grant of the control plane and the blocks that its holders added.
///
/// It is bound to its last holder, so it is no secret in the sense of a password. Its `Debug` form
/// still leaves the signatures out.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MeshToken {
    grant: RootGrant,
    signature: MeshSignature,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    blocks: Vec<AttenuationBlock>,
}

impl MeshToken {
    pub(crate) fn issue(grant: RootGrant, control_plane: &MeshIdentity) -> Self {
        let signature = control_plane.sign(&grant.canonical());
        Self {
            grant,
            signature,
            blocks: Vec::new(),
        }
    }

    pub fn grant(&self) -> &RootGrant {
        &self.grant
    }

    pub fn blocks(&self) -> &[AttenuationBlock] {
        &self.blocks
    }

    fn last_rights(&self) -> Option<&Attenuation> {
        self.blocks.last().map(|block| &block.rights)
    }

    /// Who can use the credential.
    pub fn holder(&self) -> NodeId {
        self.last_rights()
            .map_or(self.grant.subject, |rights| rights.delegate)
    }

    /// What the holder can do at most.
    pub fn caps(&self) -> MeshCap {
        self.last_rights()
            .map_or(self.grant.caps, |rights| rights.caps)
    }

    pub fn scope(&self) -> &[TargetPattern] {
        self.last_rights()
            .map_or(&self.grant.scope, |rights| &rights.scope)
    }

    pub fn not_after_ms(&self) -> u64 {
        self.last_rights()
            .map_or(self.grant.not_after_ms, |rights| rights.not_after_ms)
    }

    /// Passes the credential on, signed by its holder. This needs no connection.
    ///
    /// Fails if `holder` does not hold it, or if the result would be wider than this one in any
    /// respect. Every verifier would refuse such a block anyway.
    pub fn attenuate(&self, holder: &MeshIdentity, rights: Attenuation) -> Result<Self, MeshError> {
        self.attenuate_as(holder, Vec::new(), rights)
    }

    /// Like [`Self::attenuate`], recording members of `holder` on whose behalf the delegation was
    /// created so per-member deny rules remain enforced across subsequent hops.
    pub(crate) fn attenuate_as(
        &self,
        holder: &MeshIdentity,
        delegators: Vec<MemberId>,
        rights: Attenuation,
    ) -> Result<Self, MeshError> {
        let signature = holder.sign(&rights.canonical(&self.digest(), &delegators));
        let mut narrowed = self.clone();
        narrowed.blocks.push(AttenuationBlock {
            rights,
            delegators,
            signer: holder.public_key(),
            signature,
        });
        narrowed.check_size()?;
        // Neither the time nor revocations matter here, so this state accepts every root.
        let state = kernel::FenceState {
            policy_epoch: 0,
            issue_epoch: 0,
            fences: Vec::new(),
        };
        let form = narrowed.kernel_form();
        kernel::evaluate_chain(&form.root, &form.hops, &state, form.root.not_before_ms)
            .map_err(MeshError::Credential)?;
        Ok(narrowed)
    }

    /// Identifies the credential with all its blocks. The next block or an envelope signs this.
    pub(crate) fn digest(&self) -> [u8; 32] {
        let root = link(&self.grant.canonical(), &self.signature);
        self.blocks.iter().fold(root, |parent, block| {
            link(
                &block.rights.canonical(&parent, &block.delegators),
                &block.signature,
            )
        })
    }

    fn check_size(&self) -> Result<(), MeshError> {
        if self.blocks.len() > MAX_TOKEN_HOPS {
            return Err(MeshError::LimitReached {
                what: "delegations of a credential",
                limit: MAX_TOKEN_HOPS,
            });
        }
        let scopes = self.blocks.iter().map(|block| &block.rights.scope);
        if std::iter::once(&self.grant.scope)
            .chain(scopes)
            .any(|scope| scope.len() > MAX_SCOPE_PATTERNS)
        {
            return Err(MeshError::LimitReached {
                what: "target patterns of a credential",
                limit: MAX_SCOPE_PATTERNS,
            });
        }
        if self
            .blocks
            .iter()
            .any(|block| block.delegators.len() > MAX_DELEGATORS_PER_HOP)
        {
            return Err(MeshError::LimitReached {
                what: "delegating members of a credential",
                limit: MAX_DELEGATORS_PER_HOP,
            });
        }
        Ok(())
    }

    fn kernel_form(&self) -> KernelForm {
        KernelForm {
            root: kernel::RootGrant {
                subject: self.grant.subject.principal(),
                caps: self.grant.caps.kernel(),
                scope: kernel_scope(&self.grant.scope),
                not_before_ms: self.grant.not_before_ms,
                not_after_ms: self.grant.not_after_ms,
                policy_epoch: self.grant.policy_epoch,
                revocation_epoch: self.grant.revocation_epoch,
                max_hops: self.grant.max_hops,
            },
            hops: self
                .blocks
                .iter()
                .map(|block| kernel::DelegationHop {
                    signer: block.signer.node_id().principal(),
                    delegate: block.rights.delegate.principal(),
                    agent: block.rights.agent.as_ref().map(kernel_text),
                    delegators: block.delegators.iter().map(kernel_text).collect(),
                    caps: block.rights.caps.kernel(),
                    scope: kernel_scope(&block.rights.scope),
                    not_after_ms: block.rights.not_after_ms,
                    task: None,
                })
                .collect(),
        }
    }

    /// Checks every signature, and the size before that.
    ///
    /// The result still has to be judged with [`PolicyView`](crate::policy::PolicyView).
    pub fn verify(&self, trust_root: &PublicKey) -> Result<VerifiedToken, MeshError> {
        self.check_size()?;
        if self.grant.issuer != trust_root.node_id() {
            return Err(MeshError::WrongPeer {
                expected: trust_root.node_id(),
                actual: self.grant.issuer,
            });
        }
        let root = self.grant.canonical();
        trust_root.verify("credential", &root, &self.signature)?;
        let mut parent = link(&root, &self.signature);
        for block in &self.blocks {
            let signed = block.rights.canonical(&parent, &block.delegators);
            block
                .signer
                .verify("delegation", &signed, &block.signature)?;
            parent = link(&signed, &block.signature);
        }
        Ok(VerifiedToken {
            form: self.kernel_form(),
            subject: self.grant.subject,
            holder: self.holder(),
            agent: self.blocks.last().and_then(|block| {
                let member = block.rights.agent.clone()?;
                Some(MemberAddress::new(block.signer.node_id(), member))
            }),
        })
    }

    /// The text form for files and the command line.
    pub fn encode(&self) -> Result<String, MeshError> {
        let json =
            serde_json::to_vec(self).map_err(|error| MeshError::malformed("credential", &error))?;
        Ok(format!("{TOKEN_PREFIX}{}", hex::encode(json)))
    }
}

/// Reads the form that [`MeshToken::encode`] writes. This checks no signature.
impl FromStr for MeshToken {
    type Err = MeshError;

    fn from_str(text: &str) -> Result<Self, MeshError> {
        if text.len() > MAX_TOKEN_TEXT_BYTES {
            return Err(MeshError::TooLarge {
                what: "credential",
                size: text.len(),
                limit: MAX_TOKEN_TEXT_BYTES,
            });
        }
        let digits = text.trim().strip_prefix(TOKEN_PREFIX).ok_or_else(|| {
            MeshError::malformed(
                "credential",
                &format!("expected `{TOKEN_PREFIX}`; run `token delegate` again"),
            )
        })?;
        let json =
            hex::decode(digits).map_err(|error| MeshError::malformed("credential", &error))?;
        serde_json::from_slice(&json).map_err(|error| MeshError::malformed("credential", &error))
    }
}

fn kernel_scope(scope: &[TargetPattern]) -> Vec<kernel::Pattern> {
    scope.iter().map(TargetPattern::kernel).collect()
}

#[derive(Debug)]
struct KernelForm {
    root: kernel::RootGrant,
    hops: Vec<kernel::DelegationHop>,
}

/// A credential whose signatures are all valid. It can still be expired, revoked or too wide.
#[derive(Debug)]
pub struct VerifiedToken {
    form: KernelForm,
    subject: NodeId,
    holder: NodeId,
    agent: Option<MemberAddress>,
}

impl VerifiedToken {
    /// The node that the control plane issued the credential for.
    pub fn subject(&self) -> NodeId {
        self.subject
    }

    /// The only one that may use the credential.
    pub fn holder(&self) -> NodeId {
        self.holder
    }

    /// Everybody to whom the credential was passed on, in this order.
    pub(crate) fn delegates(&self) -> impl Iterator<Item = NodeId> + '_ {
        let hops = self.form.hops.iter();
        hops.map(|hop| NodeId::from_principal(hop.delegate))
    }

    /// Whether the holder may act as this member. Either the holder is the node of the member, or
    /// that node named the holder as the key of exactly this member.
    pub fn speaks_for(&self, member: &MemberAddress) -> bool {
        self.agent
            .as_ref()
            .map_or(member.node == self.holder, |agent| agent == member)
    }

    pub(crate) fn kernel(&self) -> (&kernel::RootGrant, &[kernel::DelegationHop]) {
        (&self.form.root, &self.form.hops)
    }

    pub(crate) fn evaluate(
        &self,
        fence: &kernel::FenceState,
        now_ms: u64,
    ) -> Result<kernel::EffectiveGrant, MeshError> {
        kernel::evaluate_chain(&self.form.root, &self.form.hops, fence, now_ms)
            .map_err(MeshError::Credential)
    }
}

/// Says that the control plane gave a node its name. It is not a credential.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeCertificate {
    pub node: NodeId,
    pub name: NodeName,
    signature: MeshSignature,
}

impl NodeCertificate {
    pub(crate) fn issue(node: NodeId, name: NodeName, control_plane: &MeshIdentity) -> Self {
        let signature = control_plane.sign(&Self::canonical(node, &name));
        Self {
            node,
            name,
            signature,
        }
    }

    fn canonical(node: NodeId, name: &NodeName) -> Canonical {
        Canonical::new("node-name").display(&node).display(name)
    }

    pub fn verify(&self, trust_root: &PublicKey) -> Result<(), MeshError> {
        trust_root.verify(
            "node name",
            &Self::canonical(self.node, &self.name),
            &self.signature,
        )
    }
}

/// A summary for people.
impl fmt::Display for MeshToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let scope = |patterns: &[TargetPattern]| {
            let texts: Vec<_> = patterns.iter().map(ToString::to_string).collect();
            texts.join(" ")
        };
        let grant = &self.grant;
        writeln!(f, "issuer        {}", grant.issuer)?;
        writeln!(f, "subject       {} ({})", grant.subject, grant.name)?;
        writeln!(f, "capabilities  {}", grant.caps)?;
        writeln!(f, "scope         {}", scope(&grant.scope))?;
        writeln!(
            f,
            "valid         {} to {}",
            utc(grant.not_before_ms),
            utc(grant.not_after_ms)
        )?;
        writeln!(
            f,
            "epochs        policy {}, revocation {}",
            grant.policy_epoch, grant.revocation_epoch
        )?;
        let delegations = self
            .blocks
            .iter()
            .filter(|block| {
                !(block.signer.node_id() == block.rights.delegate && block.rights.agent.is_none())
            })
            .count();
        write!(f, "delegations   {delegations} of {}", grant.max_hops)?;
        for (index, block) in self.blocks.iter().enumerate() {
            let rights = &block.rights;
            write!(
                f,
                "\n  {index}: {} to {}\n     {} on {}\n     until {}",
                block.signer.node_id(),
                rights.delegate,
                rights.caps,
                scope(&rights.scope),
                utc(rights.not_after_ms)
            )?;
            if let Some(agent) = &rights.agent {
                write!(f, ", as its member {agent}")?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use oms_mesh_kernel::MeshKernelError;

    use super::*;

    fn identity(byte: u8) -> MeshIdentity {
        MeshIdentity::from_secret_bytes(&[byte; 32])
    }

    fn patterns(texts: &[&str]) -> Vec<TargetPattern> {
        texts.iter().map(|text| text.parse().unwrap()).collect()
    }

    fn root(control_plane: &MeshIdentity, subject: &MeshIdentity) -> MeshToken {
        MeshToken::issue(
            RootGrant {
                issuer: control_plane.node_id(),
                subject: subject.node_id(),
                name: "alice".parse().unwrap(),
                caps: MeshCap::SEND_A2A | MeshCap::DISCOVER,
                scope: patterns(&["#*", "agent://*"]),
                not_before_ms: 1_000,
                not_after_ms: 9_000,
                policy_epoch: 1,
                revocation_epoch: 1,
                max_hops: 2,
            },
            control_plane,
        )
    }

    fn narrow(delegate: &MeshIdentity) -> Attenuation {
        Attenuation {
            delegate: delegate.node_id(),
            agent: None,
            caps: MeshCap::SEND_A2A,
            scope: patterns(&["#build-*"]),
            not_after_ms: 5_000,
        }
    }

    #[test]
    fn a_holder_can_narrow_a_credential_and_the_text_form_keeps_it() {
        let (control_plane, alice, bob) = (identity(1), identity(2), identity(3));
        let token = root(&control_plane, &alice)
            .attenuate(&alice, narrow(&bob))
            .unwrap();
        let read: MeshToken = token.encode().unwrap().parse().unwrap();
        assert_eq!(read, token);
        let verified = read.verify(&control_plane.public_key()).unwrap();
        assert_eq!(verified.subject(), alice.node_id());
        assert_eq!(verified.holder(), bob.node_id());
        assert_eq!(read.caps(), MeshCap::SEND_A2A);
        assert_eq!(read.not_after_ms(), 5_000);
    }

    #[test]
    fn version_one_text_is_refused_even_with_a_valid_delegation_payload() {
        let (control_plane, alice, bob) = (identity(1), identity(2), identity(3));
        let token = root(&control_plane, &alice)
            .attenuate(&alice, narrow(&bob))
            .unwrap();
        let encoded = token.encode().unwrap();
        let payload = encoded.strip_prefix("omsmesh-token2-").unwrap();
        let old = format!("omsmesh-token1-{payload}");
        let error = old.parse::<MeshToken>().unwrap_err().to_string();
        assert!(error.contains("omsmesh-token2-"));
        assert!(!error.contains("omsmesh-token1-"));
    }

    #[test]
    fn a_block_that_widens_anything_is_refused() {
        let (control_plane, alice, bob, carol) =
            (identity(1), identity(2), identity(3), identity(4));
        let token = root(&control_plane, &alice)
            .attenuate(&alice, narrow(&bob))
            .unwrap();
        let good = narrow(&carol);
        token.attenuate(&bob, good.clone()).unwrap();

        let refused = |rights| match token.attenuate(&bob, rights) {
            Err(MeshError::Credential(reason)) => reason,
            other => panic!("expected a refusal, got {other:?}"),
        };
        assert_eq!(
            refused(Attenuation {
                caps: MeshCap::SEND_A2A | MeshCap::DISCOVER,
                ..good.clone()
            }),
            MeshKernelError::CapabilityEscalation { hop: 1 }
        );
        assert_eq!(
            refused(Attenuation {
                not_after_ms: 5_001,
                ..good.clone()
            }),
            MeshKernelError::ExpiryExtended { hop: 1 }
        );
        assert_eq!(
            refused(Attenuation {
                scope: patterns(&["#build-*", "#ops"]),
                ..good.clone()
            }),
            MeshKernelError::ScopeWidened { hop: 1 }
        );
    }

    #[test]
    fn only_the_holder_can_pass_a_credential_on_and_only_as_often_as_permitted() {
        let (control_plane, alice, bob, carol) =
            (identity(1), identity(2), identity(3), identity(4));
        let token = root(&control_plane, &alice);
        assert!(matches!(
            token.attenuate(&bob, narrow(&carol)),
            Err(MeshError::Credential(MeshKernelError::WrongSigner {
                hop: 0
            }))
        ));
        let twice = token
            .attenuate(&alice, narrow(&bob))
            .unwrap()
            .attenuate(&bob, narrow(&carol))
            .unwrap();
        assert!(matches!(
            twice.attenuate(&carol, narrow(&alice)),
            Err(MeshError::Credential(MeshKernelError::TooManyHops))
        ));
    }

    #[test]
    fn a_changed_moved_or_foreign_part_breaks_a_signature() {
        let (control_plane, alice, bob) = (identity(1), identity(2), identity(3));
        let trust_root = control_plane.public_key();
        let token = root(&control_plane, &alice)
            .attenuate(&alice, narrow(&bob))
            .unwrap();
        token.verify(&trust_root).unwrap();

        let mut wider_root = token.clone();
        wider_root.grant.caps = MeshCap::ALL;
        assert!(matches!(
            wider_root.verify(&trust_root),
            Err(MeshError::BadSignature("credential"))
        ));

        let mut wider_block = token.clone();
        wider_block.blocks[0].rights.scope = patterns(&["#*"]);
        assert!(matches!(
            wider_block.verify(&trust_root),
            Err(MeshError::BadSignature("delegation"))
        ));

        let with_delegator = root(&control_plane, &alice)
            .attenuate_as(&alice, vec!["Muted".parse().unwrap()], narrow(&bob))
            .unwrap();
        with_delegator.verify(&trust_root).unwrap();
        let mut stripped = with_delegator.clone();
        stripped.blocks[0].delegators.clear();
        assert!(matches!(
            stripped.verify(&trust_root),
            Err(MeshError::BadSignature("delegation"))
        ));

        // The same block below another grant for the same holder.
        let mut other_grant = token.grant.clone();
        other_grant.not_after_ms = 9_999;
        let mut moved = MeshToken::issue(other_grant, &control_plane);
        moved.verify(&trust_root).unwrap();
        moved.blocks.clone_from(&token.blocks);
        assert!(matches!(
            moved.verify(&trust_root),
            Err(MeshError::BadSignature("delegation"))
        ));

        assert!(matches!(
            token.verify(&identity(9).public_key()),
            Err(MeshError::WrongPeer { .. })
        ));
    }

    #[test]
    fn a_holder_speaks_for_its_own_members_or_for_the_one_member_it_was_named_as() {
        let (control_plane, alice, bob) = (identity(1), identity(2), identity(3));
        let trust_root = control_plane.public_key();
        let member = |node: &MeshIdentity, name: &str| {
            MemberAddress::new(node.node_id(), name.parse().unwrap())
        };
        let token = root(&control_plane, &alice);
        let own = token.verify(&trust_root).unwrap();
        assert!(own.speaks_for(&member(&alice, "Scout")));
        assert!(!own.speaks_for(&member(&bob, "Scout")));

        let node = token.attenuate(&alice, narrow(&bob)).unwrap();
        let node = node.verify(&trust_root).unwrap();
        assert!(node.speaks_for(&member(&bob, "Scout")));
        assert!(
            !node.speaks_for(&member(&alice, "Scout")),
            "a delegate is not the delegator"
        );

        let agent = Attenuation {
            agent: Some("Scout".parse().unwrap()),
            ..narrow(&bob)
        };
        let agent = token.attenuate(&alice, agent).unwrap();
        let agent = agent.verify(&trust_root).unwrap();
        assert!(agent.speaks_for(&member(&alice, "Scout")));
        assert!(!agent.speaks_for(&member(&alice, "main")));
        assert!(!agent.speaks_for(&member(&bob, "Scout")));
    }

    #[test]
    fn the_debug_form_leaves_the_signatures_out() {
        let (control_plane, alice) = (identity(1), identity(2));
        let token = root(&control_plane, &alice);
        let signature = token.signature.to_string();
        assert!(!format!("{token:?}").contains(&signature));
        assert!(!token.to_string().contains(&signature));
    }

    #[test]
    fn a_name_certificate_is_bound_to_the_node_and_the_control_plane() {
        let (control_plane, alice) = (identity(1), identity(2));
        let certificate =
            NodeCertificate::issue(alice.node_id(), "alice".parse().unwrap(), &control_plane);
        certificate.verify(&control_plane.public_key()).unwrap();
        let mut stolen = certificate.clone();
        stolen.node = identity(3).node_id();
        assert!(stolen.verify(&control_plane.public_key()).is_err());
        assert!(certificate.verify(&alice.public_key()).is_err());
    }
}
