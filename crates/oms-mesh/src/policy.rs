//! Policy rules, the signed snapshots that carry them to every node, and the decision itself.
//!
//! Nothing is allowed unless a rule allows it, and one rule that denies it is enough to refuse it.
//! The control plane signs each version of the policy together with all revocations. Routers and
//! nodes verify the signature and then decide on their own with [`PolicyView`]. The decision is made
//! by `oms-mesh-kernel`; this module only translates.

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    str::FromStr,
    sync::{Arc, Mutex},
};

use oms_mesh_kernel as kernel;
use oms_mesh_kernel::MeshKernelError;
use serde::{Deserialize, Serialize};

use crate::{
    address::{
        AGENT_SCHEME, ChannelName, MemberAddress, MemberId, ServiceName, ServiceScheme, TaskId,
        printable, serde_as_text,
    },
    canonical::Canonical,
    caps::MeshCap,
    error::MeshError,
    identity::{MeshIdentity, MeshSignature, NodeId, PublicKey},
    token::VerifiedToken,
};

/// Most rules in one policy.
pub const MAX_POLICY_RULES: usize = 1024;
/// Most nodes that a control plane knows, including the revoked ones.
pub const MAX_NODES: usize = 1024;
/// Longest text of a target pattern. The longest member address has 137 bytes.
const MAX_PATTERN_BYTES: usize = 160;
const NODE_ID_DIGITS: usize = 64;

/// Something that a request can be about.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    Channel(ChannelName),
    Member(MemberAddress),
    Service(ServiceName),
    /// The policy, the invitations and the list of nodes.
    Policy,
    /// The traffic between other nodes.
    Relay,
}

impl Target {
    const POLICY: &'static str = "mesh://policy";
    const RELAY: &'static str = "mesh://relay";
}

impl fmt::Display for Target {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Channel(channel) => channel.fmt(f),
            Self::Member(member) => member.fmt(f),
            Self::Service(service) => service.fmt(f),
            Self::Policy => f.write_str(Self::POLICY),
            Self::Relay => f.write_str(Self::RELAY),
        }
    }
}

impl FromStr for Target {
    type Err = MeshError;

    fn from_str(text: &str) -> Result<Self, MeshError> {
        if text == Self::POLICY {
            Ok(Self::Policy)
        } else if text == Self::RELAY {
            Ok(Self::Relay)
        } else if text.starts_with('#') {
            text.parse().map(Self::Channel)
        } else if text.starts_with(AGENT_SCHEME) {
            text.parse().map(Self::Member)
        } else {
            text.parse().map(Self::Service)
        }
    }
}

serde_as_text!(Target);

/// Which targets a rule or a credential covers: `*`, one target, or a beginning such as `#build-*`,
/// `mcp://*` or `agent://<node>/*`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TargetPattern {
    Any,
    Exact(Target),
    Prefix(String),
}

/// A name as the kernel compares it. No two members of a node have names that differ only in upper
/// and lower case, so a rule applies however it is written there. All other names are in lower case.
pub(crate) fn kernel_text(name: &impl ToString) -> Vec<u8> {
    let mut text = name.to_string().into_bytes();
    text.make_ascii_lowercase();
    text
}

impl TargetPattern {
    pub(crate) fn kernel(&self) -> kernel::Pattern {
        match self {
            Self::Any => kernel::Pattern::Any,
            Self::Exact(target) => kernel::Pattern::Exact(kernel_text(target)),
            Self::Prefix(text) => kernel::Pattern::Prefix(kernel_text(text)),
        }
    }

    pub fn matches(&self, target: &Target) -> bool {
        self.kernel().matches(&kernel_text(target))
    }

    /// What two patterns both cover. They have nothing in common, or one lies within the other.
    pub(crate) fn common(&self, other: &Self) -> Option<Self> {
        let (own, others) = (self.kernel(), other.kernel());
        if own.covers(&others) {
            Some(other.clone())
        } else if others.covers(&own) {
            Some(self.clone())
        } else {
            None
        }
    }

    /// All members of a node.
    pub fn members_of(node: NodeId) -> Self {
        Self::Prefix(format!("{AGENT_SCHEME}{}/", node.to_hex()))
    }
}

impl fmt::Display for TargetPattern {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Any => f.write_str("*"),
            Self::Exact(target) => target.fmt(f),
            Self::Prefix(text) => write!(f, "{text}*"),
        }
    }
}

impl FromStr for TargetPattern {
    type Err = MeshError;

    /// Refuses a pattern that cannot match any target. A typing error in a rule that denies
    /// something would otherwise go unnoticed.
    fn from_str(text: &str) -> Result<Self, MeshError> {
        let invalid = |reason: &str| {
            MeshError::invalid("target pattern", format!("`{}` {reason}", printable(text)))
        };
        if text.len() > MAX_PATTERN_BYTES {
            return Err(invalid("is too long"));
        }
        let Some(start) = text.strip_suffix('*') else {
            return text.parse().map(Self::Exact);
        };
        if start.is_empty() {
            return Ok(Self::Any);
        }
        let services = [ServiceScheme::Mcp, ServiceScheme::Svc].map(ServiceScheme::prefix);
        let ignores_case =
            start.starts_with('#') || services.iter().any(|scheme| start.starts_with(scheme));
        let start = if ignores_case {
            start.to_ascii_lowercase()
        } else {
            start.to_owned()
        };
        let rest = ["#", AGENT_SCHEME]
            .into_iter()
            .chain(services)
            .find_map(|scheme| start.strip_prefix(scheme))
            .ok_or_else(|| invalid("must begin with `#`, `agent://`, `mcp://` or `svc://`"))?;
        if !rest
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || "-_./".contains(ch))
        {
            return Err(invalid("contains a character that no target has"));
        }
        if start.starts_with(AGENT_SCHEME) {
            // Addresses contain the ID of a node and never its name.
            let (node, is_whole) = rest
                .split_once('/')
                .map_or((rest, false), |(node, _)| (node, true));
            let is_id = node.bytes().all(|byte| b"0123456789abcdef".contains(&byte))
                && node.len() <= NODE_ID_DIGITS
                && (!is_whole || node.len() == NODE_ID_DIGITS);
            if !is_id {
                return Err(invalid(
                    "has to name the node by its full ID in small letters",
                ));
            }
        }
        Ok(Self::Prefix(start))
    }
}

serde_as_text!(TargetPattern);

/// Whom a rule is about: `*` for every enrolled node, `node:<id>`, or one member of a node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SubjectPattern {
    Any,
    Node(NodeId),
    Member(MemberAddress),
}

impl SubjectPattern {
    fn kernel(&self) -> kernel::SubjectPattern {
        match self {
            Self::Any => kernel::SubjectPattern::AnyAuthenticated,
            Self::Node(node) => kernel::SubjectPattern::Principal(node.principal()),
            Self::Member(address) => kernel::SubjectPattern::Member {
                principal: address.node.principal(),
                member: kernel_text(&address.member),
            },
        }
    }
}

impl fmt::Display for SubjectPattern {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Any => f.write_str("*"),
            Self::Node(node) => node.fmt(f),
            Self::Member(member) => member.fmt(f),
        }
    }
}

impl FromStr for SubjectPattern {
    type Err = MeshError;

    fn from_str(text: &str) -> Result<Self, MeshError> {
        if text == "*" {
            Ok(Self::Any)
        } else if text.starts_with(AGENT_SCHEME) {
            text.parse().map(Self::Member)
        } else {
            text.parse().map(Self::Node)
        }
    }
}

serde_as_text!(SubjectPattern);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleEffect {
    Allow,
    Deny,
}

impl fmt::Display for RuleEffect {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Allow => "allow",
            Self::Deny => "deny",
        })
    }
}

/// One rule of the policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyRule {
    pub effect: RuleEffect,
    pub subject: SubjectPattern,
    pub target: TargetPattern,
    pub caps: MeshCap,
}

impl PolicyRule {
    pub const fn allow(subject: SubjectPattern, target: TargetPattern, caps: MeshCap) -> Self {
        Self {
            effect: RuleEffect::Allow,
            subject,
            target,
            caps,
        }
    }

    pub const fn deny(subject: SubjectPattern, target: TargetPattern, caps: MeshCap) -> Self {
        Self {
            effect: RuleEffect::Deny,
            subject,
            target,
            caps,
        }
    }

    fn kernel(&self) -> kernel::PolicyRule {
        kernel::PolicyRule {
            effect: match self.effect {
                RuleEffect::Allow => kernel::RuleEffect::Allow,
                RuleEffect::Deny => kernel::RuleEffect::Deny,
            },
            subject: self.subject.kernel(),
            target: self.target.kernel(),
            caps: self.caps.kernel(),
        }
    }
}

impl fmt::Display for PolicyRule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} {} {} {}",
            self.effect, self.subject, self.caps, self.target
        )
    }
}

/// A rule with the number under which it can be removed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NumberedRule {
    pub id: u64,
    pub rule: PolicyRule,
}

/// Refuses the credentials of a node, and everything it passed on, up to an epoch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Revocation {
    pub node: NodeId,
    pub revoked_through: u64,
}

/// One version of the policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicySnapshot {
    /// Rises with every change.
    pub revision: u64,
    /// Credentials of an older epoch are refused.
    pub policy_epoch: u64,
    /// The epoch that new credentials carry for comparison with `revocations`.
    pub revocation_epoch: u64,
    pub rules: Vec<NumberedRule>,
    pub revocations: Vec<Revocation>,
}

impl PolicySnapshot {
    fn canonical(&self) -> Canonical {
        let start = Canonical::new("policy")
            .number(self.revision)
            .number(self.policy_epoch)
            .number(self.revocation_epoch);
        let rules = self.rules.iter().fold(start.text("rules"), |out, entry| {
            out.number(entry.id).display(&entry.rule)
        });
        self.revocations
            .iter()
            .fold(rules.text("revocations"), |out, entry| {
                out.display(&entry.node).number(entry.revoked_through)
            })
    }

    pub(crate) fn kernel_fence(&self) -> kernel::FenceState {
        kernel::FenceState {
            policy_epoch: self.policy_epoch,
            issue_epoch: self.revocation_epoch,
            fences: self
                .revocations
                .iter()
                .map(|entry| kernel::RevocationFence {
                    principal: entry.node.principal(),
                    revoked_through: entry.revoked_through,
                })
                .collect(),
        }
    }

    fn kernel_rules(&self) -> Vec<kernel::PolicyRule> {
        self.rules.iter().map(|entry| entry.rule.kernel()).collect()
    }

    /// The nodes that can have other rights than in an older version because of the rules, or `None`
    /// if these can be all nodes.
    pub(crate) fn concerned_since(&self, older: &Self) -> Option<BTreeSet<NodeId>> {
        let index = |rules: &[NumberedRule]| -> BTreeMap<u64, PolicyRule> {
            let numbered = rules.iter().map(|entry| (entry.id, entry.rule.clone()));
            numbered.collect()
        };
        let (old, new) = (index(&older.rules), index(&self.rules));
        let added = new.iter().filter(|(id, rule)| old.get(id) != Some(rule));
        let removed = old.iter().filter(|(id, rule)| new.get(id) != Some(rule));
        added
            .chain(removed)
            .map(|(_, rule)| match &rule.subject {
                SubjectPattern::Any => None,
                SubjectPattern::Node(node) => Some(*node),
                SubjectPattern::Member(member) => Some(member.node),
            })
            .collect()
    }
}

/// A version of the policy with the signature of the control plane.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedPolicy {
    pub snapshot: PolicySnapshot,
    signature: MeshSignature,
}

impl SignedPolicy {
    pub(crate) fn sign(snapshot: PolicySnapshot, control_plane: &MeshIdentity) -> Self {
        let signature = control_plane.sign(&snapshot.canonical());
        Self {
            snapshot,
            signature,
        }
    }
}

/// What somebody wants to do.
#[derive(Debug, Clone)]
pub struct Access<'a> {
    /// The member that acts, or `None` if the node itself does.
    pub member: Option<&'a MemberId>,
    pub target: &'a Target,
    pub caps: MeshCap,
    pub task: Option<&'a TaskId>,
}

/// The policy as one node or router knows it.
///
/// It only takes over versions that the control plane signed and that are newer than its own.
#[derive(Debug)]
pub struct PolicyView {
    trust_root: PublicKey,
    revision: u64,
    rules: Vec<kernel::PolicyRule>,
    fence: kernel::FenceState,
}

/// The policy of a node, for its connection and for its members.
pub(crate) type SharedPolicy = Arc<Mutex<PolicyView>>;

impl PolicyView {
    /// A view that allows nothing yet.
    pub fn new(trust_root: PublicKey) -> Self {
        Self {
            trust_root,
            revision: 0,
            rules: Vec::new(),
            fence: kernel::FenceState::new(),
        }
    }

    /// What the control plane itself decides with. It may not have signed this version yet.
    pub(crate) fn of_control_plane(trust_root: PublicKey, snapshot: &PolicySnapshot) -> Self {
        Self {
            trust_root,
            revision: snapshot.revision,
            rules: snapshot.kernel_rules(),
            fence: snapshot.kernel_fence(),
        }
    }

    /// The key of the control plane.
    pub fn trust_root(&self) -> &PublicKey {
        &self.trust_root
    }

    pub fn revision(&self) -> u64 {
        self.revision
    }

    pub fn policy_epoch(&self) -> u64 {
        self.fence.policy_epoch
    }

    /// The revocation epoch that new credentials carry.
    pub fn revocation_epoch(&self) -> u64 {
        self.fence.issue_epoch
    }

    /// Decides whether a node may have given an answer. It must not be revoked, and to answer for a
    /// service, the rules have to let it expose that service. Its credential can have run out on the
    /// way. That is no reason to refuse, because nobody can ask for the answer again.
    pub(crate) fn check_answer(
        &self,
        token: &VerifiedToken,
        service: Option<&Target>,
    ) -> Result<(), MeshError> {
        let (root, _) = token.kernel();
        if self.fence.is_fenced(&root.subject, root.revocation_epoch) {
            return Err(MeshError::Credential(MeshKernelError::Revoked));
        }
        let Some(target) = service else {
            return Ok(());
        };
        let (caps, text) = (MeshCap::EXPOSE_SERVICE, kernel_text(target));
        match kernel::authorize(&self.rules, &root.subject, &[], &text, caps.kernel()) {
            kernel::PolicyDecision::Allow { .. } => Ok(()),
            kernel::PolicyDecision::Deny { reason } => Err(MeshError::Refused {
                action: caps.to_string(),
                target: target.to_string(),
                reason,
            }),
        }
    }

    /// Takes over a newer version. Returns `false` if this one is already known.
    ///
    /// Fails if the control plane did not sign it, or if it would undo a revocation.
    pub fn adopt(&mut self, signed: &SignedPolicy) -> Result<bool, MeshError> {
        let snapshot = &signed.snapshot;
        self.trust_root
            .verify("policy", &snapshot.canonical(), &signed.signature)?;
        if snapshot.rules.len() > MAX_POLICY_RULES {
            return Err(MeshError::LimitReached {
                what: "policy rules",
                limit: MAX_POLICY_RULES,
            });
        }
        if snapshot.revision <= self.revision {
            return Ok(false);
        }
        self.fence
            .adopt(snapshot.kernel_fence())
            .map_err(MeshError::Credential)?;
        self.rules = snapshot.kernel_rules();
        self.revision = snapshot.revision;
        Ok(true)
    }

    /// Checks that a credential is still good, whatever it is used for.
    pub fn check_credential(&self, token: &VerifiedToken, now_ms: u64) -> Result<(), MeshError> {
        token.evaluate(&self.fence, now_ms).map(|_| ())
    }

    /// Fails with [`MeshKernelError::ExplicitDeny`] if any deny rule matches `(node, member)` for
    /// any capability in `caps` on `target`.
    pub(crate) fn check_not_denied(
        &self,
        node: NodeId,
        member: &MemberId,
        target: &Target,
        caps: MeshCap,
    ) -> Result<(), MeshError> {
        let principal = node.principal();
        let member_bytes = kernel_text(member);
        let target_bytes = kernel_text(target);
        if kernel::is_denied(
            &self.rules,
            &principal,
            &member_bytes,
            &target_bytes,
            caps.kernel(),
        ) {
            return Err(MeshError::Refused {
                action: caps.to_string(),
                target: target.to_string(),
                reason: MeshKernelError::ExplicitDeny,
            });
        }
        Ok(())
    }

    /// Fails with [`MeshKernelError::ExplicitDeny`] if any deny rule matching `(node, member)` for
    /// one of `members` covers an entire delegated target pattern in `scope` for any capability in
    /// `caps`.
    pub(crate) fn check_delegation_denied(
        &self,
        node: NodeId,
        members: &[MemberId],
        scope: &[TargetPattern],
        caps: MeshCap,
    ) -> Result<(), MeshError> {
        let principal = node.principal();
        let requested = caps.kernel();
        for member in members {
            let member_bytes = kernel_text(member);
            for rule in &self.rules {
                if !matches!(rule.effect, kernel::RuleEffect::Deny)
                    || !rule.caps.overlaps(requested)
                    || !rule.subject.matches(&principal, &member_bytes)
                {
                    continue;
                }
                let denied = scope
                    .iter()
                    .find(|pattern| rule.target.covers(&pattern.kernel()));
                if let Some(pattern) = denied {
                    return Err(MeshError::Refused {
                        action: caps.to_string(),
                        target: pattern.to_string(),
                        reason: MeshKernelError::ExplicitDeny,
                    });
                }
            }
        }
        Ok(())
    }

    /// Decides whether the holder of `token` may do something. Returns when the permission ends.
    pub fn authorize(
        &self,
        token: &VerifiedToken,
        access: &Access<'_>,
        now_ms: u64,
    ) -> Result<u64, MeshError> {
        let target = kernel_text(access.target);
        let member = access.member.map_or_default(kernel_text);
        let request = kernel::Access {
            member: &member,
            target: &target,
            requested: access.caps.kernel(),
            task: access.task.map(|task| task.as_str().as_bytes()),
        };
        let (root, hops) = token.kernel();
        kernel::authorize_request(&self.rules, root, hops, &self.fence, now_ms, request)
            .map(|grant| grant.not_after_ms)
            .map_err(|reason| match reason {
                MeshKernelError::EmptyRequest
                | MeshKernelError::NoMatchingAllow
                | MeshKernelError::ExplicitDeny
                | MeshKernelError::CapabilityNotGranted
                | MeshKernelError::OutOfScope
                | MeshKernelError::OtherTask => MeshError::Refused {
                    action: access.caps.to_string(),
                    target: access.target.to_string(),
                    reason,
                },
                _ => MeshError::Credential(reason),
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HEX: &str = "00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff";

    fn pattern(text: &str) -> TargetPattern {
        text.parse().unwrap()
    }

    fn target(text: &str) -> Target {
        text.parse().unwrap()
    }

    #[test]
    fn patterns_match_what_they_say() {
        let scout = target(&format!("agent://{HEX}/Scout"));
        assert!(pattern("*").matches(&scout));
        assert!(pattern("agent://*").matches(&scout));
        for members in ["*", "Scout", "scout", "sc*"] {
            assert!(pattern(&format!("agent://{HEX}/{members}")).matches(&scout));
        }
        assert!(!pattern("#*").matches(&scout));
        assert!(pattern("#Build-*").matches(&target("#build-linux")));
        assert!(!pattern("#build-*").matches(&target("#build")));
        assert!(pattern("mcp://GitHub").matches(&target("mcp://github")));
        assert!(!pattern("mcp://github").matches(&target("mcp://github2")));
        let node: NodeId = HEX.parse().unwrap();
        assert_eq!(
            TargetPattern::members_of(node),
            pattern(&format!("agent://{HEX}/*"))
        );
    }

    #[test]
    fn two_patterns_have_the_narrower_one_in_common_or_nothing() {
        let common = |left: &str, right: &str| pattern(left).common(&pattern(right));
        for (wide, narrow) in [
            ("*", "#ops"),
            ("#*", "#build-*"),
            ("#build-*", "#build-linux"),
        ] {
            assert_eq!(common(wide, narrow), Some(pattern(narrow)));
            assert_eq!(common(narrow, wide), Some(pattern(narrow)));
        }
        assert_eq!(common("#build-*", "#ops"), None);
        assert_eq!(common("#ops", "#build-*"), None);
    }

    #[test]
    fn patterns_that_can_never_match_are_refused() {
        for text in [
            "",
            "**",
            "agents://*",
            "build*",
            "#a b*",
            "#build-*-x",
            "agent://Scout",
            &format!("#{}*", "x".repeat(200)),
        ] {
            assert!(text.parse::<TargetPattern>().is_err(), "{text:?}");
        }
    }

    #[test]
    fn rules_survive_their_text_and_json_forms() {
        let rule = PolicyRule::deny(
            format!("agent://{HEX}/Scout").parse().unwrap(),
            pattern("#ops"),
            MeshCap::SEND_A2A | MeshCap::DISCOVER,
        );
        assert_eq!(
            rule.to_string(),
            format!("deny agent://{HEX}/Scout discover,send-a2a #ops")
        );
        let json = serde_json::to_string(&rule).unwrap();
        assert_eq!(serde_json::from_str::<PolicyRule>(&json).unwrap(), rule);
        let extended = json.replacen('{', "{\"until\":1,", 1);
        assert!(
            serde_json::from_str::<PolicyRule>(&extended).is_err(),
            "an unknown condition must not be ignored"
        );
    }

    fn snapshot(revision: u64, policy_epoch: u64) -> PolicySnapshot {
        PolicySnapshot {
            revision,
            policy_epoch,
            revocation_epoch: 1,
            rules: Vec::new(),
            revocations: Vec::new(),
        }
    }

    #[test]
    fn a_change_of_the_rules_concerns_only_the_nodes_that_they_name() {
        let with = |rules: &[(u64, &str)]| PolicySnapshot {
            rules: rules
                .iter()
                .map(|(id, subject)| NumberedRule {
                    id: *id,
                    rule: PolicyRule::allow(
                        subject.parse().unwrap(),
                        TargetPattern::Any,
                        MeshCap::DISCOVER,
                    ),
                })
                .collect(),
            ..snapshot(1, 1)
        };
        let node: NodeId = HEX.parse().unwrap();
        let subject = node.to_string();
        let few = with(&[(1, "*")]);
        let more = with(&[(1, "*"), (2, &subject)]);
        assert_eq!(more.concerned_since(&few), Some([node].into()));
        assert_eq!(few.concerned_since(&more), Some([node].into()));
        assert_eq!(few.concerned_since(&few), Some(BTreeSet::new()));
        assert_eq!(with(&[]).concerned_since(&few), None);
        assert_eq!(with(&[(1, &subject)]).concerned_since(&few), None);
    }

    #[test]
    fn a_view_takes_over_only_signed_and_newer_versions() {
        let control_plane = MeshIdentity::from_secret_bytes(&[1; 32]);
        let mut view = PolicyView::new(control_plane.public_key());
        let second = SignedPolicy::sign(snapshot(2, 2), &control_plane);
        assert!(view.adopt(&second).unwrap());
        assert!(!view.adopt(&second).unwrap(), "it is already known");

        let older = SignedPolicy::sign(snapshot(1, 1), &control_plane);
        assert!(!view.adopt(&older).unwrap());
        assert_eq!((view.revision(), view.policy_epoch()), (2, 2));

        let stranger = MeshIdentity::from_secret_bytes(&[2; 32]);
        let forged = SignedPolicy::sign(snapshot(3, 3), &stranger);
        assert!(matches!(
            view.adopt(&forged),
            Err(MeshError::BadSignature("policy"))
        ));
        let mut changed = SignedPolicy::sign(snapshot(3, 3), &control_plane);
        changed.snapshot.policy_epoch = 9;
        assert!(view.adopt(&changed).is_err());
        assert_eq!(view.revision(), 2);
    }

    #[test]
    fn a_newer_version_cannot_forget_a_revocation() {
        let control_plane = MeshIdentity::from_secret_bytes(&[1; 32]);
        let node = MeshIdentity::from_secret_bytes(&[2; 32]).node_id();
        let mut view = PolicyView::new(control_plane.public_key());
        let mut revoking = snapshot(2, 1);
        revoking.revocations.push(Revocation {
            node,
            revoked_through: u64::MAX,
        });
        view.adopt(&SignedPolicy::sign(revoking, &control_plane))
            .unwrap();
        let forgetful = SignedPolicy::sign(snapshot(3, 1), &control_plane);
        assert!(matches!(
            view.adopt(&forgetful),
            Err(MeshError::Credential(MeshKernelError::FenceRollback))
        ));
    }
}
