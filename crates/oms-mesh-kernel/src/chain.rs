use vstd::prelude::*;

use crate::{
    bytes::bytes_equal,
    caps::CapSet,
    error::MeshKernelError,
    fence::FenceState,
    pattern::{Pattern, scope_admits, scope_within},
    policy::{PolicyDecision, PolicyRule, authorize, is_denied},
    principal::PrincipalId,
};
#[cfg(verus_only)]
use crate::{
    caps::{lemma_subset_reflexive, lemma_subset_transitive},
    fence::{RevocationFence, fenced_spec},
    pattern::{lemma_scope_within_admits_no_more, scope_admits_spec, scope_within_spec},
    policy::{denied_spec, policy_allows_spec},
};

verus! {

/// What the control plane granted to one principal. The runtime has checked its signature.
#[derive(Debug)]
pub struct RootGrant {
    pub subject: PrincipalId,
    pub caps: CapSet,
    pub scope: Vec<Pattern>,
    pub not_before_ms: u64,
    pub not_after_ms: u64,
    pub policy_epoch: u64,
    /// The epoch that revocation fences compare with.
    pub revocation_epoch: u64,
    pub max_hops: usize,
}

/// One delegation. The runtime has checked that `signer` signed it, together with all of the chain
/// before it.
#[derive(Debug)]
pub struct DelegationHop {
    pub signer: PrincipalId,
    pub delegate: PrincipalId,
    /// The member of `signer` whose key the delegate is, if it is one.
    pub agent: Option<Vec<u8>>,
    /// Members of `signer` on whose behalf this delegation was made. Any deny rule covering one of
    /// them ends the request, whoever acts now.
    pub delegators: Vec<Vec<u8>>,
    pub caps: CapSet,
    pub scope: Vec<Pattern>,
    pub not_after_ms: u64,
    /// The only task that the credential is good for from here on, if any.
    pub task: Option<Vec<u8>>,
}

/// What is left at the end of a valid chain.
#[derive(Debug, Clone, Copy)]
pub struct EffectiveGrant {
    /// The only principal that may present the chain.
    pub holder: PrincipalId,
    pub caps: CapSet,
    pub not_after_ms: u64,
    pub hops: usize,
}

/// What somebody wants to do.
#[derive(Debug, Clone, Copy)]
pub struct Access<'a> {
    /// The member that acts, or empty if the holder itself does.
    pub member: &'a [u8],
    pub target: &'a [u8],
    pub requested: CapSet,
    /// The task that the request belongs to.
    pub task: Option<&'a [u8]>,
}

/// Who holds the credential after the first `count` hops.
pub open spec fn holder_after_spec(
    root: RootGrant,
    hops: Seq<DelegationHop>,
    count: int,
) -> PrincipalId {
    if count <= 0 {
        root.subject
    } else {
        hops[count - 1].delegate
    }
}

pub open spec fn caps_after_spec(root: RootGrant, hops: Seq<DelegationHop>, count: int) -> CapSet {
    if count <= 0 {
        root.caps
    } else {
        hops[count - 1].caps
    }
}

pub open spec fn expiry_after_spec(root: RootGrant, hops: Seq<DelegationHop>, count: int) -> u64 {
    if count <= 0 {
        root.not_after_ms
    } else {
        hops[count - 1].not_after_ms
    }
}

pub open spec fn scope_after_spec(
    root: RootGrant,
    hops: Seq<DelegationHop>,
    count: int,
) -> Seq<Pattern> {
    if count <= 0 {
        root.scope@
    } else {
        hops[count - 1].scope@
    }
}

pub open spec fn task_text_spec(task: Option<Vec<u8>>) -> Option<Seq<u8>> {
    match task {
        Some(text) => Some(text@),
        None => None,
    }
}

pub open spec fn task_after_spec(hops: Seq<DelegationHop>, count: int) -> Option<Seq<u8>> {
    if count <= 0 {
        None
    } else {
        task_text_spec(hops[count - 1].task)
    }
}

/// `task` is `bound`, or nothing was bound yet.
pub open spec fn keeps_task_spec(bound: Option<Seq<u8>>, task: Option<Seq<u8>>) -> bool {
    bound is Some ==> task == bound
}

/// Hop `k` was signed by the holder before it, and widens nothing.
pub open spec fn hop_attenuates_spec(root: RootGrant, hops: Seq<DelegationHop>, k: int) -> bool {
    &&& hops[k].signer == holder_after_spec(root, hops, k)
    &&& hops[k].caps.subset_of_spec(caps_after_spec(root, hops, k))
    &&& hops[k].not_after_ms <= expiry_after_spec(root, hops, k)
    &&& scope_within_spec(hops[k].scope@, scope_after_spec(root, hops, k))
    &&& keeps_task_spec(task_after_spec(hops, k), task_after_spec(hops, k + 1))
}

/// The root subject or one of the delegates was revoked after the root was issued.
pub open spec fn participant_fenced_spec(
    root: RootGrant,
    hops: Seq<DelegationHop>,
    fences: Seq<RevocationFence>,
) -> bool {
    ||| fenced_spec(fences, root.subject, root.revocation_epoch)
    ||| exists|k: int|
        0 <= k < hops.len() && fenced_spec(
            fences,
            (#[trigger] hops[k]).delegate,
            root.revocation_epoch,
        )
}

/// Whether a hop stays with the same principal and is not bound to an agent key.
///
/// A holder can self-attenuate to narrow its own rights or record local spawn ancestors without
/// delegating to another principal.
pub open spec fn is_self_hop_spec(hop: DelegationHop) -> bool {
    hop.signer == hop.delegate && hop.agent is None
}

/// Number of cross-principal or agent-bound delegations in `hops`. Pure same-principal hops do not
/// consume `max_hops`.
pub open spec fn delegation_hops_spec(hops: Seq<DelegationHop>) -> nat
    decreases hops.len(),
{
    if hops.len() == 0 {
        0
    } else {
        delegation_hops_spec(hops.drop_last()) + if is_self_hop_spec(hops.last()) {
            0nat
        } else {
            1nat
        }
    }
}

/// Whether every hop in the chain stayed with `root.subject` and was not bound to an agent key.
pub open spec fn stays_with_root_spec(root: RootGrant, hops: Seq<DelegationHop>) -> bool {
    forall|k: int|
        0 <= k < hops.len() ==> (
            (#[trigger] hops[k]).signer == root.subject && hops[k].delegate == root.subject
                && hops[k].agent is None
        )
}

pub open spec fn chain_valid_spec(
    root: RootGrant,
    hops: Seq<DelegationHop>,
    fence: FenceState,
    now_ms: u64,
) -> bool {
    &&& fence.policy_epoch <= root.policy_epoch
    &&& !participant_fenced_spec(root, hops, fence.fences@)
    &&& delegation_hops_spec(hops) <= root.max_hops
    &&& forall|k: int| 0 <= k < hops.len() ==> #[trigger] hop_attenuates_spec(root, hops, k)
    &&& root.not_before_ms <= now_ms
    &&& now_ms < expiry_after_spec(root, hops, hops.len() as int)
}

/// The member whose allow rules count. A credential that was passed on to another principal or
/// bound to an agent key does not carry the rules for single members of the root subject, whatever
/// name the acting member has. Pure same-principal hops on `root.subject` keep the acting member's
/// allow rules.
pub open spec fn allowed_member_spec(
    root: RootGrant,
    hops: Seq<DelegationHop>,
    member: Seq<u8>,
) -> Seq<u8> {
    if stays_with_root_spec(root, hops) {
        member
    } else {
        Seq::empty()
    }
}

/// A deny rule covers the holder after `count` hops, together with the acting member.
pub open spec fn participant_denied_spec(
    rules: Seq<PolicyRule>,
    root: RootGrant,
    hops: Seq<DelegationHop>,
    count: int,
    member: Seq<u8>,
    target: Seq<u8>,
    requested: CapSet,
) -> bool {
    denied_spec(rules, holder_after_spec(root, hops, count), member, target, requested)
}

/// The delegate of this hop is the key of a member, and a deny rule covers that member, whoever
/// acts now.
pub open spec fn agent_denied_spec(
    rules: Seq<PolicyRule>,
    hop: DelegationHop,
    target: Seq<u8>,
    requested: CapSet,
) -> bool {
    hop.agent matches Some(name) && denied_spec(rules, hop.signer, name@, target, requested)
}

/// A member of `hop.signer` that passed the credential on is covered by a deny rule, whoever acts
/// now.
pub open spec fn delegator_denied_spec(
    rules: Seq<PolicyRule>,
    hop: DelegationHop,
    target: Seq<u8>,
    requested: CapSet,
) -> bool {
    exists|j: int|
        0 <= j < hop.delegators@.len() && denied_spec(
            rules,
            hop.signer,
            (#[trigger] hop.delegators@[j])@,
            target,
            requested,
        )
}

/// The complete decision: the chain is valid and covers the request, the policy allows it to the
/// root subject, and no rule denies it to anybody who ever held the credential, also not under the
/// name of the member that a hop was made out to or created by.
pub open spec fn request_allowed_spec(
    rules: Seq<PolicyRule>,
    root: RootGrant,
    hops: Seq<DelegationHop>,
    fence: FenceState,
    now_ms: u64,
    member: Seq<u8>,
    target: Seq<u8>,
    requested: CapSet,
    task: Option<Seq<u8>>,
) -> bool {
    &&& chain_valid_spec(root, hops, fence, now_ms)
    &&& keeps_task_spec(task_after_spec(hops, hops.len() as int), task)
    &&& requested.subset_of_spec(caps_after_spec(root, hops, hops.len() as int))
    &&& scope_admits_spec(scope_after_spec(root, hops, hops.len() as int), target)
    &&& policy_allows_spec(
        rules,
        root.subject,
        allowed_member_spec(root, hops, member),
        target,
        requested,
    )
    &&& forall|count: int|
        0 <= count <= hops.len() ==> !(#[trigger] participant_denied_spec(
            rules,
            root,
            hops,
            count,
            member,
            target,
            requested,
        ))
    &&& forall|k: int|
        0 <= k < hops.len() ==> !agent_denied_spec(rules, #[trigger] hops[k], target, requested)
    &&& forall|k: int|
        0 <= k < hops.len() ==> !delegator_denied_spec(
            rules,
            #[trigger] hops[k],
            target,
            requested,
        )
}

/// Between any two points of a chain, capabilities, lifetime and scope only shrink, and a task that
/// is bound stays bound.
pub proof fn lemma_chain_only_narrows(
    root: RootGrant,
    hops: Seq<DelegationHop>,
    from: int,
    to: int,
)
    requires
        0 <= from <= to <= hops.len(),
        forall|k: int| 0 <= k < to ==> #[trigger] hop_attenuates_spec(root, hops, k),
    ensures
        caps_after_spec(root, hops, to).subset_of_spec(caps_after_spec(root, hops, from)),
        expiry_after_spec(root, hops, to) <= expiry_after_spec(root, hops, from),
        keeps_task_spec(task_after_spec(hops, from), task_after_spec(hops, to)),
        forall|target: Seq<u8>|
            #![trigger scope_admits_spec(scope_after_spec(root, hops, to), target)]
            scope_admits_spec(scope_after_spec(root, hops, to), target) ==> scope_admits_spec(
                scope_after_spec(root, hops, from),
                target,
            ),
    decreases to - from,
{
    if from == to {
        lemma_subset_reflexive(caps_after_spec(root, hops, to));
    } else {
        lemma_chain_only_narrows(root, hops, from, to - 1);
        assert(hop_attenuates_spec(root, hops, to - 1));
        lemma_subset_transitive(
            caps_after_spec(root, hops, to),
            caps_after_spec(root, hops, to - 1),
            caps_after_spec(root, hops, from),
        );
        assert forall|target: Seq<u8>|
            #![trigger scope_admits_spec(scope_after_spec(root, hops, to), target)]
            scope_admits_spec(scope_after_spec(root, hops, to), target) implies scope_admits_spec(
            scope_after_spec(root, hops, from),
            target,
        ) by {
            lemma_scope_within_admits_no_more(
                scope_after_spec(root, hops, to),
                scope_after_spec(root, hops, to - 1),
                target,
            );
        };
    }
}

fn keeps_task(bound: &Option<Vec<u8>>, task: Option<&[u8]>) -> (res: bool)
    ensures
        res == keeps_task_spec(
            task_text_spec(*bound),
            match task {
                Some(text) => Some(text@),
                None => None,
            },
        ),
{
    match (bound, task) {
        (None, _) => true,
        (Some(_), None) => false,
        (Some(expected), Some(actual)) => bytes_equal(expected.as_slice(), actual),
    }
}

/// What has to be the case when a chain is refused for this reason. A chain is never refused for
/// any other one.
pub open spec fn refusal_is_true_spec(
    root: RootGrant,
    hops: Seq<DelegationHop>,
    fence: FenceState,
    now_ms: u64,
    reason: MeshKernelError,
) -> bool {
    match reason {
        MeshKernelError::StalePolicyEpoch => root.policy_epoch < fence.policy_epoch,
        MeshKernelError::Revoked => participant_fenced_spec(root, hops, fence.fences@),
        MeshKernelError::TooManyHops => delegation_hops_spec(hops) > root.max_hops,
        MeshKernelError::NotYetValid => now_ms < root.not_before_ms,
        MeshKernelError::Expired => now_ms >= expiry_after_spec(root, hops, hops.len() as int),
        MeshKernelError::WrongSigner { hop } => hop < hops.len() && hops[hop as int].signer
            != holder_after_spec(root, hops, hop as int),
        MeshKernelError::CapabilityEscalation { hop } => hop < hops.len()
            && !hops[hop as int].caps.subset_of_spec(caps_after_spec(root, hops, hop as int)),
        MeshKernelError::ExpiryExtended { hop } => hop < hops.len() && hops[hop as int].not_after_ms
            > expiry_after_spec(root, hops, hop as int),
        MeshKernelError::ScopeWidened { hop } => hop < hops.len() && !scope_within_spec(
            hops[hop as int].scope@,
            scope_after_spec(root, hops, hop as int),
        ),
        MeshKernelError::TaskChanged { hop } => hop < hops.len() && !keeps_task_spec(
            task_after_spec(hops, hop as int),
            task_after_spec(hops, hop + 1),
        ),
        _ => false,
    }
}

/// Walks a chain from its root and returns what is left at its end.
///
/// The chain is refused as a whole if one hop claims more than its parent has. Revocations are
/// checked first, so a revoked credential is never refused only because it is out of date, which its
/// holder could mend by renewing it.
pub fn evaluate_chain(
    root: &RootGrant,
    hops: &[DelegationHop],
    fence: &FenceState,
    now_ms: u64,
) -> (res: Result<EffectiveGrant, MeshKernelError>)
    ensures
        res is Ok <==> chain_valid_spec(*root, hops@, *fence, now_ms),
        res matches Ok(grant) ==> {
            &&& grant.holder == holder_after_spec(*root, hops@, hops@.len() as int)
            &&& grant.caps == caps_after_spec(*root, hops@, hops@.len() as int)
            &&& grant.not_after_ms == expiry_after_spec(*root, hops@, hops@.len() as int)
            &&& grant.hops == delegation_hops_spec(hops@)
            &&& grant.caps.subset_of_spec(root.caps)
            &&& grant.not_after_ms <= root.not_after_ms
            &&& grant.hops <= root.max_hops
            &&& now_ms < grant.not_after_ms
        },
        participant_fenced_spec(*root, hops@, fence.fences@) ==> res == Err::<
            EffectiveGrant,
            MeshKernelError,
        >(MeshKernelError::Revoked),
        !participant_fenced_spec(*root, hops@, fence.fences@) && root.policy_epoch
            < fence.policy_epoch ==> res == Err::<EffectiveGrant, MeshKernelError>(
            MeshKernelError::StalePolicyEpoch,
        ),
        res matches Err(reason) ==> refusal_is_true_spec(*root, hops@, *fence, now_ms, reason),
{
    if fence.is_fenced(&root.subject, root.revocation_epoch) {
        return Err(MeshKernelError::Revoked);
    }
    let mut idx: usize = 0;
    while idx < hops.len()
        invariant
            0 <= idx <= hops@.len(),
            forall|k: int|
                0 <= k < idx ==> !fenced_spec(
                    fence.fences@,
                    (#[trigger] hops@[k]).delegate,
                    root.revocation_epoch,
                ),
        decreases hops.len() - idx,
    {
        if fence.is_fenced(&hops[idx].delegate, root.revocation_epoch) {
            assert(fenced_spec(
                fence.fences@,
                hops@[idx as int].delegate,
                root.revocation_epoch,
            ));
            return Err(MeshKernelError::Revoked);
        }
        idx = idx + 1;
    }
    if root.policy_epoch < fence.policy_epoch {
        return Err(MeshKernelError::StalePolicyEpoch);
    }
    let mut delegation_hops: usize = 0;
    let mut count_idx: usize = 0;
    while count_idx < hops.len()
        invariant
            0 <= count_idx <= hops@.len(),
            delegation_hops <= count_idx,
            delegation_hops == delegation_hops_spec(hops@.take(count_idx as int)),
        decreases hops.len() - count_idx,
    {
        let next = &hops[count_idx];
        let no_agent = match &next.agent {
            None => true,
            Some(_) => false,
        };
        let is_self = next.signer.equals(&next.delegate) && no_agent;
        assert(hops@.take(count_idx + 1).drop_last() =~= hops@.take(count_idx as int));
        assert(hops@.take(count_idx + 1).last() == hops@[count_idx as int]);
        if !is_self {
            delegation_hops = delegation_hops + 1;
        }
        count_idx = count_idx + 1;
    }
    assert(hops@.take(hops@.len() as int) =~= hops@);
    if delegation_hops > root.max_hops {
        return Err(MeshKernelError::TooManyHops);
    }
    if now_ms < root.not_before_ms {
        return Err(MeshKernelError::NotYetValid);
    }
    let mut holder = root.subject;
    let mut caps = root.caps;
    let mut not_after_ms = root.not_after_ms;
    let mut scope: &[Pattern] = root.scope.as_slice();
    let mut hop: usize = 0;
    while hop < hops.len()
        invariant
            fence.policy_epoch <= root.policy_epoch,
            !participant_fenced_spec(*root, hops@, fence.fences@),
            0 <= hop <= hops@.len(),
            holder == holder_after_spec(*root, hops@, hop as int),
            caps == caps_after_spec(*root, hops@, hop as int),
            not_after_ms == expiry_after_spec(*root, hops@, hop as int),
            scope@ == scope_after_spec(*root, hops@, hop as int),
            forall|k: int| 0 <= k < hop ==> #[trigger] hop_attenuates_spec(*root, hops@, k),
        decreases hops.len() - hop,
    {
        let next = &hops[hop];
        if !next.signer.equals(&holder) {
            assert(!hop_attenuates_spec(*root, hops@, hop as int));
            return Err(MeshKernelError::WrongSigner { hop });
        }
        if !next.caps.subset_of(caps) {
            assert(!hop_attenuates_spec(*root, hops@, hop as int));
            return Err(MeshKernelError::CapabilityEscalation { hop });
        }
        if next.not_after_ms > not_after_ms {
            assert(!hop_attenuates_spec(*root, hops@, hop as int));
            return Err(MeshKernelError::ExpiryExtended { hop });
        }
        if !scope_within(next.scope.as_slice(), scope) {
            assert(!hop_attenuates_spec(*root, hops@, hop as int));
            return Err(MeshKernelError::ScopeWidened { hop });
        }
        if hop > 0 {
            let task: Option<&[u8]> = match &next.task {
                Some(text) => Some(text.as_slice()),
                None => None,
            };
            if !keeps_task(&hops[hop - 1].task, task) {
                assert(!hop_attenuates_spec(*root, hops@, hop as int));
                return Err(MeshKernelError::TaskChanged { hop });
            }
        }
        assert(hop_attenuates_spec(*root, hops@, hop as int));
        holder = next.delegate;
        caps = next.caps;
        not_after_ms = next.not_after_ms;
        scope = next.scope.as_slice();
        hop = hop + 1;
    }
    if now_ms >= not_after_ms {
        return Err(MeshKernelError::Expired);
    }
    proof {
        lemma_chain_only_narrows(*root, hops@, 0, hops@.len() as int);
    }
    Ok(EffectiveGrant { holder, caps, not_after_ms, hops: delegation_hops })
}

/// Makes the complete decision about one request.
///
/// On success the returned grant holds exactly the requested capabilities.
pub fn authorize_request(
    rules: &[PolicyRule],
    root: &RootGrant,
    hops: &[DelegationHop],
    fence: &FenceState,
    now_ms: u64,
    access: Access<'_>,
) -> (res: Result<EffectiveGrant, MeshKernelError>)
    ensures
        res is Ok <==> request_allowed_spec(
            rules@,
            *root,
            hops@,
            *fence,
            now_ms,
            access.member@,
            access.target@,
            access.requested,
            match access.task {
                Some(text) => Some(text@),
                None => None,
            },
        ),
        res matches Ok(grant) ==> {
            &&& grant.holder == holder_after_spec(*root, hops@, hops@.len() as int)
            &&& grant.caps == access.requested
            &&& grant.not_after_ms == expiry_after_spec(*root, hops@, hops@.len() as int)
            &&& grant.hops == delegation_hops_spec(hops@)
            &&& grant.caps.subset_of_spec(root.caps)
            &&& grant.not_after_ms <= root.not_after_ms
            &&& grant.hops <= root.max_hops
        },
{
    let chain = match evaluate_chain(root, hops, fence, now_ms) {
        Ok(grant) => grant,
        Err(error) => return Err(error),
    };
    if hops.len() > 0 && !keeps_task(&hops[hops.len() - 1].task, access.task) {
        return Err(MeshKernelError::OtherTask);
    }
    if !access.requested.subset_of(chain.caps) {
        return Err(MeshKernelError::CapabilityNotGranted);
    }
    let scope: &[Pattern] = if hops.len() == 0 {
        root.scope.as_slice()
    } else {
        hops[hops.len() - 1].scope.as_slice()
    };
    if !scope_admits(scope, access.target) {
        return Err(MeshKernelError::OutOfScope);
    }
    let mut stays_with_root = true;
    let mut root_idx: usize = 0;
    while root_idx < hops.len()
        invariant
            0 <= root_idx <= hops@.len(),
            stays_with_root <==> forall|k: int|
                0 <= k < root_idx ==> (
                    (#[trigger] hops@[k]).signer == root.subject
                        && hops@[k].delegate == root.subject && hops@[k].agent is None
                ),
        decreases hops.len() - root_idx,
    {
        let next = &hops[root_idx];
        let no_agent = match &next.agent {
            None => true,
            Some(_) => false,
        };
        if !(next.signer.equals(&root.subject) && next.delegate.equals(&root.subject) && no_agent) {
            stays_with_root = false;
        }
        root_idx = root_idx + 1;
    }
    assert(stays_with_root <==> stays_with_root_spec(*root, hops@));
    let nobody: Vec<u8> = Vec::new();
    assert(nobody@ =~= Seq::<u8>::empty());
    let root_member: &[u8] = if stays_with_root {
        access.member
    } else {
        nobody.as_slice()
    };
    match authorize(rules, &root.subject, root_member, access.target, access.requested) {
        PolicyDecision::Allow { granted: _ } => {},
        PolicyDecision::Deny { reason } => return Err(reason),
    }
    if is_denied(rules, &root.subject, access.member, access.target, access.requested) {
        assert(participant_denied_spec(
            rules@,
            *root,
            hops@,
            0,
            access.member@,
            access.target@,
            access.requested,
        ));
        return Err(MeshKernelError::ExplicitDeny);
    }
    let mut hop: usize = 0;
    while hop < hops.len()
        invariant
            0 <= hop <= hops@.len(),
            forall|count: int|
                0 <= count <= hop ==> !(#[trigger] participant_denied_spec(
                    rules@,
                    *root,
                    hops@,
                    count,
                    access.member@,
                    access.target@,
                    access.requested,
                )),
            forall|k: int|
                0 <= k < hop ==> !agent_denied_spec(
                    rules@,
                    #[trigger] hops@[k],
                    access.target@,
                    access.requested,
                ),
            forall|k: int|
                0 <= k < hop ==> !delegator_denied_spec(
                    rules@,
                    #[trigger] hops@[k],
                    access.target@,
                    access.requested,
                ),
        decreases hops.len() - hop,
    {
        let delegate = &hops[hop].delegate;
        if is_denied(rules, delegate, access.member, access.target, access.requested) {
            assert(participant_denied_spec(
                rules@,
                *root,
                hops@,
                hop + 1,
                access.member@,
                access.target@,
                access.requested,
            ));
            return Err(MeshKernelError::ExplicitDeny);
        }
        if let Some(name) = &hops[hop].agent {
            let signer = &hops[hop].signer;
            if is_denied(rules, signer, name.as_slice(), access.target, access.requested) {
                assert(agent_denied_spec(
                    rules@,
                    hops@[hop as int],
                    access.target@,
                    access.requested,
                ));
                return Err(MeshKernelError::ExplicitDeny);
            }
        }
        let delegators = &hops[hop].delegators;
        let signer = &hops[hop].signer;
        let mut idx: usize = 0;
        while idx < delegators.len()
            invariant
                0 <= hop < hops@.len(),
                *signer == hops@[hop as int].signer,
                delegators@ == hops@[hop as int].delegators@,
                0 <= idx <= delegators@.len(),
                forall|j: int|
                    0 <= j < idx ==> !denied_spec(
                        rules@,
                        *signer,
                        (#[trigger] delegators@[j])@,
                        access.target@,
                        access.requested,
                    ),
            decreases delegators.len() - idx,
        {
            if is_denied(rules, signer, delegators[idx].as_slice(), access.target, access.requested)
            {
                assert(denied_spec(
                    rules@,
                    hops@[hop as int].signer,
                    hops@[hop as int].delegators@[idx as int]@,
                    access.target@,
                    access.requested,
                ));
                assert(delegator_denied_spec(
                    rules@,
                    hops@[hop as int],
                    access.target@,
                    access.requested,
                ));
                return Err(MeshKernelError::ExplicitDeny);
            }
            idx = idx + 1;
        }
        assert(!delegator_denied_spec(
            rules@,
            hops@[hop as int],
            access.target@,
            access.requested,
        ));
        hop = hop + 1;
    }
    proof {
        lemma_subset_transitive(access.requested, chain.caps, root.caps);
    }
    Ok(
        EffectiveGrant {
            holder: chain.holder,
            caps: access.requested,
            not_after_ms: chain.not_after_ms,
            hops: chain.hops,
        },
    )
}

} // verus!
