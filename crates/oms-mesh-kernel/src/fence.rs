use vstd::prelude::*;

use crate::{error::MeshKernelError, principal::PrincipalId};

verus! {

/// Ends every credential that was issued to a principal, or passed on by it, up to an epoch.
#[derive(Debug, Clone, Copy)]
pub struct RevocationFence {
    pub principal: PrincipalId,
    pub revoked_through: u64,
}

impl RevocationFence {
    pub open spec fn blocks_spec(self, principal: PrincipalId, issued_epoch: u64) -> bool {
        self.principal == principal && issued_epoch <= self.revoked_through
    }

    pub fn blocks(&self, principal: &PrincipalId, issued_epoch: u64) -> (res: bool)
        ensures
            res == self.blocks_spec(*principal, issued_epoch),
    {
        issued_epoch <= self.revoked_through && self.principal.equals(principal)
    }
}

/// Some fence blocks a credential that was issued in this epoch and involves this principal.
pub open spec fn fenced_spec(
    fences: Seq<RevocationFence>,
    principal: PrincipalId,
    issued_epoch: u64,
) -> bool {
    exists|k: int|
        0 <= k < fences.len() && (#[trigger] fences[k]).blocks_spec(principal, issued_epoch)
}

/// The live revocation state. Everything in it only ever grows.
#[derive(Debug)]
pub struct FenceState {
    /// Credentials of an older policy epoch are refused.
    pub policy_epoch: u64,
    /// The revocation epoch that a credential issued now carries.
    pub issue_epoch: u64,
    pub fences: Vec<RevocationFence>,
}

impl FenceState {
    /// Whatever `earlier` refuses, `self` refuses too.
    pub open spec fn extends_spec(self, earlier: FenceState) -> bool {
        &&& earlier.policy_epoch <= self.policy_epoch
        &&& earlier.issue_epoch <= self.issue_epoch
        &&& forall|principal: PrincipalId, issued_epoch: u64|
            #![trigger fenced_spec(self.fences@, principal, issued_epoch)]
            fenced_spec(earlier.fences@, principal, issued_epoch) ==> fenced_spec(
                self.fences@,
                principal,
                issued_epoch,
            )
    }

    pub fn new() -> (res: Self)
        ensures
            res.policy_epoch == 1,
            res.issue_epoch == 1,
            res.fences@.len() == 0,
    {
        FenceState { policy_epoch: 1, issue_epoch: 1, fences: Vec::new() }
    }

    pub fn is_fenced(&self, principal: &PrincipalId, issued_epoch: u64) -> (res: bool)
        ensures
            res == fenced_spec(self.fences@, *principal, issued_epoch),
    {
        let mut idx: usize = 0;
        while idx < self.fences.len()
            invariant
                0 <= idx <= self.fences@.len(),
                forall|k: int|
                    0 <= k < idx ==> !(#[trigger] self.fences@[k]).blocks_spec(
                        *principal,
                        issued_epoch,
                    ),
            decreases self.fences.len() - idx,
        {
            if self.fences[idx].blocks(principal, issued_epoch) {
                assert(self.fences@[idx as int].blocks_spec(*principal, issued_epoch));
                return true;
            }
            idx = idx + 1;
        }
        false
    }

    /// Ends every credential of the mesh that was issued before now.
    pub fn raise_policy_epoch(&mut self) -> (res: Result<u64, MeshKernelError>)
        ensures
            final(self).extends_spec(*old(self)),
            old(self).policy_epoch < u64::MAX ==> {
                &&& res == Ok::<u64, MeshKernelError>((old(self).policy_epoch + 1) as u64)
                &&& final(self).policy_epoch == old(self).policy_epoch + 1
            },
            old(self).policy_epoch == u64::MAX ==> {
                &&& res == Err::<u64, MeshKernelError>(MeshKernelError::EpochExhausted)
                &&& *final(self) == *old(self)
            },
            final(self).fences@ == old(self).fences@,
            final(self).issue_epoch == old(self).issue_epoch,
    {
        if self.policy_epoch == u64::MAX {
            return Err(MeshKernelError::EpochExhausted);
        }
        self.policy_epoch = self.policy_epoch + 1;
        Ok(self.policy_epoch)
    }

    /// Moves the fence of `principal` up to `revoked_through`. A fence never moves down.
    fn raise_fence(&mut self, principal: PrincipalId, revoked_through: u64)
        ensures
            final(self).extends_spec(*old(self)),
            final(self).policy_epoch == old(self).policy_epoch,
            final(self).issue_epoch == old(self).issue_epoch,
            forall|issued_epoch: u64|
                issued_epoch <= revoked_through ==> #[trigger] fenced_spec(
                    final(self).fences@,
                    principal,
                    issued_epoch,
                ),
            forall|other: PrincipalId, issued_epoch: u64|
                #![trigger fenced_spec(final(self).fences@, other, issued_epoch)]
                other != principal ==> fenced_spec(final(self).fences@, other, issued_epoch)
                    == fenced_spec(old(self).fences@, other, issued_epoch),
            final(self).fences@.len() <= old(self).fences@.len() + 1,
    {
        let ghost before = self.fences@;
        let mut idx: usize = 0;
        while idx < self.fences.len()
            invariant
                0 <= idx <= self.fences@.len(),
                self.fences@ == before,
                *self == *old(self),
                before == old(self).fences@,
            decreases self.fences.len() - idx,
        {
            if self.fences[idx].principal.equals(&principal) {
                let current = self.fences[idx].revoked_through;
                let raised = if current < revoked_through {
                    revoked_through
                } else {
                    current
                };
                self.fences.set(idx, RevocationFence { principal, revoked_through: raised });
                proof {
                    let after = self.fences@;
                    assert(after[idx as int] == RevocationFence {
                        principal,
                        revoked_through: raised,
                    });
                    assert forall|other: PrincipalId, issued_epoch: u64| #[trigger]
                        fenced_spec(before, other, issued_epoch) implies fenced_spec(
                        after,
                        other,
                        issued_epoch,
                    ) by {
                        let k = choose|k: int|
                            0 <= k < before.len() && (#[trigger] before[k]).blocks_spec(
                                other,
                                issued_epoch,
                            );
                        assert(after[k].blocks_spec(other, issued_epoch));
                    };
                    assert forall|issued_epoch: u64|
                        issued_epoch <= revoked_through implies #[trigger] fenced_spec(
                        after,
                        principal,
                        issued_epoch,
                    ) by {
                        assert(after[idx as int].blocks_spec(principal, issued_epoch));
                    };
                    assert forall|other: PrincipalId, issued_epoch: u64|
                        other != principal && #[trigger] fenced_spec(
                            after,
                            other,
                            issued_epoch,
                        ) implies fenced_spec(before, other, issued_epoch) by {
                        let k = choose|k: int|
                            0 <= k < after.len() && (#[trigger] after[k]).blocks_spec(
                                other,
                                issued_epoch,
                            );
                        assert(k != idx as int);
                        assert(before[k].blocks_spec(other, issued_epoch));
                    };
                }
                return ;
            }
            idx = idx + 1;
        }
        self.fences.push(RevocationFence { principal, revoked_through });
        proof {
            let after = self.fences@;
            let last = before.len() as int;
            assert(after[last] == RevocationFence { principal, revoked_through });
            assert forall|other: PrincipalId, issued_epoch: u64| #[trigger]
                fenced_spec(before, other, issued_epoch) implies fenced_spec(
                after,
                other,
                issued_epoch,
            ) by {
                let k = choose|k: int|
                    0 <= k < before.len() && (#[trigger] before[k]).blocks_spec(
                        other,
                        issued_epoch,
                    );
                assert(after[k].blocks_spec(other, issued_epoch));
            };
            assert forall|issued_epoch: u64| issued_epoch <= revoked_through implies #[trigger]
            fenced_spec(after, principal, issued_epoch) by {
                assert(after[last].blocks_spec(principal, issued_epoch));
            };
            assert forall|other: PrincipalId, issued_epoch: u64|
                other != principal && #[trigger] fenced_spec(
                    after,
                    other,
                    issued_epoch,
                ) implies fenced_spec(before, other, issued_epoch) by {
                let k = choose|k: int|
                    0 <= k < after.len() && (#[trigger] after[k]).blocks_spec(
                        other,
                        issued_epoch,
                    );
                assert(k != last);
                assert(before[k].blocks_spec(other, issued_epoch));
            };
        }
    }

    /// Ends every credential that involves `principal`, also those that are issued later.
    pub fn revoke_forever(&mut self, principal: PrincipalId)
        ensures
            final(self).extends_spec(*old(self)),
            final(self).policy_epoch == old(self).policy_epoch,
            final(self).issue_epoch == old(self).issue_epoch,
            forall|issued_epoch: u64| #[trigger]
                fenced_spec(final(self).fences@, principal, issued_epoch),
            forall|other: PrincipalId, issued_epoch: u64|
                #![trigger fenced_spec(final(self).fences@, other, issued_epoch)]
                other != principal ==> fenced_spec(final(self).fences@, other, issued_epoch)
                    == fenced_spec(old(self).fences@, other, issued_epoch),
            final(self).fences@.len() <= old(self).fences@.len() + 1,
    {
        self.raise_fence(principal, u64::MAX);
    }

    /// Ends every credential that was issued until now and involves `principal`. A credential that
    /// is issued afterwards is good again, unless the principal was revoked forever.
    pub fn revoke_issued(&mut self, principal: PrincipalId) -> (res: Result<(), MeshKernelError>)
        ensures
            final(self).extends_spec(*old(self)),
            final(self).policy_epoch == old(self).policy_epoch,
            old(self).issue_epoch == u64::MAX ==> {
                &&& res == Err::<(), MeshKernelError>(MeshKernelError::EpochExhausted)
                &&& *final(self) == *old(self)
            },
            old(self).issue_epoch < u64::MAX ==> {
                &&& res == Ok::<(), MeshKernelError>(())
                &&& final(self).issue_epoch == old(self).issue_epoch + 1
                &&& forall|issued_epoch: u64|
                    issued_epoch <= old(self).issue_epoch ==> #[trigger] fenced_spec(
                        final(self).fences@,
                        principal,
                        issued_epoch,
                    )
            },
            forall|other: PrincipalId, issued_epoch: u64|
                #![trigger fenced_spec(final(self).fences@, other, issued_epoch)]
                other != principal ==> fenced_spec(final(self).fences@, other, issued_epoch)
                    == fenced_spec(old(self).fences@, other, issued_epoch),
            final(self).fences@.len() <= old(self).fences@.len() + 1,
    {
        if self.issue_epoch == u64::MAX {
            return Err(MeshKernelError::EpochExhausted);
        }
        let through = self.issue_epoch;
        self.raise_fence(principal, through);
        self.issue_epoch = through + 1;
        Ok(())
    }

    /// Replaces the state by a later one from the control plane.
    ///
    /// Fails without a change exactly if the new state would accept something that this one refuses.
    /// A relay that replays an old state can therefore not undo a revocation.
    pub fn adopt(&mut self, next: FenceState) -> (res: Result<(), MeshKernelError>)
        ensures
            final(self).extends_spec(*old(self)),
            res is Ok <==> next.extends_spec(*old(self)),
            res is Ok ==> *final(self) == next,
            res is Err ==> {
                &&& res == Err::<(), MeshKernelError>(MeshKernelError::FenceRollback)
                &&& *final(self) == *old(self)
            },
    {
        if next.policy_epoch < self.policy_epoch || next.issue_epoch < self.issue_epoch {
            return Err(MeshKernelError::FenceRollback);
        }
        let mut idx: usize = 0;
        while idx < self.fences.len()
            invariant
                0 <= idx <= self.fences@.len(),
                *self == *old(self),
                self.policy_epoch <= next.policy_epoch,
                self.issue_epoch <= next.issue_epoch,
                forall|k: int|
                    0 <= k < idx ==> fenced_spec(
                        next.fences@,
                        (#[trigger] self.fences@[k]).principal,
                        self.fences@[k].revoked_through,
                    ),
            decreases self.fences.len() - idx,
        {
            let own = &self.fences[idx];
            if !next.is_fenced(&own.principal, own.revoked_through) {
                assert(self.fences@[idx as int].blocks_spec(own.principal, own.revoked_through));
                assert(fenced_spec(self.fences@, own.principal, own.revoked_through));
                return Err(MeshKernelError::FenceRollback);
            }
            idx = idx + 1;
        }
        proof {
            assert forall|principal: PrincipalId, issued_epoch: u64|
                #![trigger fenced_spec(next.fences@, principal, issued_epoch)]
                fenced_spec(self.fences@, principal, issued_epoch) implies fenced_spec(
                next.fences@,
                principal,
                issued_epoch,
            ) by {
                let k = choose|k: int|
                    0 <= k < self.fences@.len() && (#[trigger] self.fences@[k]).blocks_spec(
                        principal,
                        issued_epoch,
                    );
                let through = self.fences@[k].revoked_through;
                let j = choose|j: int|
                    0 <= j < next.fences@.len() && (#[trigger] next.fences@[j]).blocks_spec(
                        principal,
                        through,
                    );
                assert(next.fences@[j].blocks_spec(principal, issued_epoch));
            };
        }
        *self = next;
        Ok(())
    }
}

/// Later states refuse everything that earlier ones refuse, over any number of steps.
pub proof fn lemma_extends_transitive(first: FenceState, second: FenceState, third: FenceState)
    requires
        second.extends_spec(first),
        third.extends_spec(second),
    ensures
        third.extends_spec(first),
{
    assert forall|principal: PrincipalId, issued_epoch: u64|
        #![trigger fenced_spec(third.fences@, principal, issued_epoch)]
        fenced_spec(first.fences@, principal, issued_epoch) implies fenced_spec(
        third.fences@,
        principal,
        issued_epoch,
    ) by {
        assert(fenced_spec(second.fences@, principal, issued_epoch));
    };
}

} // verus!

impl Default for FenceState {
    fn default() -> Self {
        Self::new()
    }
}
