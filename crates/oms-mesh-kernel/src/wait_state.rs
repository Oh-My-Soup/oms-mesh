use vstd::prelude::*;

#[cfg(verus_only)]
use crate::wait_graph::{
    edges_in_range_spec, has_edge_spec, lemma_acyclic_path_is_short,
    lemma_fewer_edges_stay_acyclic, lemma_new_edge_keeps_acyclic, lemma_step_stays,
    lemma_step_without_new_edge, path_step_spec, reaches_spec, wait_graph_acyclic_spec,
    wait_path_spec,
};
use crate::{
    error::MeshKernelError,
    wait_cycle::find_wait_cycle,
    wait_graph::{WaitEdge, check_wait_edge_acyclic},
};

verus! {

/// What a member does, as far as waiting is concerned.
#[derive(Debug, Clone, Copy)]
pub enum MemberActivity {
    /// It runs, or something other than a member will wake it. It can send messages.
    Runnable,
    /// A message from any member wakes it.
    WaitingForAnyone,
    /// Only a message from this member wakes it.
    WaitingFor {
        target: usize,
    },
    /// It does not run and sends nothing by itself.
    Inactive,
}

/// Whose message ends a wait.
#[derive(Debug, Clone, Copy)]
pub enum WaitSource {
    Anyone,
    Member(usize),
}

pub open spec fn activity_of_wait_spec(source: WaitSource) -> MemberActivity {
    match source {
        WaitSource::Anyone => MemberActivity::WaitingForAnyone,
        WaitSource::Member(target) => MemberActivity::WaitingFor { target },
    }
}

/// The waits for a certain member, as edges.
pub open spec fn wait_edges_spec(activities: Seq<MemberActivity>) -> Seq<WaitEdge>
    decreases activities.len(),
{
    if activities.len() == 0 {
        Seq::empty()
    } else {
        let earlier = wait_edges_spec(activities.drop_last());
        match activities.last() {
            MemberActivity::WaitingFor { target } => earlier.push(
                WaitEdge { waiter: (activities.len() - 1) as usize, target },
            ),
            _ => earlier,
        }
    }
}

pub open spec fn runnable_other_than_spec(activities: Seq<MemberActivity>, member: int) -> bool {
    exists|j: int|
        0 <= j < activities.len() && j != member && (#[trigger] activities[j]) is Runnable
}

pub open spec fn target_active_spec(
    activities: Seq<MemberActivity>,
    activity: MemberActivity,
) -> bool {
    match activity {
        MemberActivity::WaitingFor { target } => {
            &&& target < activities.len()
            &&& !(activities[target as int] is Inactive)
        },
        _ => true,
    }
}

/// No wait hangs: nobody waits for a member that does not run, no waits form a cycle, and as long
/// as somebody waits, somebody else runs.
pub open spec fn wait_state_live_spec(activities: Seq<MemberActivity>) -> bool {
    &&& activities.len() <= usize::MAX
    &&& forall|i: int|
        0 <= i < activities.len() ==> target_active_spec(activities, #[trigger] activities[i])
    &&& wait_graph_acyclic_spec(wait_edges_spec(activities))
    &&& forall|i: int|
        0 <= i < activities.len() && ((#[trigger] activities[i]) is WaitingForAnyone
            || activities[i] is WaitingFor) ==> runnable_other_than_spec(activities, i)
}

/// The edges are exactly the waits for a certain member.
pub(crate) proof fn lemma_edges_are_the_waits(activities: Seq<MemberActivity>)
    requires
        activities.len() <= usize::MAX,
    ensures
        forall|from: int, to: int| #[trigger]
            has_edge_spec(wait_edges_spec(activities), from, to) <==> {
                &&& 0 <= from < activities.len()
                &&& activities[from] matches MemberActivity::WaitingFor { target } && target == to
            },
    decreases activities.len(),
{
    let edges = wait_edges_spec(activities);
    if activities.len() == 0 {
        assert forall|from: int, to: int| !(#[trigger] has_edge_spec(edges, from, to)) by {};
    } else {
        let last = activities.len() - 1;
        let earlier_activities = activities.drop_last();
        let earlier = wait_edges_spec(earlier_activities);
        lemma_edges_are_the_waits(earlier_activities);
        assert forall|from: int, to: int| #[trigger] has_edge_spec(edges, from, to) <==> {
            &&& 0 <= from < activities.len()
            &&& activities[from] matches MemberActivity::WaitingFor { target } && target == to
        } by {
            assert(has_edge_spec(earlier, from, to) <==> {
                &&& 0 <= from < last
                &&& earlier_activities[from] matches MemberActivity::WaitingFor { target }
                    && target == to
            });
            if 0 <= from < last {
                assert(earlier_activities[from] == activities[from]);
            }
            match activities.last() {
                MemberActivity::WaitingFor { target } => {
                    let added = WaitEdge { waiter: last as usize, target };
                    if has_edge_spec(edges, from, to) && (from != last || to != target) {
                        lemma_step_without_new_edge(earlier, added, from, to);
                    }
                    if has_edge_spec(earlier, from, to) {
                        lemma_step_stays(earlier, added, from, to);
                    }
                    if from == last && to == target {
                        assert(edges[earlier.len() as int] == added);
                    }
                },
                _ => {},
            }
        };
    }
}

fn collect_wait_edges(activities: &[MemberActivity]) -> (edges: Vec<WaitEdge>)
    ensures
        edges@ == wait_edges_spec(activities@),
{
    let mut edges: Vec<WaitEdge> = Vec::new();
    let mut idx: usize = 0;
    assert(activities@.take(0) =~= Seq::<MemberActivity>::empty());
    while idx < activities.len()
        invariant
            0 <= idx <= activities@.len(),
            edges@ == wait_edges_spec(activities@.take(idx as int)),
        decreases activities.len() - idx,
    {
        proof {
            let next = activities@.take(idx + 1);
            assert(next.drop_last() =~= activities@.take(idx as int));
            assert(next.last() == activities@[idx as int]);
        }
        match activities[idx] {
            MemberActivity::WaitingFor { target } => {
                edges.push(WaitEdge { waiter: idx, target });
            },
            MemberActivity::Runnable | MemberActivity::WaitingForAnyone
            | MemberActivity::Inactive => {},
        }
        idx = idx + 1;
    }
    assert(activities@.take(activities@.len() as int) =~= activities@);
    edges
}

fn has_runnable_other_than(activities: &[MemberActivity], member: usize) -> (res: bool)
    ensures
        res == runnable_other_than_spec(activities@, member as int),
{
    let mut idx: usize = 0;
    while idx < activities.len()
        invariant
            0 <= idx <= activities@.len(),
            forall|j: int|
                0 <= j < idx && j != member ==> !((#[trigger] activities@[j]) is Runnable),
        decreases activities.len() - idx,
    {
        let runnable = match activities[idx] {
            MemberActivity::Runnable => true,
            MemberActivity::WaitingForAnyone | MemberActivity::WaitingFor { .. }
            | MemberActivity::Inactive => false,
        };
        if runnable && idx != member {
            assert(activities@[idx as int] is Runnable);
            return true;
        }
        idx = idx + 1;
    }
    false
}

/// The rule of [`check_wait_admission`].
pub open spec fn wait_allowed_spec(
    activities: Seq<MemberActivity>,
    waiter: int,
    source: WaitSource,
) -> bool {
    &&& 0 <= waiter < activities.len()
    &&& activities[waiter] is Runnable
    &&& runnable_other_than_spec(activities, waiter)
    &&& source matches WaitSource::Member(target) ==> {
        &&& target < activities.len()
        &&& !(activities[target as int] is Inactive)
        &&& !reaches_spec(wait_edges_spec(activities), target as int, waiter)
    }
}

/// Decides whether a running member may stop and wait for a message.
///
/// It may exactly if somebody can still end the wait afterwards. If no wait hung before, none hangs
/// after it, and `theorem_every_wait_can_end` shows what that means.
pub fn check_wait_admission(
    activities: &[MemberActivity],
    waiter: usize,
    source: WaitSource,
) -> (res: Result<(), MeshKernelError>)
    ensures
        wait_edges_in_range_spec(activities@) ==> (res is Ok <==> wait_allowed_spec(
            activities@,
            waiter as int,
            source,
        )),
        res is Ok && wait_state_live_spec(activities@) ==> wait_state_live_spec(
            activities@.update(waiter as int, activity_of_wait_spec(source)),
        ),
{
    if waiter >= activities.len() {
        return Err(MeshKernelError::UnknownMember);
    }
    let waiter_runs = match activities[waiter] {
        MemberActivity::Runnable => true,
        MemberActivity::WaitingForAnyone | MemberActivity::WaitingFor { .. }
        | MemberActivity::Inactive => false,
    };
    if !waiter_runs {
        return Err(MeshKernelError::WaiterNotRunnable);
    }
    if let WaitSource::Member(target) = source {
        if target >= activities.len() {
            return Err(MeshKernelError::UnknownMember);
        }
        let target_inactive = match activities[target] {
            MemberActivity::Inactive => true,
            MemberActivity::Runnable | MemberActivity::WaitingForAnyone
            | MemberActivity::WaitingFor { .. } => false,
        };
        if target_inactive {
            return Err(MeshKernelError::TargetInactive);
        }
        let edges = collect_wait_edges(activities);
        match check_wait_edge_acyclic(activities.len(), edges.as_slice(), waiter, target) {
            Ok(()) => {},
            Err(error) => {
                proof {
                    lemma_waits_in_range_give_edges_in_range(activities@);
                }
                return Err(error);
            },
        }
    }
    if !has_runnable_other_than(activities, waiter) {
        return Err(MeshKernelError::NoRunnablePeer);
    }
    proof {
        if wait_state_live_spec(activities@) {
            lemma_admitted_wait_keeps_state_live(activities@, waiter as int, source);
        }
    }
    Ok(())
}

/// Finds a member whose wait can no longer end, for example because another one stopped.
///
/// `None` means that every wait can end. The caller ends the wait that is found and asks again.
pub fn find_hanging_wait(activities: &[MemberActivity]) -> (res: Option<usize>)
    ensures
        res is None <==> wait_state_live_spec(activities@),
        res matches Some(member) ==> wait_hangs_spec(activities@, member as int),
{
    let someone_runs = has_runnable_other_than(activities, activities.len());
    let mut idx: usize = 0;
    while idx < activities.len()
        invariant
            0 <= idx <= activities@.len(),
            someone_runs == runnable_other_than_spec(activities@, activities@.len() as int),
            forall|i: int|
                0 <= i < idx ==> target_active_spec(activities@, #[trigger] activities@[i]),
            forall|i: int|
                0 <= i < idx && ((#[trigger] activities@[i]) is WaitingForAnyone
                    || activities@[i] is WaitingFor) ==> runnable_other_than_spec(activities@, i),
        decreases activities.len() - idx,
    {
        let waits = match activities[idx] {
            MemberActivity::Runnable | MemberActivity::Inactive => false,
            MemberActivity::WaitingForAnyone => true,
            MemberActivity::WaitingFor { target } => {
                let answers = target < activities.len() && match activities[target] {
                    MemberActivity::Inactive => false,
                    MemberActivity::Runnable | MemberActivity::WaitingForAnyone
                    | MemberActivity::WaitingFor { .. } => true,
                };
                if !answers {
                    assert(!target_active_spec(activities@, activities@[idx as int]));
                    proof {
                        lemma_wait_for_an_inactive_member_hangs(activities@, idx as int);
                    }
                    return Some(idx);
                }
                true
            },
        };
        if waits && !someone_runs {
            assert(!runnable_other_than_spec(activities@, idx as int));
            proof {
                assert forall|depth: nat| !(#[trigger] can_be_woken_spec(
                    activities@,
                    idx as int,
                    depth,
                )) by {
                    lemma_without_a_runner_nobody_is_woken(activities@, idx as int, depth);
                };
            }
            return Some(idx);
        }
        proof {
            if waits {
                let j = choose|j: int|
                    0 <= j < activities@.len() && j != activities@.len() && (
                    #[trigger] activities@[j]) is Runnable;
                assert(j != idx);
                assert(runnable_other_than_spec(activities@, idx as int));
            }
        }
        idx = idx + 1;
    }
    assert(wait_edges_in_range_spec(activities@)) by {
        assert forall|i: int| 0 <= i < activities@.len() implies (
        (#[trigger] activities@[i]) matches MemberActivity::WaitingFor { target } ==> target
            < activities@.len()) by {
            assert(target_active_spec(activities@, activities@[i]));
        };
    };
    find_wait_cycle(activities)
}

/// Every wait names a member that exists.
pub open spec fn wait_edges_in_range_spec(activities: Seq<MemberActivity>) -> bool {
    &&& activities.len() <= usize::MAX
    &&& forall|i: int|
        0 <= i < activities.len() ==> (
        (#[trigger] activities[i]) matches MemberActivity::WaitingFor { target } ==> target
            < activities.len())
}

proof fn lemma_waits_in_range_give_edges_in_range(activities: Seq<MemberActivity>)
    ensures
        wait_edges_in_range_spec(activities) ==> edges_in_range_spec(
            wait_edges_spec(activities),
            activities.len() as int,
        ),
{
    if wait_edges_in_range_spec(activities) {
        lemma_edges_are_the_waits(activities);
        let edges = wait_edges_spec(activities);
        assert forall|k: int| 0 <= k < edges.len() implies (#[trigger] edges[k]).waiter
            < activities.len() && edges[k].target < activities.len() by {
            assert(has_edge_spec(edges, edges[k].waiter as int, edges[k].target as int));
        };
    }
}

proof fn lemma_admitted_wait_keeps_state_live(
    activities: Seq<MemberActivity>,
    waiter: int,
    source: WaitSource,
)
    requires
        wait_state_live_spec(activities),
        wait_allowed_spec(activities, waiter, source),
    ensures
        wait_state_live_spec(activities.update(waiter, activity_of_wait_spec(source))),
{
    let after = activities.update(waiter, activity_of_wait_spec(source));
    let edges = wait_edges_spec(activities);
    let runner = choose|j: int|
        0 <= j < activities.len() && j != waiter && (#[trigger] activities[j]) is Runnable;
    assert(after[runner] is Runnable);
    assert forall|i: int| 0 <= i < after.len() implies target_active_spec(
        after,
        #[trigger] after[i],
    ) by {
        if i != waiter {
            assert(target_active_spec(activities, activities[i]));
        }
    };
    assert forall|i: int|
        0 <= i < after.len() && ((#[trigger] after[i]) is WaitingForAnyone
            || after[i] is WaitingFor) implies runnable_other_than_spec(after, i) by {
        assert(i != runner);
        assert(after[runner] is Runnable);
    };
    lemma_edges_are_the_waits(activities);
    lemma_edges_are_the_waits(after);
    match source {
        WaitSource::Anyone => {
            assert forall|from: int, to: int| #[trigger]
                has_edge_spec(wait_edges_spec(after), from, to) implies has_edge_spec(
                edges,
                from,
                to,
            ) by {
                assert(from != waiter);
            };
            lemma_fewer_edges_stay_acyclic(wait_edges_spec(after), edges);
        },
        WaitSource::Member(target) => {
            let edge = WaitEdge { waiter: waiter as usize, target };
            lemma_new_edge_keeps_acyclic(edges, edge);
            assert forall|from: int, to: int| #[trigger]
                has_edge_spec(wait_edges_spec(after), from, to) implies has_edge_spec(
                edges.push(edge),
                from,
                to,
            ) by {
                if from == waiter {
                    assert(edges.push(edge)[edges.len() as int] == edge);
                } else {
                    assert(has_edge_spec(edges, from, to));
                    lemma_step_stays(edges, edge, from, to);
                }
            };
            lemma_fewer_edges_stay_acyclic(wait_edges_spec(after), edges.push(edge));
        },
    }
}

/// Following the waits from `member` leads, in at most `depth` steps, to a member that runs or that
/// a running member can wake.
pub open spec fn can_be_woken_spec(
    activities: Seq<MemberActivity>,
    member: int,
    depth: nat,
) -> bool
    decreases depth,
{
    if member < 0 || member >= activities.len() {
        false
    } else {
        match activities[member] {
            MemberActivity::Runnable => true,
            MemberActivity::WaitingForAnyone => runnable_other_than_spec(activities, member),
            MemberActivity::WaitingFor { target } => depth > 0 && can_be_woken_spec(
                activities,
                target as int,
                (depth - 1) as nat,
            ),
            MemberActivity::Inactive => false,
        }
    }
}

/// The member waits, and following the waits leads to nobody who could wake it, however far it goes.
pub open spec fn wait_hangs_spec(activities: Seq<MemberActivity>, member: int) -> bool {
    &&& 0 <= member < activities.len()
    &&& activities[member] is WaitingForAnyone || activities[member] is WaitingFor
    &&& forall|depth: nat| !(#[trigger] can_be_woken_spec(activities, member, depth))
}

proof fn lemma_wait_for_an_inactive_member_hangs(activities: Seq<MemberActivity>, member: int)
    requires
        0 <= member < activities.len(),
        !target_active_spec(activities, activities[member]),
    ensures
        wait_hangs_spec(activities, member),
{
    assert forall|depth: nat| !(#[trigger] can_be_woken_spec(activities, member, depth)) by {
        reveal_with_fuel(can_be_woken_spec, 2);
    };
}

proof fn lemma_without_a_runner_nobody_is_woken(
    activities: Seq<MemberActivity>,
    member: int,
    depth: nat,
)
    requires
        !runnable_other_than_spec(activities, activities.len() as int),
    ensures
        !can_be_woken_spec(activities, member, depth),
    decreases depth,
{
    if 0 <= member < activities.len() && depth > 0 {
        if let MemberActivity::WaitingFor { target } = activities[member] {
            lemma_without_a_runner_nobody_is_woken(activities, target as int, (depth - 1) as nat);
        }
    }
}

proof fn lemma_wait_path_can_be_woken(activities: Seq<MemberActivity>, path: Seq<int>)
    requires
        wait_state_live_spec(activities),
        wait_path_spec(wait_edges_spec(activities), path),
        0 <= path[0] < activities.len(),
        0 <= path.last() < activities.len(),
        !(activities[path.last()] is Inactive),
        path.len() <= activities.len(),
    ensures
        can_be_woken_spec(activities, path.last(), (activities.len() - path.len()) as nat),
    decreases activities.len() - path.len(),
{
    let edges = wait_edges_spec(activities);
    let member = path.last();
    match activities[member] {
        MemberActivity::WaitingFor { target } => {
            lemma_edges_are_the_waits(activities);
            assert(target_active_spec(activities, activities[member]));
            let longer = path.push(target as int);
            assert forall|i: int| 0 <= i < longer.len() - 1 implies #[trigger] path_step_spec(
                edges,
                longer,
                i,
            ) by {
                if i < path.len() - 1 {
                    assert(path_step_spec(edges, path, i));
                    assert(longer[i] == path[i] && longer[i + 1] == path[i + 1]);
                } else {
                    assert(longer[i] == member && longer[i + 1] == target);
                    assert(has_edge_spec(edges, member, target as int));
                }
            };
            assert(wait_path_spec(edges, longer));
            assert(longer[0] == path[0]);
            assert(edges_in_range_spec(edges, activities.len() as int)) by {
                assert(wait_edges_in_range_spec(activities)) by {
                    assert forall|i: int| 0 <= i < activities.len() implies (
                    (#[trigger] activities[i]) matches MemberActivity::WaitingFor { target }
                        ==> target < activities.len()) by {
                        assert(target_active_spec(activities, activities[i]));
                    };
                };
                lemma_waits_in_range_give_edges_in_range(activities);
            };
            lemma_acyclic_path_is_short(edges, activities.len() as int, longer);
            assert(longer.last() == target);
            lemma_wait_path_can_be_woken(activities, longer);
        },
        _ => {
            assert(activities[member] is WaitingForAnyone ==> runnable_other_than_spec(
                activities,
                member,
            ));
        },
    }
}

/// While the state is live, every member that is not inactive runs, or is at the start of a finite
/// chain of waits that ends at a member somebody can wake.
pub proof fn theorem_every_wait_can_end(activities: Seq<MemberActivity>, member: int)
    requires
        wait_state_live_spec(activities),
        0 <= member < activities.len(),
        !(activities[member] is Inactive),
    ensures
        can_be_woken_spec(activities, member, (activities.len() - 1) as nat),
{
    let path = seq![member];
    assert(wait_path_spec(wait_edges_spec(activities), path));
    assert(path.last() == member);
    lemma_wait_path_can_be_woken(activities, path);
}

} // verus!
