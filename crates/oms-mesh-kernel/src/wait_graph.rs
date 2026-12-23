use vstd::prelude::*;
#[cfg(verus_only)]
use vstd::set_lib::{lemma_int_range, lemma_len_subset, set_int_range};

use crate::error::MeshKernelError;

verus! {

/// `waiter` waits for a message from `target`. Both are indexes of members.
#[derive(Debug, Clone, Copy)]
pub struct WaitEdge {
    pub waiter: usize,
    pub target: usize,
}

pub open spec fn has_edge_spec(edges: Seq<WaitEdge>, from: int, to: int) -> bool {
    exists|k: int|
        0 <= k < edges.len() && (#[trigger] edges[k]).waiter == from && edges[k].target == to
}

pub open spec fn path_step_spec(edges: Seq<WaitEdge>, path: Seq<int>, i: int) -> bool {
    has_edge_spec(edges, path[i], path[i + 1])
}

/// Each member of the path waits for the next one. One member alone is a path too.
pub open spec fn wait_path_spec(edges: Seq<WaitEdge>, path: Seq<int>) -> bool {
    &&& path.len() >= 1
    &&& forall|i: int| 0 <= i < path.len() - 1 ==> #[trigger] path_step_spec(edges, path, i)
}

/// `from` waits for `to`, directly or through others, or is the same member.
pub open spec fn reaches_spec(edges: Seq<WaitEdge>, from: int, to: int) -> bool {
    exists|path: Seq<int>| #[trigger]
        wait_path_spec(edges, path) && path[0] == from && path.last() == to
}

/// Nobody waits for themselves, directly or through any number of others.
pub open spec fn wait_graph_acyclic_spec(edges: Seq<WaitEdge>) -> bool {
    forall|path: Seq<int>| #[trigger]
        wait_path_spec(edges, path) && path.len() >= 2 ==> path[0] != path.last()
}

pub open spec fn edges_in_range_spec(edges: Seq<WaitEdge>, num_members: int) -> bool {
    forall|k: int|
        0 <= k < edges.len() ==> (#[trigger] edges[k]).waiter < num_members && edges[k].target
            < num_members
}

// ---------------------------------------------------------------------------
// Paths
// ---------------------------------------------------------------------------

/// A step that is not the new edge was there before.
pub(crate) proof fn lemma_step_without_new_edge(
    edges: Seq<WaitEdge>,
    edge: WaitEdge,
    from: int,
    to: int,
)
    requires
        has_edge_spec(edges.push(edge), from, to),
        from != edge.waiter || to != edge.target,
    ensures
        has_edge_spec(edges, from, to),
{
    let extended = edges.push(edge);
    let k = choose|k: int|
        0 <= k < extended.len() && (#[trigger] extended[k]).waiter == from && extended[k].target
            == to;
    assert(k < edges.len());
    assert(edges[k] == extended[k]);
}

pub(crate) proof fn lemma_step_stays(edges: Seq<WaitEdge>, edge: WaitEdge, from: int, to: int)
    requires
        has_edge_spec(edges, from, to),
    ensures
        has_edge_spec(edges.push(edge), from, to),
{
    let k = choose|k: int|
        0 <= k < edges.len() && (#[trigger] edges[k]).waiter == from && edges[k].target == to;
    assert(edges.push(edge)[k] == edges[k]);
}

/// The way to the new waiter does not need the new edge, because that edge starts there.
proof fn lemma_path_to_waiter_needs_no_new_edge(
    edges: Seq<WaitEdge>,
    edge: WaitEdge,
    path: Seq<int>,
)
    requires
        wait_path_spec(edges.push(edge), path),
        path.last() == edge.waiter,
    ensures
        reaches_spec(edges, path[0], edge.waiter as int),
    decreases path.len(),
{
    let extended = edges.push(edge);
    if exists|m: int| 0 <= m < path.len() - 1 && #[trigger] path[m] == edge.waiter {
        let m = choose|m: int| 0 <= m < path.len() - 1 && #[trigger] path[m] == edge.waiter;
        let shorter = path.subrange(0, m + 1);
        assert forall|i: int| 0 <= i < shorter.len() - 1 implies #[trigger] path_step_spec(
            extended,
            shorter,
            i,
        ) by {
            assert(path_step_spec(extended, path, i));
            assert(shorter[i] == path[i] && shorter[i + 1] == path[i + 1]);
        };
        assert(shorter.last() == path[m]);
        assert(shorter[0] == path[0]);
        lemma_path_to_waiter_needs_no_new_edge(edges, edge, shorter);
    } else {
        assert forall|i: int| 0 <= i < path.len() - 1 implies #[trigger] path_step_spec(
            edges,
            path,
            i,
        ) by {
            assert(path_step_spec(extended, path, i));
            assert(path[i] != edge.waiter);
            lemma_step_without_new_edge(edges, edge, path[i], path[i + 1]);
        };
        assert(wait_path_spec(edges, path));
    }
}

/// If the target does not reach the waiter, the new edge closes no cycle of any length.
pub proof fn lemma_new_edge_keeps_acyclic(edges: Seq<WaitEdge>, edge: WaitEdge)
    requires
        wait_graph_acyclic_spec(edges),
        !reaches_spec(edges, edge.target as int, edge.waiter as int),
    ensures
        wait_graph_acyclic_spec(edges.push(edge)),
{
    let extended = edges.push(edge);
    assert forall|path: Seq<int>| #[trigger]
        wait_path_spec(extended, path) && path.len() >= 2 implies path[0] != path.last() by {
        if path[0] == path.last() {
            if exists|i: int|
                0 <= i < path.len() - 1 && #[trigger] path[i] == edge.waiter && path[i + 1]
                    == edge.target {
                // The cycle uses the new edge. Walk it from the target of that edge instead.
                let i = choose|i: int|
                    0 <= i < path.len() - 1 && #[trigger] path[i] == edge.waiter && path[i + 1]
                        == edge.target;
                let head = path.subrange(i + 1, path.len() as int);
                let tail = path.subrange(1, i + 1);
                let turned = head + tail;
                assert forall|j: int| 0 <= j < turned.len() - 1 implies #[trigger] path_step_spec(
                    extended,
                    turned,
                    j,
                ) by {
                    if j < head.len() - 1 {
                        assert(path_step_spec(extended, path, i + 1 + j));
                        assert(turned[j] == path[i + 1 + j]);
                        assert(turned[j + 1] == path[i + 2 + j]);
                    } else if j == head.len() - 1 {
                        assert(path_step_spec(extended, path, 0));
                        assert(turned[j] == path.last());
                        assert(turned[j + 1] == path[1]);
                    } else {
                        let back = j - head.len() + 1;
                        assert(path_step_spec(extended, path, back));
                        assert(turned[j] == path[back]);
                        assert(turned[j + 1] == path[back + 1]);
                    }
                };
                assert(turned[0] == edge.target);
                if i == 0 {
                    assert(turned.last() == path.last());
                } else {
                    assert(turned.last() == path[i]);
                }
                lemma_path_to_waiter_needs_no_new_edge(edges, edge, turned);
                assert(false);
            } else {
                assert forall|i: int| 0 <= i < path.len() - 1 implies #[trigger] path_step_spec(
                    edges,
                    path,
                    i,
                ) by {
                    assert(path_step_spec(extended, path, i));
                    assert(path[i] != edge.waiter || path[i + 1] != edge.target);
                    lemma_step_without_new_edge(edges, edge, path[i], path[i + 1]);
                };
                assert(wait_path_spec(edges, path));
                assert(false);
            }
        }
    };
}

/// An edge whose target leads back to its waiter is part of a cycle.
pub(crate) proof fn lemma_edge_back_is_a_cycle(edges: Seq<WaitEdge>, from: int, to: int)
    requires
        has_edge_spec(edges, from, to),
        reaches_spec(edges, to, from),
    ensures
        !wait_graph_acyclic_spec(edges),
{
    let path = choose|path: Seq<int>| #[trigger]
        wait_path_spec(edges, path) && path[0] == to && path.last() == from;
    let cycle = seq![from] + path;
    assert forall|i: int| 0 <= i < cycle.len() - 1 implies #[trigger] path_step_spec(
        edges,
        cycle,
        i,
    ) by {
        if i == 0 {
            assert(cycle[0] == from && cycle[1] == to);
        } else {
            assert(path_step_spec(edges, path, i - 1));
            assert(cycle[i] == path[i - 1] && cycle[i + 1] == path[i]);
        }
    };
    assert(wait_path_spec(edges, cycle));
    assert(cycle[0] == cycle.last());
}

/// If everybody has a lower rank than whoever waits for them, no path comes back to its start.
pub(crate) proof fn lemma_falling_ranks_mean_acyclic(edges: Seq<WaitEdge>, ranks: Seq<nat>)
    requires
        forall|from: int, to: int| #[trigger]
            has_edge_spec(edges, from, to) ==> ranks[to] < ranks[from],
    ensures
        wait_graph_acyclic_spec(edges),
{
    assert forall|path: Seq<int>| #[trigger]
        wait_path_spec(edges, path) && path.len() >= 2 implies path[0] != path.last() by {
        lemma_ranks_fall_along(edges, ranks, path, path.len() - 1);
    };
}

proof fn lemma_ranks_fall_along(
    edges: Seq<WaitEdge>,
    ranks: Seq<nat>,
    path: Seq<int>,
    index: int,
)
    requires
        forall|from: int, to: int| #[trigger]
            has_edge_spec(edges, from, to) ==> ranks[to] < ranks[from],
        wait_path_spec(edges, path),
        1 <= index < path.len(),
    ensures
        ranks[path[index]] < ranks[path[0]],
    decreases index,
{
    assert(path_step_spec(edges, path, index - 1));
    if index > 1 {
        lemma_ranks_fall_along(edges, ranks, path, index - 1);
    }
}

/// If the target reaches the waiter, the new edge closes a cycle. The refusal is never too strict.
pub proof fn lemma_refused_edge_would_close_a_cycle(edges: Seq<WaitEdge>, edge: WaitEdge)
    requires
        reaches_spec(edges, edge.target as int, edge.waiter as int),
    ensures
        !wait_graph_acyclic_spec(edges.push(edge)),
{
    let extended = edges.push(edge);
    let path = choose|path: Seq<int>| #[trigger]
        wait_path_spec(edges, path) && path[0] == edge.target && path.last() == edge.waiter;
    assert forall|i: int| 0 <= i < path.len() - 1 implies #[trigger] path_step_spec(
        extended,
        path,
        i,
    ) by {
        assert(path_step_spec(edges, path, i));
        lemma_step_stays(edges, edge, path[i], path[i + 1]);
    };
    assert(wait_path_spec(extended, path));
    assert(extended[edges.len() as int] == edge);
    assert(has_edge_spec(extended, edge.waiter as int, edge.target as int));
    lemma_edge_back_is_a_cycle(extended, edge.waiter as int, edge.target as int);
}

/// A graph whose steps all exist in an acyclic graph is acyclic. Ending a wait is such a change.
pub proof fn lemma_fewer_edges_stay_acyclic(fewer: Seq<WaitEdge>, edges: Seq<WaitEdge>)
    requires
        wait_graph_acyclic_spec(edges),
        forall|from: int, to: int| #[trigger]
            has_edge_spec(fewer, from, to) ==> has_edge_spec(edges, from, to),
    ensures
        wait_graph_acyclic_spec(fewer),
{
    assert forall|path: Seq<int>| #[trigger]
        wait_path_spec(fewer, path) && path.len() >= 2 implies path[0] != path.last() by {
        assert forall|i: int| 0 <= i < path.len() - 1 implies #[trigger] path_step_spec(
            edges,
            path,
            i,
        ) by {
            assert(path_step_spec(fewer, path, i));
        };
        assert(wait_path_spec(edges, path));
    };
}

proof fn lemma_path_stays_in_range(
    edges: Seq<WaitEdge>,
    num_members: int,
    path: Seq<int>,
    index: int,
)
    requires
        edges_in_range_spec(edges, num_members),
        wait_path_spec(edges, path),
        0 <= path[0] < num_members,
        0 <= index < path.len(),
    ensures
        0 <= path[index] < num_members,
{
    if index > 0 {
        assert(path_step_spec(edges, path, index - 1));
        let k = choose|k: int|
            0 <= k < edges.len() && (#[trigger] edges[k]).waiter == path[index - 1]
                && edges[k].target == path[index];
        assert(edges[k].target < num_members);
    }
}

/// A path in an acyclic graph visits no member twice, so it is at most as long as there are
/// members.
pub(crate) proof fn lemma_acyclic_path_is_short(
    edges: Seq<WaitEdge>,
    num_members: int,
    path: Seq<int>,
)
    requires
        wait_graph_acyclic_spec(edges),
        edges_in_range_spec(edges, num_members),
        wait_path_spec(edges, path),
        0 <= path[0] < num_members,
    ensures
        path.len() <= num_members,
{
    assert forall|i: int, j: int|
        0 <= i < path.len() && 0 <= j < path.len() && i != j implies path[i] != path[j] by {
        let (low, high) = if i < j {
            (i, j)
        } else {
            (j, i)
        };
        let part = path.subrange(low, high + 1);
        assert forall|k: int| 0 <= k < part.len() - 1 implies #[trigger] path_step_spec(
            edges,
            part,
            k,
        ) by {
            assert(path_step_spec(edges, path, low + k));
            assert(part[k] == path[low + k] && part[k + 1] == path[low + k + 1]);
        };
        assert(wait_path_spec(edges, part));
        assert(part[0] == path[low] && part.last() == path[high]);
    };
    assert(path.no_duplicates());
    path.unique_seq_to_set();
    lemma_int_range(0, num_members);
    assert forall|member: int| #[trigger] path.to_set().contains(member) implies set_int_range(
        0,
        num_members,
    ).contains(member) by {
        let index = choose|index: int| 0 <= index < path.len() && path[index] == member;
        lemma_path_stays_in_range(edges, num_members, path, index);
    };
    assert(path.to_set().subset_of(set_int_range(0, num_members)));
    lemma_len_subset(path.to_set(), set_int_range(0, num_members));
}

// ---------------------------------------------------------------------------
// Marks, one for each member
// ---------------------------------------------------------------------------

pub(crate) fn no_marks(num_members: usize) -> (marks: Vec<bool>)
    ensures
        marks@.len() == num_members,
        forall|member: int| 0 <= member < num_members ==> !(#[trigger] marks@[member]),
{
    let mut marks: Vec<bool> = Vec::new();
    while marks.len() < num_members
        invariant
            marks@.len() <= num_members,
            forall|member: int| 0 <= member < marks@.len() ==> !(#[trigger] marks@[member]),
        decreases num_members - marks.len(),
    {
        marks.push(false);
    }
    marks
}

/// How many entries are still `false`.
pub(crate) open spec fn missing_spec(marks: Seq<bool>) -> nat
    decreases marks.len(),
{
    if marks.len() == 0 {
        0
    } else {
        missing_spec(marks.drop_last()) + if marks.last() {
            0nat
        } else {
            1nat
        }
    }
}

pub(crate) proof fn lemma_marking_leaves_fewer(marks: Seq<bool>, index: int)
    requires
        0 <= index < marks.len(),
        !marks[index],
    ensures
        missing_spec(marks.update(index, true)) < missing_spec(marks),
    decreases marks.len(),
{
    let marked = marks.update(index, true);
    if index == marks.len() - 1 {
        assert(marked.drop_last() =~= marks.drop_last());
    } else {
        assert(marked.drop_last() =~= marks.drop_last().update(index, true));
        lemma_marking_leaves_fewer(marks.drop_last(), index);
    }
}

// ---------------------------------------------------------------------------
// Reachability
// ---------------------------------------------------------------------------

/// Nobody in the set waits for somebody outside.
spec fn closed_spec(edges: Seq<WaitEdge>, reached: Seq<bool>) -> bool {
    forall|k: int|
        0 <= k < edges.len() ==> reached[(#[trigger] edges[k]).waiter as int]
            ==> reached[edges[k].target as int]
}

proof fn lemma_closed_set_holds_path(
    edges: Seq<WaitEdge>,
    reached: Seq<bool>,
    path: Seq<int>,
    index: int,
)
    requires
        edges_in_range_spec(edges, reached.len() as int),
        closed_spec(edges, reached),
        wait_path_spec(edges, path),
        0 <= path[0] < reached.len(),
        reached[path[0]],
        0 <= index < path.len(),
    ensures
        0 <= path[index] < reached.len(),
        reached[path[index]],
    decreases index,
{
    if index > 0 {
        lemma_closed_set_holds_path(edges, reached, path, index - 1);
        assert(path_step_spec(edges, path, index - 1));
        let k = choose|k: int|
            0 <= k < edges.len() && (#[trigger] edges[k]).waiter == path[index - 1]
                && edges[k].target == path[index];
        assert(reached[edges[k].waiter as int]);
    }
}

proof fn lemma_reaches_one_further(edges: Seq<WaitEdge>, start: int, k: int)
    requires
        0 <= k < edges.len(),
        reaches_spec(edges, start, edges[k].waiter as int),
    ensures
        reaches_spec(edges, start, edges[k].target as int),
{
    let path = choose|path: Seq<int>| #[trigger]
        wait_path_spec(edges, path) && path[0] == start && path.last() == edges[k].waiter;
    let longer = path.push(edges[k].target as int);
    assert forall|i: int| 0 <= i < longer.len() - 1 implies #[trigger] path_step_spec(
        edges,
        longer,
        i,
    ) by {
        if i < path.len() - 1 {
            assert(path_step_spec(edges, path, i));
            assert(longer[i] == path[i] && longer[i + 1] == path[i + 1]);
        } else {
            assert(longer[i] == path.last());
            assert(longer[i + 1] == edges[k].target);
        }
    };
    assert(wait_path_spec(edges, longer));
    assert(longer[0] == start && longer.last() == edges[k].target);
}

/// Marks everybody whom `start` waits for, directly or through others, and `start` itself.
fn collect_reachable(
    num_members: usize,
    edges: &[WaitEdge],
    start: usize,
) -> (reached: Vec<bool>)
    requires
        start < num_members,
        edges_in_range_spec(edges@, num_members as int),
    ensures
        reached@.len() == num_members,
        forall|member: int|
            0 <= member < num_members ==> (#[trigger] reached@[member]) == reaches_spec(
                edges@,
                start as int,
                member,
            ),
{
    let mut reached = no_marks(num_members);
    reached.set(start, true);
    proof {
        let alone = seq![start as int];
        assert(wait_path_spec(edges@, alone));
        assert(alone[0] == start && alone.last() == start);
        assert(reaches_spec(edges@, start as int, start as int));
    }
    let mut changed = true;
    while changed
        invariant
            start < num_members,
            edges_in_range_spec(edges@, num_members as int),
            reached@.len() == num_members,
            reached@[start as int],
            forall|member: int|
                0 <= member < num_members && #[trigger] reached@[member] ==> reaches_spec(
                    edges@,
                    start as int,
                    member,
                ),
            !changed ==> closed_spec(edges@, reached@),
        decreases
                missing_spec(reached@),
                if changed {
                    1int
                } else {
                    0int
                },
    {
        let ghost before = reached@;
        changed = false;
        let mut idx: usize = 0;
        while idx < edges.len()
            invariant
                start < num_members,
                edges_in_range_spec(edges@, num_members as int),
                reached@.len() == num_members,
                0 <= idx <= edges@.len(),
                reached@[start as int],
                forall|member: int|
                    0 <= member < num_members && #[trigger] reached@[member] ==> reaches_spec(
                        edges@,
                        start as int,
                        member,
                    ),
                changed ==> missing_spec(reached@) < missing_spec(before),
                !changed ==> reached@ == before,
                !changed ==> forall|k: int|
                    0 <= k < idx ==> reached@[(#[trigger] edges@[k]).waiter as int]
                        ==> reached@[edges@[k].target as int],
            decreases edges.len() - idx,
        {
            let edge = edges[idx];
            assert(edges@[idx as int].waiter < num_members && edges@[idx as int].target
                < num_members);
            if reached[edge.waiter] && !reached[edge.target] {
                proof {
                    lemma_marking_leaves_fewer(reached@, edge.target as int);
                    lemma_reaches_one_further(edges@, start as int, idx as int);
                }
                reached.set(edge.target, true);
                changed = true;
            }
            idx = idx + 1;
        }
    }
    proof {
        assert forall|member: int| 0 <= member < num_members && reaches_spec(
            edges@,
            start as int,
            member,
        ) implies #[trigger] reached@[member] by {
            let path = choose|path: Seq<int>| #[trigger]
                wait_path_spec(edges@, path) && path[0] == start && path.last() == member;
            lemma_closed_set_holds_path(edges@, reached@, path, path.len() - 1);
        };
    }
    reached
}

fn edges_in_range(num_members: usize, edges: &[WaitEdge]) -> (res: bool)
    ensures
        res == edges_in_range_spec(edges@, num_members as int),
{
    let mut idx: usize = 0;
    while idx < edges.len()
        invariant
            0 <= idx <= edges@.len(),
            forall|k: int|
                0 <= k < idx ==> (#[trigger] edges@[k]).waiter < num_members && edges@[k].target
                    < num_members,
        decreases edges.len() - idx,
    {
        let edge = edges[idx];
        if edge.waiter >= num_members || edge.target >= num_members {
            assert(!(edges@[idx as int].waiter < num_members && edges@[idx as int].target
                < num_members));
            return false;
        }
        idx = idx + 1;
    }
    true
}

/// Decides whether `waiter` may wait for `target`.
///
/// It may exactly if `target` does not wait for `waiter` itself, directly or through others. The
/// graph therefore never gets a cycle, and no wait is refused that would not have closed one.
pub fn check_wait_edge_acyclic(
    num_members: usize,
    edges: &[WaitEdge],
    waiter: usize,
    target: usize,
) -> (res: Result<(), MeshKernelError>)
    ensures
        ({
            let valid = waiter < num_members && target < num_members && edges_in_range_spec(
                edges@,
                num_members as int,
            );
            let closes_cycle = reaches_spec(edges@, target as int, waiter as int);
            let edge = WaitEdge { waiter, target };
            &&& !valid ==> res == Err::<(), MeshKernelError>(MeshKernelError::UnknownMember)
            &&& valid && closes_cycle ==> res == Err::<(), MeshKernelError>(
                MeshKernelError::WaitCycle,
            )
            &&& valid && !closes_cycle ==> res == Ok::<(), MeshKernelError>(())
            &&& res is Ok && wait_graph_acyclic_spec(edges@) ==> wait_graph_acyclic_spec(
                edges@.push(edge),
            )
            &&& valid && res is Err ==> !wait_graph_acyclic_spec(edges@.push(edge))
        }),
{
    if waiter >= num_members || target >= num_members || !edges_in_range(num_members, edges) {
        return Err(MeshKernelError::UnknownMember);
    }
    let ghost edge = WaitEdge { waiter, target };
    let reached = collect_reachable(num_members, edges, target);
    if reached[waiter] {
        proof {
            lemma_refused_edge_would_close_a_cycle(edges@, edge);
        }
        Err(MeshKernelError::WaitCycle)
    } else {
        proof {
            assert(!reached@[waiter as int]);
            if wait_graph_acyclic_spec(edges@) {
                lemma_new_edge_keeps_acyclic(edges@, edge);
            }
        }
        Ok(())
    }
}

} // verus!
