use vstd::prelude::*;

use crate::{wait_graph::no_marks, wait_state::MemberActivity};
#[cfg(verus_only)]
use crate::{
    wait_graph::{
        has_edge_spec, lemma_edge_back_is_a_cycle, lemma_falling_ranks_mean_acyclic,
        lemma_marking_leaves_fewer, missing_spec, path_step_spec, wait_graph_acyclic_spec,
        wait_path_spec,
    },
    wait_state::{
        can_be_woken_spec, lemma_edges_are_the_waits, wait_edges_in_range_spec, wait_edges_spec,
        wait_hangs_spec,
    },
};

verus! {

/// Whoever a settled member waits for is settled too, and has a lower rank. No wait of a settled
/// member can therefore lead back to it.
spec fn settled_spec(
    activities: Seq<MemberActivity>,
    settled: Seq<bool>,
    ranks: Seq<nat>,
) -> bool {
    &&& settled.len() == activities.len()
    &&& ranks.len() == activities.len()
    &&& forall|i: int|
        0 <= i < activities.len() && (#[trigger] settled[i]) ==> (
        activities[i] matches MemberActivity::WaitingFor { target } ==> {
            &&& target < activities.len()
            &&& settled[target as int]
            &&& ranks[target as int] < ranks[i]
        })
}

/// How far [`find_wait_cycle`] is with the walk from one member. It goes from each member to the
/// one that it waits for, until it comes to a settled one.
#[expect(dead_code, reason = "only the proofs make one")]
ghost struct Walk {
    seen: Seq<bool>,
    settled: Seq<bool>,
    ranks: Seq<nat>,
    /// Each member of the walk waits for the one after it, and the last one for `next`.
    steps: Seq<usize>,
    /// Where a member is in `steps`.
    places: Seq<int>,
    next: usize,
    /// How many members of the walk are not settled. The last one is settled first.
    open: int,
}

impl Walk {
    spec fn start(self) -> usize {
        if self.steps.len() == 0 {
            self.next
        } else {
            self.steps[0]
        }
    }

    /// Whom the member at a place of the walk waits for.
    spec fn target_spec(self, place: int) -> usize {
        if place + 1 < self.steps.len() {
            self.steps[place + 1]
        } else {
            self.next
        }
    }

    spec fn step_spec(self, activities: Seq<MemberActivity>, place: int) -> bool {
        let member = self.steps[place];
        &&& member < activities.len()
        &&& self.seen[member as int]
        &&& self.settled[member as int] == (self.open <= place)
        &&& self.places[member as int] == place
        &&& activities[member as int] == MemberActivity::WaitingFor {
            target: self.target_spec(place),
        }
    }

    #[verifier::opaque]
    spec fn inv(self, activities: Seq<MemberActivity>) -> bool {
        &&& self.seen.len() == activities.len()
        &&& self.places.len() == activities.len()
        &&& settled_spec(activities, self.settled, self.ranks)
        &&& self.next < activities.len()
        &&& 0 <= self.open <= self.steps.len()
        &&& forall|place: int|
            0 <= place < self.steps.len() ==> #[trigger] self.step_spec(activities, place)
        &&& forall|i: int|
            0 <= i < activities.len() && #[trigger] self.seen[i] && !self.settled[i] ==> {
                &&& 0 <= self.places[i] < self.steps.len()
                &&& self.steps[self.places[i]] == i
            }
    }

    proof fn lemma_begin(
        activities: Seq<MemberActivity>,
        seen: Seq<bool>,
        settled: Seq<bool>,
        ranks: Seq<nat>,
        start: usize,
    ) -> (walk: Walk)
        requires
            seen.len() == activities.len(),
            settled_spec(activities, settled, ranks),
            start < activities.len(),
            forall|i: int| 0 <= i < activities.len() && #[trigger] seen[i] ==> settled[i],
        ensures
            walk.inv(activities),
            walk.seen == seen,
            walk.settled == settled,
            walk.steps == Seq::<usize>::empty(),
            walk.next == start,
            walk.open == 0,
    {
        reveal(Walk::inv);
        Walk {
            seen,
            settled,
            ranks,
            steps: Seq::empty(),
            places: Seq::new(activities.len(), |i: int| 0int),
            next: start,
            open: 0,
        }
    }

    /// Goes on to the member that `next` waits for.
    proof fn lemma_go_on(self, activities: Seq<MemberActivity>, target: usize) -> (walk: Walk)
        requires
            self.inv(activities),
            self.open == self.steps.len(),
            !self.seen[self.next as int],
            activities[self.next as int] == (MemberActivity::WaitingFor { target }),
            target < activities.len(),
            !self.settled[self.next as int],
        ensures
            walk.inv(activities),
            walk.seen == self.seen.update(self.next as int, true),
            walk.settled == self.settled,
            walk.steps == self.steps.push(self.next),
            walk.next == target,
            walk.open == walk.steps.len(),
            walk.start() == self.start(),
    {
        reveal(Walk::inv);
        let walk = Walk {
            seen: self.seen.update(self.next as int, true),
            steps: self.steps.push(self.next),
            places: self.places.update(self.next as int, self.steps.len() as int),
            next: target,
            open: self.open + 1,
            ..self
        };
        assert forall|place: int| 0 <= place < walk.steps.len() implies #[trigger] walk.step_spec(
            activities,
            place,
        ) by {
            if place < self.steps.len() {
                assert(self.step_spec(activities, place));
                assert(walk.steps[place] == self.steps[place]);
                assert(self.steps[place] != self.next);
                assert(walk.target_spec(place) == self.target_spec(place));
            }
        };
        assert forall|i: int|
            0 <= i < activities.len() && #[trigger] walk.seen[i] && !walk.settled[i] implies {
            &&& 0 <= walk.places[i] < walk.steps.len()
            &&& walk.steps[walk.places[i]] == i
        } by {
            if i != self.next {
                assert(self.seen[i]);
            }
        };
        walk
    }

    /// Settles `next`, who waits for nobody in particular.
    proof fn lemma_arrive(self, activities: Seq<MemberActivity>) -> (walk: Walk)
        requires
            self.inv(activities),
            self.open == self.steps.len(),
            !self.seen[self.next as int],
            !(activities[self.next as int] is WaitingFor),
        ensures
            walk.inv(activities),
            walk == (Walk { settled: self.settled.update(self.next as int, true), ..self }),
    {
        reveal(Walk::inv);
        let walk = Walk { settled: self.settled.update(self.next as int, true), ..self };
        assert forall|place: int| 0 <= place < walk.steps.len() implies #[trigger] walk.step_spec(
            activities,
            place,
        ) by {
            assert(self.step_spec(activities, place));
            assert(self.steps[place] != self.next);
        };
        walk
    }

    /// Settles the last member of the walk that is not settled yet. Whom it waits for is settled.
    proof fn lemma_settle(self, activities: Seq<MemberActivity>) -> (walk: Walk)
        requires
            self.inv(activities),
            self.settled[self.next as int],
            self.open > 0,
        ensures
            self.steps[self.open - 1] < activities.len(),
            walk.inv(activities),
            walk.seen == self.seen,
            walk.settled == self.settled.update(self.steps[self.open - 1] as int, true),
            walk.steps == self.steps,
            walk.next == self.next,
            walk.open == self.open - 1,
    {
        reveal(Walk::inv);
        let last = self.open - 1;
        let member = self.steps[last];
        let target = self.target_spec(last);
        assert(self.step_spec(activities, last));
        if last + 1 < self.steps.len() {
            assert(self.step_spec(activities, last + 1));
        }
        assert(self.settled[target as int]);
        let walk = Walk {
            settled: self.settled.update(member as int, true),
            ranks: self.ranks.update(member as int, self.ranks[target as int] + 1),
            open: last,
            ..self
        };
        assert forall|i: int| 0 <= i < activities.len() && #[trigger] walk.settled[i] implies (
        activities[i] matches MemberActivity::WaitingFor { target } ==> {
            &&& target < activities.len()
            &&& walk.settled[target as int]
            &&& walk.ranks[target as int] < walk.ranks[i]
        }) by {
            if i != member {
                assert(self.settled[i]);
            }
        };
        assert forall|place: int| 0 <= place < walk.steps.len() implies #[trigger] walk.step_spec(
            activities,
            place,
        ) by {
            assert(self.step_spec(activities, place));
            assert(place != last ==> self.steps[place] != member);
        };
        walk
    }

    /// With the whole walk, everybody who was ever seen is settled.
    proof fn lemma_finish(self, activities: Seq<MemberActivity>)
        requires
            self.inv(activities),
            self.settled[self.next as int],
            self.open == 0,
        ensures
            settled_spec(activities, self.settled, self.ranks),
            self.settled[self.start() as int],
            forall|i: int|
                0 <= i < activities.len() && #[trigger] self.seen[i] ==> self.settled[i],
    {
        reveal(Walk::inv);
        if self.steps.len() > 0 {
            assert(self.step_spec(activities, 0));
        }
        assert forall|i: int| 0 <= i < activities.len() && #[trigger] self.seen[i] implies
        self.settled[i] by {
            if !self.settled[i] {
                assert(self.step_spec(activities, self.places[i]));
            }
        };
    }

    /// Each member of a cycle waits for another one of it. Following the waits therefore never leads
    /// to somebody who could wake them.
    proof fn lemma_nobody_leaves_the_cycle(
        self,
        activities: Seq<MemberActivity>,
        first: int,
        place: int,
        depth: nat,
    )
        requires
            self.inv(activities),
            0 <= first <= place < self.steps.len(),
            self.steps[first] == self.next,
        ensures
            !can_be_woken_spec(activities, self.steps[place] as int, depth),
        decreases depth,
    {
        reveal(Walk::inv);
        assert(self.step_spec(activities, place));
        if depth > 0 {
            let next = if place + 1 < self.steps.len() {
                place + 1
            } else {
                first
            };
            assert(self.target_spec(place) == self.steps[next]);
            self.lemma_nobody_leaves_the_cycle(activities, first, next, (depth - 1) as nat);
        }
    }

    /// A walk that comes back to one of its members has gone around a cycle.
    proof fn lemma_came_back(self, activities: Seq<MemberActivity>)
        requires
            activities.len() <= usize::MAX,
            self.inv(activities),
            self.seen[self.next as int],
            !self.settled[self.next as int],
        ensures
            wait_hangs_spec(activities, self.next as int),
            !wait_graph_acyclic_spec(wait_edges_spec(activities)),
    {
        reveal(Walk::inv);
        let edges = wait_edges_spec(activities);
        lemma_edges_are_the_waits(activities);
        let first = self.places[self.next as int];
        assert(self.step_spec(activities, first));
        let around = Seq::new(
            (self.steps.len() - first) as nat,
            |k: int| self.steps[first + k] as int,
        );
        assert forall|k: int| 0 <= k < around.len() - 1 implies #[trigger] path_step_spec(
            edges,
            around,
            k,
        ) by {
            assert(self.step_spec(activities, first + k));
            assert(around[k + 1] == self.target_spec(first + k));
            assert(has_edge_spec(edges, around[k], around[k + 1]));
        };
        assert(wait_path_spec(edges, around));
        assert(around[0] == self.next);
        let last = self.steps.len() - 1;
        assert(self.step_spec(activities, last));
        assert(around.last() == self.steps[last]);
        assert(has_edge_spec(edges, around.last(), self.next as int));
        lemma_edge_back_is_a_cycle(edges, around.last(), self.next as int);
        assert forall|depth: nat| !(#[trigger] can_be_woken_spec(
            activities,
            self.next as int,
            depth,
        )) by {
            self.lemma_nobody_leaves_the_cycle(activities, first, first, depth);
        };
    }
}

/// Finds a member that waits for itself, directly or through others.
///
/// Nobody waits for more than one certain member, so there is only one way to go from each member.
/// Nobody is visited twice, so this takes no longer if the waits form long chains.
pub(crate) fn find_wait_cycle(activities: &[MemberActivity]) -> (res: Option<usize>)
    requires
        wait_edges_in_range_spec(activities@),
    ensures
        res is None <==> wait_graph_acyclic_spec(wait_edges_spec(activities@)),
        res matches Some(member) ==> wait_hangs_spec(activities@, member as int),
{
    let mut seen = no_marks(activities.len());
    let mut settled = no_marks(activities.len());
    let ghost mut ranks: Seq<nat> = Seq::new(activities@.len(), |i: int| 0nat);
    let mut steps: Vec<usize> = Vec::new();
    let mut start: usize = 0;
    while start < activities.len()
        invariant
            wait_edges_in_range_spec(activities@),
            0 <= start <= activities@.len(),
            seen@.len() == activities@.len(),
            settled_spec(activities@, settled@, ranks),
            forall|i: int| 0 <= i < activities@.len() && #[trigger] seen@[i] ==> settled@[i],
            forall|i: int| 0 <= i < start ==> #[trigger] settled@[i],
        decreases activities.len() - start,
    {
        steps.clear();
        let mut next = start;
        let ghost mut walk = Walk::lemma_begin(activities@, seen@, settled@, ranks, start);
        assert(steps@ =~= walk.steps);
        while !settled[next]
            invariant
                wait_edges_in_range_spec(activities@),
                seen@.len() == activities@.len(),
                settled@.len() == activities@.len(),
                next < activities@.len(),
                walk.inv(activities@),
                walk.seen == seen@,
                walk.settled == settled@,
                walk.steps == steps@,
                walk.next == next,
                walk.open == walk.steps.len(),
                walk.start() == start,
                forall|i: int| 0 <= i < start ==> #[trigger] settled@[i],
            decreases missing_spec(seen@) + missing_spec(settled@),
        {
            if seen[next] {
                proof {
                    walk.lemma_came_back(activities@);
                }
                return Some(next);
            }
            match activities[next] {
                MemberActivity::WaitingFor { target } => {
                    proof {
                        lemma_marking_leaves_fewer(seen@, next as int);
                        walk = walk.lemma_go_on(activities@, target);
                    }
                    seen.set(next, true);
                    steps.push(next);
                    next = target;
                },
                MemberActivity::Runnable | MemberActivity::WaitingForAnyone
                | MemberActivity::Inactive => {
                    proof {
                        lemma_marking_leaves_fewer(settled@, next as int);
                        walk = walk.lemma_arrive(activities@);
                    }
                    settled.set(next, true);
                },
            }
        }
        let mut open = steps.len();
        while open > 0
            invariant
                settled@.len() == activities@.len(),
                next < activities@.len(),
                settled@[next as int],
                open <= steps@.len(),
                walk.inv(activities@),
                walk.seen == seen@,
                walk.settled == settled@,
                walk.steps == steps@,
                walk.next == next,
                walk.open == open,
                forall|i: int| 0 <= i < start ==> #[trigger] settled@[i],
            decreases open,
        {
            open = open - 1;
            let member = steps[open];
            proof {
                walk = walk.lemma_settle(activities@);
            }
            settled.set(member, true);
        }
        proof {
            walk.lemma_finish(activities@);
            ranks = walk.ranks;
        }
        start = start + 1;
    }
    proof {
        let edges = wait_edges_spec(activities@);
        lemma_edges_are_the_waits(activities@);
        assert forall|from: int, to: int| #[trigger] has_edge_spec(edges, from, to) implies ranks[to]
            < ranks[from] by {
            assert(settled@[from]);
        };
        lemma_falling_ranks_mean_acyclic(edges, ranks);
    }
    None
}

} // verus!
