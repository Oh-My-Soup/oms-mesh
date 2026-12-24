//! Translates a roster into the terms of the verified wait rules.
//!
//! The bus of a node asks before one of its members waits, and a router asks for the members of all
//! nodes together. Both use the rules of `oms-mesh-kernel`, so no wait is admitted that nobody could
//! end.

use std::{
    collections::{BTreeMap, BTreeSet},
    iter::successors,
};

use oms_mesh_kernel::{
    MemberActivity, MeshKernelError, WaitSource, check_wait_admission, find_hanging_wait,
};

use crate::{
    address::MemberAddress,
    error::{MeshError, WaitCycleError},
    identity::NodeId,
    roster::{MemberRecord, MemberState, WaitTarget},
};

/// How many members of a cycle an error names. It leaves out the middle of a longer one.
const MAX_NAMED_IN_CYCLE: usize = 16;

/// Stands for the members of a long cycle that an error does not name.
pub(crate) const LEFT_OUT: &str = "…";

fn may_be_hidden(viewer: Option<NodeId>, address: &MemberAddress) -> bool {
    viewer.is_some_and(|node| node != address.node)
}

/// What every member is doing, as far as the reader of the roster can know.
#[derive(Debug)]
pub(crate) struct WaitView {
    /// The node that asks, unless the roster is complete.
    viewer: Option<NodeId>,
    addresses: Vec<MemberAddress>,
    index: BTreeMap<MemberAddress, usize>,
    activities: Vec<MemberActivity>,
    /// People who can write at any time.
    people: BTreeSet<MemberAddress>,
}

impl WaitView {
    /// The view of a router. It knows all members, so nobody else can answer.
    pub(crate) fn complete<'a>(records: impl Iterator<Item = &'a MemberRecord>) -> Self {
        Self::new(None, records)
    }

    /// The view of a node. The policy can hide members of other nodes from it, and while it has no
    /// connection it knows none of them. A wait for one of them is left to the router.
    pub(crate) fn of_node<'a>(
        node: NodeId,
        records: impl Iterator<Item = &'a MemberRecord>,
    ) -> Self {
        Self::new(Some(node), records)
    }

    fn new<'a>(viewer: Option<NodeId>, records: impl Iterator<Item = &'a MemberRecord>) -> Self {
        let mut members: BTreeMap<MemberAddress, Option<&MemberRecord>> = BTreeMap::new();
        for record in records {
            if let Some(WaitTarget::Member(target)) = &record.waiting_for {
                members.entry(target.clone()).or_insert(None);
            }
            members.insert(record.address(), Some(record));
        }
        let index: BTreeMap<_, _> = members.keys().cloned().zip(0..).collect();
        let people: BTreeSet<_> = members
            .iter()
            .filter(|(_, record)| record.is_some_and(is_free_person))
            .map(|(address, _)| address.clone())
            .collect();
        let activities = members
            .iter()
            .map(|(address, record)| match record {
                Some(record) => activity(record, &index, &people),
                None if may_be_hidden(viewer, address) => MemberActivity::Runnable,
                None => MemberActivity::Inactive,
            })
            .collect();
        Self {
            viewer,
            addresses: members.into_keys().collect(),
            index,
            activities,
            people,
        }
    }

    /// Decides whether `waiter` may start to wait.
    pub(crate) fn admit(
        mut self,
        waiter: &MemberAddress,
        target: &WaitTarget,
    ) -> Result<(), MeshError> {
        let own = *self
            .index
            .get(waiter)
            .ok_or_else(|| MeshError::not_found("member", waiter))?;
        let source = match target {
            WaitTarget::Anyone => WaitSource::Anyone,
            WaitTarget::Member(address) if self.people.contains(address) => self.outside(),
            WaitTarget::Member(address) => match self.index.get(address) {
                Some(position) => WaitSource::Member(*position),
                None if may_be_hidden(self.viewer, address) => self.outside(),
                None => return Err(MeshError::not_found("member", address)),
            },
            WaitTarget::Independent => self.outside(),
        };
        check_wait_admission(&self.activities, own, source)
            .map_err(|reason| self.explain(own, target, reason))
    }

    /// Stands for whatever ends a wait without being in the roster. Nothing says that it does not.
    fn outside(&mut self) -> WaitSource {
        let position = self.activities.len();
        self.activities.push(MemberActivity::Runnable);
        WaitSource::Member(position)
    }

    /// The members whose waits can no longer end, each with the reason.
    ///
    /// Others can wait for these members in turn. They are not listed, because an error lets its
    /// member go on, and that helps all who wait for it.
    pub(crate) fn hopeless(mut self) -> Vec<(MemberAddress, MeshError)> {
        let mut hopeless = Vec::new();
        while let Some(member) = find_hanging_wait(&self.activities) {
            let mut causes = self.causes();
            if causes.is_empty() {
                // Somebody has to go on, and then the others wait for somebody who runs.
                causes.push((member, MeshKernelError::NoRunnablePeer));
            }
            for (member, reason) in &causes {
                let target = self
                    .awaited_by(*member)
                    .and_then(|target| self.addresses.get(target))
                    .map_or(WaitTarget::Anyone, |address| {
                        WaitTarget::Member(address.clone())
                    });
                if let Some(address) = self.addresses.get(*member) {
                    hopeless.push((address.clone(), self.explain(*member, &target, *reason)));
                }
            }
            for (member, _) in causes {
                if let Some(activity) = self.activities.get_mut(member) {
                    *activity = MemberActivity::Runnable;
                }
            }
        }
        hopeless
    }

    /// Each wait for a member that does nothing, and one wait of each cycle.
    fn causes(&self) -> Vec<(usize, MeshKernelError)> {
        let mut causes = Vec::new();
        // Each walk goes from one member to the next along their waits, up to a member that was
        // visited before. This has the number of the first walk that came by.
        let mut visits = vec![None; self.activities.len()];
        for walk in 0..self.activities.len() {
            let mut member = walk;
            while let Some(target) = self.awaited_by(member) {
                match visits.get_mut(member) {
                    Some(visit @ None) => *visit = Some(walk),
                    Some(Some(visit)) if *visit == walk => {
                        causes.push((self.first_of_cycle(member), MeshKernelError::WaitCycle));
                        break;
                    }
                    _ => break,
                }
                if let None | Some(MemberActivity::Inactive) = self.activities.get(target) {
                    causes.push((member, MeshKernelError::TargetInactive));
                    break;
                }
                member = target;
            }
        }
        causes
    }

    /// The member of a cycle with the lowest address. All nodes that see the cycle choose the same
    /// one, so only one of its waits ends with an error.
    fn first_of_cycle(&self, member: usize) -> usize {
        let next = |position: &usize| {
            self.awaited_by(*position)
                .filter(|target| *target != member)
        };
        successors(Some(member), next).min().unwrap_or(member)
    }

    /// The certain member that this one waits for.
    fn awaited_by(&self, member: usize) -> Option<usize> {
        match self.activities.get(member)? {
            MemberActivity::WaitingFor { target } => Some(*target),
            _ => None,
        }
    }

    fn explain(&self, waiter: usize, target: &WaitTarget, reason: MeshKernelError) -> MeshError {
        let name = |position: usize| {
            self.addresses
                .get(position)
                .map_or_default(ToString::to_string)
        };
        match (reason, target) {
            (MeshKernelError::WaitCycle, WaitTarget::Member(address)) => {
                self.cycle(waiter, address).into()
            }
            (MeshKernelError::TargetInactive, WaitTarget::Member(address)) => {
                MeshError::NotRunning(address.to_string())
            }
            (MeshKernelError::NoRunnablePeer, _) => MeshError::NoRunnablePeer,
            (MeshKernelError::WaiterNotRunnable, _) => match self.activities.get(waiter) {
                Some(MemberActivity::Inactive) => MeshError::NotRunning(name(waiter)),
                _ => MeshError::AlreadyWaiting(name(waiter)),
            },
            (other, _) => MeshError::Credential(other),
        }
    }

    /// The members between the two ends of a cycle, in waiting order.
    fn cycle(&self, waiter: usize, target: &MemberAddress) -> WaitCycleError {
        let mut path = vec![waiter];
        let mut next = self.index.get(target).copied();
        while let Some(position) = next {
            path.push(position);
            if position == waiter || path.len() > self.activities.len() {
                break;
            }
            next = self.awaited_by(position);
        }
        let mut cycle: Vec<_> = path
            .into_iter()
            .filter_map(|position| self.addresses.get(position))
            .map(ToString::to_string)
            .collect();
        if cycle.len() > MAX_NAMED_IN_CYCLE {
            let end = cycle.split_off(cycle.len().saturating_sub(MAX_NAMED_IN_CYCLE / 2));
            cycle.truncate(MAX_NAMED_IN_CYCLE / 2);
            cycle.push(LEFT_OUT.to_owned());
            cycle.extend(end);
        }
        WaitCycleError { cycle }
    }
}

/// Whether this is a person who does not wait for anything themselves.
fn is_free_person(record: &MemberRecord) -> bool {
    record.member_id.is_operator() && record.state == MemberState::Idle
}

fn activity(
    record: &MemberRecord,
    index: &BTreeMap<MemberAddress, usize>,
    people: &BTreeSet<MemberAddress>,
) -> MemberActivity {
    match (record.state, &record.waiting_for) {
        (MemberState::Waiting, Some(WaitTarget::Anyone)) => MemberActivity::WaitingForAnyone,
        // A person who was asked can answer at any time. For everybody else they are idle, because
        // nobody should wait for a message that a person would only write by chance.
        (MemberState::Waiting, Some(WaitTarget::Member(address))) if people.contains(address) => {
            MemberActivity::Runnable
        }
        (MemberState::Waiting, Some(WaitTarget::Member(address))) => index
            .get(address)
            .map_or(MemberActivity::Inactive, |target| {
                MemberActivity::WaitingFor { target: *target }
            }),
        (MemberState::Working, _)
        | (MemberState::Waiting, Some(WaitTarget::Independent) | None) => MemberActivity::Runnable,
        (
            MemberState::Idle | MemberState::Parked | MemberState::Stopped | MemberState::Killed,
            _,
        ) => MemberActivity::Inactive,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{caps::MeshCap, identity::MeshIdentity, text::Label};

    fn address(name: &str) -> MemberAddress {
        let node = MeshIdentity::from_secret_bytes(&[1; 32]).node_id();
        MemberAddress::new(node, name.parse().unwrap())
    }

    fn member(name: &str, state: MemberState, waiting_for: Option<WaitTarget>) -> MemberRecord {
        let MemberAddress { node, member } = address(name);
        MemberRecord {
            member_id: member,
            node_id: node,
            role: Label::default(),
            model: None,
            state,
            channels: BTreeSet::new(),
            capabilities: MeshCap::NONE,
            waiting_for,
            spawned_by: None,
            updated_at_ms: 0,
        }
    }

    fn waits(name: &str, target: &str) -> MemberRecord {
        let target = Some(WaitTarget::Member(address(target)));
        member(name, MemberState::Waiting, target)
    }

    fn ended(records: &[MemberRecord]) -> Vec<(String, MeshError)> {
        let hopeless = WaitView::complete(records.iter()).hopeless();
        let named = |(address, error): (MemberAddress, _)| (address.member.to_string(), error);
        hopeless.into_iter().map(named).collect()
    }

    #[test]
    fn only_the_first_member_of_a_cycle_is_refused_and_whoever_waits_for_it_goes_on() {
        // `a` waits for a member of the cycle, but its own wait closes nothing.
        for awaited in ["b", "c", "d"] {
            let records = [
                waits("a", awaited),
                waits("b", "d"),
                waits("c", "b"),
                waits("d", "c"),
                member("runs", MemberState::Working, None),
            ];
            let ended = ended(&records);
            let [(refused, MeshError::WaitCycle(error))] = &ended[..] else {
                panic!("one refused cycle was expected, got {ended:?}");
            };
            assert_eq!(refused, "b");
            let expected = ["b", "d", "c", "b"].map(|name| address(name).to_string());
            assert_eq!(error.cycle, expected);
        }
    }

    #[test]
    fn every_cause_is_refused_at_once_and_nobody_else() {
        let records = [
            waits("a", "a"),
            waits("b", "c"),
            waits("c", "b"),
            waits("d", "gone"),
            waits("e", "d"),
            // Nobody runs, but those who are refused will.
            member("f", MemberState::Waiting, Some(WaitTarget::Anyone)),
            member("gone", MemberState::Idle, None),
        ];
        let refused: Vec<_> = ended(&records).into_iter().map(|(name, _)| name).collect();
        assert_eq!(refused, ["a", "b", "d"]);
    }

    /// Any node can take part in a cycle and make it long. The error still has to fit in a frame.
    #[test]
    fn an_error_names_only_both_ends_of_a_long_cycle() {
        let name = |number: usize| format!("m{:03}", number % 200);
        let records: Vec<_> = (0..200)
            .map(|number| waits(&name(number), &name(number + 1)))
            .collect();
        let ended = ended(&records);
        let [(refused, MeshError::WaitCycle(error))] = &ended[..] else {
            panic!("one refused cycle was expected, got {ended:?}");
        };
        assert_eq!(refused, "m000");
        assert_eq!(error.cycle.len(), MAX_NAMED_IN_CYCLE + 1);
        assert_eq!(error.cycle.first(), error.cycle.last());
        assert_eq!(error.cycle[MAX_NAMED_IN_CYCLE / 2], LEFT_OUT);
    }

    #[test]
    fn a_wait_for_somebody_who_stopped_ends_at_the_member_that_waits_for_them() {
        let records = [
            waits("a", "b"),
            waits("b", "gone"),
            member("gone", MemberState::Idle, None),
            member("runs", MemberState::Working, None),
        ];
        let ended = ended(&records);
        assert!(
            matches!(&ended[..], [(name, MeshError::NotRunning(_))] if name == "b"),
            "{ended:?}"
        );
    }

    #[test]
    fn a_wait_for_anyone_is_hopeless_only_if_nobody_runs() {
        let anyone = || member("a", MemberState::Waiting, Some(WaitTarget::Anyone));
        let alone = ended(&[anyone(), member("b", MemberState::Idle, None)]);
        assert!(matches!(&alone[..], [(_, MeshError::NoRunnablePeer)]));
        assert!(ended(&[anyone(), member("b", MemberState::Working, None)]).is_empty());
    }

    #[test]
    fn a_person_ends_only_a_wait_that_is_for_them() {
        let person = |state| member("operator", state, None);
        let working = [
            member("a", MemberState::Working, None),
            person(MemberState::Idle),
        ];
        let admit =
            |target: &WaitTarget| WaitView::complete(working.iter()).admit(&address("a"), target);
        admit(&WaitTarget::Member(address("operator"))).unwrap();
        assert!(matches!(
            admit(&WaitTarget::Anyone),
            Err(MeshError::NoRunnablePeer)
        ));

        let ended_with = |state| ended(&[waits("a", "operator"), person(state)]);
        assert!(ended_with(MemberState::Idle).is_empty());
        let ended = ended_with(MemberState::Stopped);
        assert!(
            matches!(&ended[..], [(name, MeshError::NotRunning(_))] if name == "a"),
            "{ended:?}"
        );
    }

    /// A node may not know somebody whom the policy hides from it. The router knows everybody.
    #[test]
    fn only_a_complete_roster_shows_that_an_unlisted_member_is_gone() {
        let elsewhere = MeshIdentity::from_secret_bytes(&[2; 32]).node_id();
        let hidden = WaitTarget::Member(MemberAddress::new(elsewhere, "hidden".parse().unwrap()));
        let own = address("a").node;
        let working = [member("a", MemberState::Working, None)];
        let admit = |target: &WaitTarget| {
            WaitView::of_node(own, working.iter()).admit(&address("a"), target)
        };
        admit(&hidden).unwrap();
        let unknown = WaitTarget::Member(address("unknown"));
        assert!(matches!(admit(&unknown), Err(MeshError::NotFound { .. })));

        let waiting = [member("a", MemberState::Waiting, Some(hidden.clone()))];
        assert!(WaitView::of_node(own, waiting.iter()).hopeless().is_empty());
        // One wait at a time, whatever it is for.
        for target in [hidden, WaitTarget::Independent] {
            let second = WaitView::of_node(own, waiting.iter()).admit(&address("a"), &target);
            assert!(matches!(second, Err(MeshError::AlreadyWaiting(_))));
        }
        let reasons = ended(&waiting);
        assert!(
            matches!(&reasons[..], [(_, MeshError::NotRunning(_))]),
            "{reasons:?}"
        );
    }
}
