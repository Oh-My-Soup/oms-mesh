//! Remote-worker spawn confirmation, uncertain-spawn retention, and credential narrowing/renewal
//! for [`super::Inner`].

use std::{collections::BTreeMap, sync::Arc};

use super::{
    Inner, Interest, Letter, MAX_WORKERS, Pending, PendingSpawn, SpawnConfirmation, State,
};
use crate::{
    address::{ChannelName, MemberAddress, MemberId},
    caps::MeshCap,
    channels::{MemberKey, Outgoing, OwnCredential, WorkerRights, same_name},
    error::MeshError,
    policy::{Target, TargetPattern},
    protocol::{EnvelopeBody, EnvelopeTarget},
    runtime::lock,
    token::{Attenuation, MeshToken},
};

impl Inner {
    pub(super) fn confirm_spawn(
        &self,
        state: &mut State,
        pending_spawn: PendingSpawn,
        member: &MemberId,
    ) -> Result<(), MeshError> {
        if !same_name(member, &pending_spawn.worker.member) {
            return Err(MeshError::malformed(
                "reply",
                &format!(
                    "expected spawned worker `{}`, got `{member}`",
                    pending_spawn.worker.member
                ),
            ));
        }
        let confirmed = MemberAddress::new(pending_spawn.worker.node, member.clone());
        let spawn_seq = pending_spawn.seq;
        if state.has_newer_confirmed_spawn(&confirmed, spawn_seq) {
            state.prune_ended_confirmed_spawns();
            return Ok(());
        }
        state.clear_ended_confirmed_spawn(&confirmed);
        let prior = (!state.workers.contains_key(&confirmed))
            .then(|| {
                state
                    .workers
                    .keys()
                    .find(|existing| State::same_remote_worker(existing, &confirmed))
                    .cloned()
            })
            .flatten();
        if let Some(prior) = prior {
            state.workers.remove(&prior);
        }
        match self.parent_token_changed(state, &pending_spawn) {
            None => {
                state.workers.remove(&confirmed);
                state.note_ended_confirmed_spawn(confirmed, spawn_seq);
                Ok(())
            }
            Some(rotated) => {
                let fits =
                    state.workers.contains_key(&confirmed) || state.workers.len() < MAX_WORKERS;
                if !fits {
                    state.note_ended_confirmed_spawn(confirmed, spawn_seq);
                    return Err(MeshError::LimitReached {
                        what: "workers on other nodes",
                        limit: MAX_WORKERS,
                    });
                }
                state.record_worker(
                    confirmed.clone(),
                    SpawnConfirmation::Confirmed(spawn_seq),
                    pending_spawn.rights,
                )?;
                if rotated {
                    self.renew_workers(state, |worker, _| *worker == confirmed);
                }
                Ok(())
            }
        }
    }

    /// Retains a worker's rights when its `SpawnWorker` envelope ended without a signed reply from
    /// the remote node (router error or dropped connection), so future renewals reach it if it did
    /// start and evict it once its node refuses a renewal.
    pub(super) fn record_uncertain_spawn(&self, state: &mut State, pending_spawn: PendingSpawn) {
        let worker = pending_spawn.worker.clone();
        let spawn_seq = pending_spawn.seq;
        if state.has_newer_confirmed_spawn(&worker, spawn_seq) {
            return;
        }
        let Some(rotated) = self.parent_token_changed(state, &pending_spawn) else {
            return;
        };
        let has_newer_entry = state.workers.iter().any(|(existing, tracked)| {
            State::same_remote_worker(existing, &worker) && tracked.confirmation.seq() >= spawn_seq
        });
        if has_newer_entry {
            return;
        }
        let prior = (!state.workers.contains_key(&worker))
            .then(|| {
                state
                    .workers
                    .keys()
                    .find(|existing| State::same_remote_worker(existing, &worker))
                    .cloned()
            })
            .flatten();
        if let Some(prior) = prior {
            state.workers.remove(&prior);
        }
        let fits = state.workers.contains_key(&worker) || state.workers.len() < MAX_WORKERS;
        if !fits {
            return;
        }
        if state
            .record_worker(
                worker.clone(),
                SpawnConfirmation::Uncertain(spawn_seq),
                pending_spawn.rights,
            )
            .is_ok()
            && rotated
            && state.link.is_some()
        {
            self.renew_workers(state, |candidate, _| *candidate == worker);
        }
    }

    /// Extracts any in-flight `PendingSpawn` payloads from dropped `pending` entries (e.g. on link
    /// disconnect) and retains their rights until confirmed or explicitly refused on renewal.
    pub(in crate::node) fn retain_uncertain_spawns(
        &self,
        state: &mut State,
        pending: &mut BTreeMap<u64, Pending>,
    ) {
        for entry in pending.values_mut() {
            if let Pending::Letter(letter) = entry {
                if let Some(pending_spawn) = letter.spawn.take() {
                    self.record_uncertain_spawn(state, pending_spawn);
                }
            }
        }
    }

    /// Returns `None` if a guest giver's generation has already ended, `Some(true)` if the parent
    /// credential rotated while the spawn was in flight, and `Some(false)` otherwise.
    fn parent_token_changed(&self, state: &State, pending: &PendingSpawn) -> Option<bool> {
        match &pending.rights.giver {
            None => Some(state.token != pending.parent_token),
            Some(giver) => self
                .bus
                .credential_of_key(giver)
                .map(|own| own.token != pending.parent_token),
        }
    }

    /// Checks that neither the spawner nor its local ancestors are explicitly denied `SEND_A2A` on
    /// any channel requested for a newly started remote worker. Other capabilities and later
    /// renewals are enforced per request by the kernel via the recorded delegators.
    pub(super) fn check_spawn_channels(&self, rights: &WorkerRights) -> Result<(), MeshError> {
        if !rights.caps.contains(MeshCap::SEND_A2A) || rights.channels.is_empty() {
            return Ok(());
        }
        let explicit_scope: Vec<_> = rights
            .channels
            .iter()
            .map(|channel| TargetPattern::Exact(Target::Channel(channel.clone())))
            .collect();
        lock(&self.policy).check_delegation_denied(
            self.node(),
            &rights.delegators,
            &explicit_scope,
            MeshCap::SEND_A2A,
        )
    }

    /// The part of a credential that a worker on another node gets. It is good for the channels of
    /// the worker, and as far as the credential itself is, for `#main` and the members of both
    /// nodes. Also returns the parent token narrowed from and the giver's own credential (if any).
    pub(super) fn narrow(
        &self,
        state: &State,
        worker: &MemberAddress,
        rights: &WorkerRights,
        captured: Option<&Arc<OwnCredential>>,
    ) -> Result<(MeshToken, MeshToken, Option<Arc<OwnCredential>>), MeshError> {
        let own = match (captured, &rights.giver) {
            (Some(own), _) => Some(Arc::clone(own)),
            (None, Some(giver)) => Some(
                self.bus
                    .credential_of_key(giver)
                    .ok_or_else(|| MeshError::NotRunning(giver.id.to_string()))?,
            ),
            (None, None) => None,
        };
        let (token, holder, node_signed) = match &own {
            Some(own) => match &own.identity {
                Some(identity) => (&own.token, identity, false),
                None => (&own.token, &self.identity, true),
            },
            None => (&state.token, &self.identity, true),
        };
        let main = ChannelName::main();
        let mut scope: Vec<_> = rights
            .channels
            .iter()
            .filter(|channel| **channel != main)
            .map(|channel| TargetPattern::Exact(Target::Channel(channel.clone())))
            .collect();
        // Nobody has asked for these, so a credential that does not have them is no error.
        let usual = [
            TargetPattern::Exact(Target::Channel(main)),
            TargetPattern::members_of(self.node()),
            TargetPattern::members_of(worker.node),
        ];
        for pattern in &usual {
            for common in token.scope().iter().filter_map(|own| own.common(pattern)) {
                if !scope.contains(&common) {
                    scope.push(common);
                }
            }
        }
        let attenuation = Attenuation {
            delegate: worker.node,
            agent: None,
            caps: rights.caps,
            scope,
            not_after_ms: token.not_after_ms(),
        };
        let delegated = if node_signed {
            token.attenuate_as(holder, rights.delegators.clone(), attenuation)?
        } else {
            token.attenuate(holder, attenuation)?
        };
        Ok((delegated, token.clone(), own))
    }

    /// Gives workers on other nodes new credentials. `is_affected` gets the worker, and the member
    /// generation whose own credential it has a part of, or `None` if that is the credential of
    /// this node.
    pub(in crate::node) fn renew_workers(
        &self,
        state: &mut State,
        is_affected: impl Fn(&MemberAddress, Option<&MemberKey>) -> bool,
    ) {
        for (worker, tracked) in state.workers.clone() {
            if !is_affected(&worker, tracked.rights.giver.as_ref()) {
                continue;
            }
            let (token, _, credential) = match self.narrow(state, &worker, &tracked.rights, None) {
                Ok(narrowed) => narrowed,
                // Nobody can renew the rights of a member that has ended.
                Err(MeshError::NotRunning(_)) => {
                    state.remove_worker_if_entry(&worker, tracked.id);
                    continue;
                }
                Err(error) => {
                    self.report
                        .problem("the credential of a worker was not renewed", &error);
                    continue;
                }
            };
            let outgoing = Outgoing {
                from: tracked.rights.spawner,
                from_key: tracked.rights.giver,
                credential,
                local_ancestors: tracked.rights.local_ancestors,
                to: EnvelopeTarget::Member(worker.clone()),
                body: EnvelopeBody::RenewCredential(Box::new(token)),
            };
            let letter = Letter::new(
                outgoing,
                Interest::Worker {
                    worker,
                    entry: tracked.id,
                },
            );
            if let Err((_, error)) = self.post(state, letter) {
                self.report
                    .problem("the credential of a worker was not renewed", &error);
            }
        }
    }
}
