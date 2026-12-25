# Trusted computing base

This document lists what the verified kernel of `oms-mesh` proves, what the proofs assume, and what the code around the kernel has to do correctly. It is for anyone who changes the kernel, reviews a security boundary or needs to know which code has to be trusted.

## Toolchain

The kernel is verified on Linux with these pinned versions.

| Component | Version |
| --- | --- |
| Rust compiler (`rust-toolchain.toml`) | `rustc 1.100.1` (`20ddd0171 2026-11-25`) |
| Verus (`verus` and `cargo-verus`) | `0.2026.12.13.c2ee748` |
| `vstd` proof library | `=0.0.0-2026-12-13-1030` |
| `z3` solver | `4.16.0` (manylinux) |

## Kernel inventory

All 202 items verify with 0 errors. `scripts/verify-kernel.sh` checks them and fails if the count differs from this table. CI runs it for every change to the kernel.

| Kernel | Verified items | Covers |
| --- | ---: | --- |
| `crates/oms-mesh-kernel` | 202 | Policy, delegated credentials, revocation, waits, automatic answers, mailboxes |

## Proof rules

`scripts/verify-kernel.sh` checks these rules in the source of the kernel:

- The crate root has `#![forbid(unsafe_code)]`, and there are no `unsafe` blocks.
- There is no `assume(...)`, `admit()`, `axiom` or `assume_specification`.
- There is no `#[verifier::external]` or `#[verus_verify(external)]`, and none of the `external_*` attributes.
- There is no `cfg(not(verus_only))`.
- Verus ignores plain Rust outside `verus!`. The only functions there are the two `Default::default` of `FenceState` in `fence.rs` and `SequenceGate` in `mailbox.rs`. Both only call the verified `new`.

`cargo build` and `cargo-verus verify` see the same executable code. `#[cfg(verus_only)]` is used only on imports, on re-exports and on `impl` blocks that contain specifications. No type has a `Ghost` field.

The kernel does no I/O, reads no clock and depends on nothing but `vstd`. Times, digests and names are arguments.

## What the kernel proves

Each theorem that forbids something comes with a trace in `proof::traces`. The trace runs the same code and shows that the permitted case is still reachable.

### policy

- `authorize` allows a request if and only if the request names a capability, the matching allow rules cover all of its capabilities together, and no matching deny rule covers any of them.
- Nothing is therefore allowed without a rule. One matching deny rule is enough to refuse, whatever the other rules say and wherever it is in the list.
- Each allowed capability was requested, and is in an allow rule that matches the subject and the target.
- The reason of a refusal is the true one: `EmptyRequest`, `ExplicitDeny` or `NoMatchingAllow`.
- Proofs: `proof::theorems::{theorem_deny_by_default, theorem_deny_rule_dominates, theorem_every_granted_capability_has_a_rule}`. Trace: `verified_trace_policy`.

### pattern

- `Pattern::covers` returns `true` only if every target of the narrower pattern is also a target of the wider one. `scope_within` returns `true` only if the narrower scope admits no further target.
- Both compare the text of the patterns. They can return `false` for a scope that is in fact narrower, for example if only two patterns together cover it. They are never wrongly `true`.
- Proofs: `pattern::{lemma_covers_is_sound, lemma_scope_within_admits_no_more}`.

### chain

A credential is a grant of the control plane and the delegations that its holders added.

- `evaluate_chain` accepts it if and only if all of these hold (`chain_valid_spec`):
  - It was not issued under an older policy epoch than the live one.
  - Nobody who ever held it was revoked after it was issued.
  - It was passed on to another principal or agent key at most `max_hops` times (pure same-principal hops with `signer == delegate` and no `agent` narrow rights or record local spawn ancestry without consuming `max_hops`).
  - Each delegation is signed by the holder before it. It has no capability, no target and no later end than that holder had. Once a delegation names a task, all later ones name the same task.
  - The time lies between the start of the grant and the end of the last delegation.
- `authorize_request` allows a request if and only if the credential is valid and covers it, the policy allows it to the subject of the grant, and no deny rule covers it for anybody who ever held the credential (`request_allowed_spec`). If a delegation was made out to the key of a member, or records members of its signer as delegators, this includes the deny rules about those members, whoever acts now.
- An allow rule for a single member of the subject does not count for a credential that was passed on to another principal or bound to an agent key; pure same-principal hops on the root subject keep its per-member allow rules.
- The reason of a refused credential is a true one (`refusal_is_true_spec`). Revocations are checked first, so a revoked credential is refused as `Revoked` even if it is out of date too, and a router cuts its holder off at once.
- Whatever is allowed at the end of a chain is within the capabilities, the lifetime, the targets and the task of the grant and of every holder on the way.
- Proofs: `chain::lemma_chain_only_narrows`, `proof::theorems::{theorem_delegation_never_widens, theorem_only_the_holder_delegates, theorem_denied_participant_ends_the_request, theorem_denied_agent_ends_the_request, theorem_denied_delegator_ends_the_request}`. Traces: `verified_trace_delegation`, `verified_trace_delegator_deny`.

### fence

`FenceState` holds the policy epoch, the epoch of new credentials and one fence for each revoked principal.

- All of them only go up. Whatever a state refuses, every later state refuses too, over any number of steps.
- `raise_policy_epoch` ends all credentials that were issued before it. `revoke_forever` ends all that involve a principal, also those of the future. `revoke_issued` ends those that were issued until then. The last two change nothing for other principals.
- `adopt` replaces the state by another one if and only if the new state refuses everything that the old one refuses. Otherwise it returns `FenceRollback` and changes nothing.
- An epoch at `u64::MAX` returns `EpochExhausted` and never wraps.
- Proofs: `fence::lemma_extends_transitive`, `proof::theorems::{theorem_revocation_is_permanent, theorem_revoked_delegate_ends_the_chain}`. Trace: `verified_trace_delegation`.

### wait_graph and wait_state

- `check_wait_edge_acyclic` refuses a wait between existing members if and only if it would close a cycle, of any length.
- `check_wait_admission` admits a wait if and only if all of these hold (`wait_allowed_spec`):
  - The member that wants to wait runs, and at least one other member runs.
  - If it waits for a certain member, that one is not inactive, and does not wait for the first one, directly or through others.
- If no wait hung before, none hangs after an admitted one.
- `find_hanging_wait` returns `None` if and only if no wait hangs. If it returns a member, that member waits, and following the waits from it never leads to anybody who could wake it (`wait_hangs_spec`).
- While no wait hangs, following the waits from any member leads in finitely many steps to a member that runs, or that waits for anyone while somebody else runs.
- Proofs: `wait_graph::{lemma_new_edge_keeps_acyclic, lemma_refused_edge_would_close_a_cycle, lemma_fewer_edges_stay_acyclic}`, `wait_state::theorem_every_wait_can_end`. Traces: `verified_trace_wait_cycle`, `verified_trace_last_runner`.

### wake

- `should_trigger_wake_reply` returns `true` if and only if the recipient was idle and the message is no broadcast, no automatic answer and no note about progress.
- `automatic_reply` returns the flags of the answer in exactly that case. They mark it as an automatic answer, so it gets no automatic answer itself. A question and its automatic answer are the longest possible chain.
- Proof: `wake::theorem_automatic_replies_end`. Trace: `verified_trace_wake_reply`.

### mailbox

- `BoundedMailbox` holds at most `capacity` messages in the order in which they came. A full one refuses the next message and keeps what it has. Its numbers rise and are never used twice, also after messages were taken out.
- `SequenceGate` accepts a number only if it is higher than all that it has accepted. It compares the session first and then the number in the session. A number that it refuses once stays refused.
- `next_sequence` returns `SequenceExhausted` at `u64::MAX` and never wraps.
- Proof: `mailbox::theorem_refused_numbers_stay_refused`. Trace: `verified_trace_mailbox`.

## Bridge to the kernel

`crates/oms-mesh` translates its types into those of the kernel. These translations are not verified, so a theorem holds for the original values only if they are right. Review them like kernel code.

These mappings lose nothing: node IDs (all 256 bits), capabilities (one bit each, and unknown names are refused), times, epochs, revocations and the number of permitted delegations.

The kernel can also bind a credential to a task. The runtime never sets one, neither in a credential nor in a request, so no credential is limited to a task.

These mappings lose information:

| Mapping | What is lost | What is assumed |
| --- | --- | --- |
| Targets and member names to bytes: `kernel_text` in `policy.rs` | Upper and lower case | No two running members of a node have names that differ only in case. `BusState::register` refuses the second one. All other names are in lower case |
| Credential to `RootGrant` and `DelegationHop`: `MeshToken::kernel_form` in `token.rs` | The signatures, the issuer and the name of the node | Only `MeshToken::verify` creates a `VerifiedToken`, after it has checked the issuer and every signature. `VerifiedToken::speaks_for` decides for which members the holder may act |
| Credential to a chain while it is passed on: `MeshToken::attenuate` in `token.rs` | The present time and all revocations | This only tells the holder early that a delegation is too wide. Whoever receives the credential evaluates it with the real time and state |
| Roster to `MemberActivity`: `WaitView` in `waiting.rs` | What a member that runs is going to do | It is able to write to whoever waits, see below |
| Message to `FrameFlags`: `BusMessage::flags_for` in `channels/message.rs` | Whom a channel message names | A message is a broadcast for everybody whom it does not name, so they owe no answer |

How `WaitView` sees the members:

- A member that works runs. One that is idle, parked or has ended is inactive, although a message could start a turn of the first two. Nobody may therefore wait for an idle member without writing to it first.
- The idle `operator` is a person who can write at any time. It counts as running for those who wait for it by name, and as inactive for all others.
- A wait that a job or something else outside the mesh can end counts as running.
- The policy can hide members of other nodes. A node treats a wait for a hidden member as one for somebody who runs. The router knows all members and checks all waits every second. It ends a wait that looks hopeless at two checks in a row, because a message can be on its way.
- `WaitView::hopeless` chooses which waits end with an error: one wait of each cycle, and each wait for an inactive member. It repeats this until the kernel finds no hanging wait.

A member that runs may never write, so a proof about waits is no proof that a message comes. Each wait therefore also has a time limit, 60 seconds by default and one hour at most.

## Assumptions

The proofs cover the functions of the kernel. Everything in this section is outside Verus and has to be trusted or reviewed.

### Toolchain and verifier

These are assumed correct: `rustc 1.100.1`, LLVM code generation, Verus `0.2026.12.13.c2ee748`, `vstd` and `z3 4.16.0`.

### Cryptography

- Ed25519 signatures (`ed25519-dalek`) cannot be forged, X25519 (`x25519-dalek`) and ChaCha20-Poly1305 (`chacha20poly1305`) keep their promises, SHA-256 has no collisions, and the operating system provides good random numbers (`getrandom`).
- A `NodeId` is the SHA-256 digest of a public key, with a prefix. It is never cut off.
- `canonical.rs` turns everything that is signed or hashed into bytes. Each value starts with a text that says what it is, and each field with its length. Two different values are assumed to give different bytes.

### Connections

- `protocol/handshake.rs` is a signed Diffie-Hellman exchange. Both sides sign a digest of both identities, both random numbers and both temporary keys. The side that connects has to know the ID that it expects. An address proves nothing.
- Everything after the handshake is encrypted with one key for each direction. The number of a frame is its nonce, so a frame that was changed, repeated or left out ends the connection.
- Whoever watches the network sees which identity connects, and the size and time of the frames.
- Before the handshake is over, a client can send at most 2 KiB for each message and has 10 seconds. At most 256 clients can be in this state. Whoever can reach the port can fill these places and keep nodes out. Only a firewall or a VPN prevents that.
- After the handshake, one identity can have at most 16 connections to a server at the same time.

### Control plane

- Its key is the root of trust. Whoever has it can do everything in the mesh. The key cannot be exchanged: a new one is a new mesh.
- It writes each change to disk before anybody sees it. A restart therefore never takes back a revocation. It refuses to start if its key is there but its state is missing.
- The credential of a node holds all capabilities, for one hour by default, and can be passed on four times. What a node may do is decided by the policy, and by what is left after a delegation.
- An invitation contains the ID of the control plane and a secret of 256 bits. It works once. The control plane stores only a digest of the secret. If a node is revoked, open invitations that used its rights end with it, also those that it created with rights of another node.
- `admin-policy` on `mesh://policy` allows a node to change the rules. It can thereby give itself every other capability.
- Changes happen one after the other, and whether a request is allowed is decided when its turn comes. A request that waits behind the revocation of its node is refused.
- What a revoked node did before stays: its rules, the nodes that it registered and those that joined with its invitations. The list of nodes says whose rights let each of them in.
- A request can come from a member with a credential of its own. The policy then decides about that credential and that member. For all other members, the control plane has to believe the node which member acts.
- The control plane refuses every change after which the node of its own process is revoked, or this node or its `operator` may no longer use `admin-policy` on `mesh://policy`. An admin can therefore not lock the owner out.

### Routers

- One router at a time passes messages on. It needs `route-relay` on `mesh://relay`, unless the control plane relays itself. All nodes have to reach the same one.
- A router can read, delay and drop messages, and can say that something was refused. It cannot forge or change a message, because each node checks the signatures and the policy again. Messages are encrypted between a node and its router, and not from node to node.
- An answer to a direct message, a call or a new worker carries the credential of the node that did it and is signed by that node. The caller checks both, that the node is not revoked, and for a call that the policy lets this node expose the service.
- An error can also come from the router, without a signature. It does not prove that nothing happened, so a call or a new worker is not asked for again after one.
- The list of services comes from the router and is not signed. A router can leave services out or invent some, but an answer counts only if it comes from a node that may expose the service. The router can read a call to an invented service, like every message.
- What a router says about the members of other nodes is not signed by those nodes. It can show wrong states, and end a wait with an error. Such an error names only members and contains no text of the router. Only the names of the nodes are signed, by the control plane.
- Who created a channel is not proved either once a node announces it to a new router. This decides only who may archive the channel.
- A router can hide a change of the policy, even its own revocation. Every node therefore asks the control plane itself at least every 5 minutes.

### Nodes

- A node is trusted with everything that its members do. Nobody else can tell which of its members really acts, unless the member has a key of its own.
- A worker that another node has started acts only with the credential that came with its task, also on the node where it runs. The program that runs it decides which other tools it gets, and has to end its turns when the member ends. `MemberSpec` and `MemberRecord::spawned_by` tell it who started the worker.
- The clocks of all machines have to agree to within 30 seconds. A message older than 2 minutes is refused.
- A node that restarts forgets which messages it had. A direct message is made out to one run of a node, so an old one is refused. A channel message from the last 30 seconds before the start can be delivered a second time.

### Files

- The keys, the state and the list of messages belong to one user and are closed to all others from the moment of their creation. A data directory, a key or a list of messages that other users can access is refused at the start. This relies on `oms-platform-user`, which does not see access control lists on macOS. The local socket relies on `oms-platform-ipc`.
- A key file appears under its name only when it is complete.
- One lock file keeps a second program out of a data directory. The lock lasts until the transcript, the state of the control plane and the local socket are closed.
- Channel messages are kept in SQLite with a write-ahead log and `synchronous = FULL`. They are not encrypted on disk. Direct messages are not stored.

## What the runtime has to do

The kernel only decides. These steps make its decisions count:

1. `RelayEnvelope::open` checks the signature of the envelope, the credential in it, its age, that the signer may speak for the sender, and that the content fits the target. The signature covers the header, a digest of the credential and the content.
2. The router asks the policy before it passes an envelope on. The receiving node asks it again in `Inner::admit`, with the rules that it knows itself, before anything happens.
3. `Inner::admit` then checks that the envelope is for this node and for this run of it. Each signing key has two `SequenceGate`s, one for channels and one for everything else, because a router can hold channel events back for a node that has to renew its credential. Each gate accepts a number once. The gates of a key are dropped only when its last envelope is too old to be accepted again.
4. `BusState::check` limits what a member may do on its own node. For a member with a credential of its own, this asks the policy too.
5. `PolicyView::adopt` checks the signature of the control plane and the revision before the kernel compares the revocations.
6. `RelayReply::open` checks the credential and the signature of an answer. `PolicyView::check_answer` then checks the revocations and, for a call, the right to expose the service. The credential may have expired on the way.
7. Every new wait goes through `WaitView::admit`. The waits are checked again whenever a member of the node stops running or another node reports a change.

## What is not guaranteed

- That a message arrives. The sender learns what became of a direct message, and of a channel message on its own node. For other nodes it only learns that the router has passed the message on.
- That the mesh works while the control plane is away. Nodes can go on until their credentials expire, one hour by default. A node that starts needs the control plane.
- That a member does what a message asks, or that its answer is true. A message from another agent is text from outside, and should be treated like that.
- That a name still means the same member later. The name of a member that has ended can be used again, and rules for the name then apply to the new one.
- Secrecy about who is in a channel. Whoever writes to a channel learns which members of its own node get the message, and sees everybody who writes there. Without `discover` it learns nothing about members of other nodes otherwise.
