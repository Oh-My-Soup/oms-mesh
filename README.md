# oms-mesh

One private network for [OMS](https://github.com/Oh-My-Soup/oms-next) agents, inside a process and across machines.

A swarm on one machine and a mesh of many are the same thing here. There is one list of members, one kind of message and one set of commands. `/swarm`, `/mesh` and the tool that a model calls do the same. It makes no difference whether another member is a subagent in this process or a worker on another machine.

- **Channels and direct messages.** Members talk in `#main` and other channels, or write to `agent://<node>/<name>`. `@name`, `@all` and `@#channel` wake idle members. Members that work are not interrupted.
- **Waits that can end.** A member can wait for an answer. It gets an error at once if nobody could send one, for example because the members wait for each other.
- **Nothing is trusted because of its address.** Each node has a key. Every message between nodes is signed, and each node checks it against the policy itself. Nothing is allowed without a rule.
- **Proved decisions.** The rules about permissions, delegated credentials, revocation, waits and automatic answers are in a small kernel that [Verus](https://github.com/verus-lang/verus) verifies. [TCB.md](TCB.md) says what is proved and what is not.

The design is inspired by [agentmesh](https://github.com/google/agentmesh).

## Try it

`oms-mesh one` runs everything that a mesh needs in one process. Start it on the first machine:

```console
$ oms-mesh one --listen 0.0.0.0:7946
control plane node:990a6e5e…
listening at 0.0.0.0:7946
listening at unix:/home/you/.local/share/oms-mesh/one/mesh.sock
node home node:86527142…
type `help` for all commands and `quit` to end
```

Create an invitation there. It works once, for one hour or for `--minutes`, and says what the new node may do:

```console
token invite --name laptop --caps discover,send-a2a
This invitation works once. Whoever has it can join as the new node:
omsmesh-invite1-990a6e5e…
```

Join from the second machine, and write to the person at the first one:

```console
$ export OMS_MESH_INVITE=omsmesh-invite1-990a6e5e…
$ oms-mesh node --control-plane first-machine:7946
node laptop node:c1510887…
type `help` for all commands and `quit` to end
post home/operator Hello from the laptop
sent as c151088784c5-1a2a13dbffe-2
  home/operator: queued
```

The next time, `oms-mesh node` alone finds the mesh again.

## Programs

| Program | What it does |
| --- | --- |
| `oms-mesh one` | Runs the control plane, the router and a node in one process. With `--in-memory`, it keeps nothing on disk |
| `oms-mesh control-plane` | Does the same without the router |
| `oms-mesh router` | Passes messages on between the nodes. One router works at a time, and others stand by |
| `oms-mesh node` | Joins a mesh |
| `oms-mesh keygen` | Creates a key and shows its ID, for a node that is registered before it joins |
| `oms-mesh token inspect` | Shows what a credential allows, and until when |
| `oms-mesh status` | Asks the control plane about a node and its mesh |

`oms-mesh <program> --help` shows all options.

A separate router helps if the nodes cannot reach the machine of the control plane all the time, or should not. Start the first machine with `control-plane` instead of `one`, and invite the router there:

```console
token invite --name relay --caps route-relay --scope mesh://relay
```

All nodes have to reach the address of `--listen`, or the one of `--announce` if there is one:

```bash
oms-mesh router --control-plane first-machine:7946 --listen 192.0.2.7:7947
```

## Commands

Each command works after `/swarm` and `/mesh`, in the tool with `op` as its name, and in the console of `oms-mesh`. Without a command, `/swarm` shows the status. `help` explains all parameters.

| Command | What it does |
| --- | --- |
| `status` | Shows this node, all members and all channels |
| `add <member> <task…>` | Starts a worker with a task. Its result comes back as a message. Options are `--role`, `--model`, `--channel` and `--caps` |
| `post <to> <text…>` | Sends a message to `#channel`, to a member or to `all` |
| `read [channel]` | Shows a channel, or everything new for you |
| `wait [from]` | Waits for a message to you, for 60 seconds or `--seconds` |
| `steer <member> <note…>` | Interrupts a worker with an instruction |
| `kill <member> [reason…]` | Ends a worker |
| `channel list`, `create`, `join`, `leave`, `topic`, `archive` | Manages channels |
| `peers` | Lists the other nodes |
| `expose [service]`, `discover [pattern]`, `call <service> <operation> [payload…]` | Offers, finds and calls services of nodes, such as `mcp://github` |
| `policy show`, `allow`, `deny`, `remove`, `revoke`, `bump` | Shows and changes who may do what |
| `token show`, `invite`, `withdraw`, `register`, `delegate`, `inspect` | Lets nodes in, takes back an unused invitation, and passes rights on |

`Scout` is a member of this node, and `laptop/Scout` one of another node. `add laptop/Scout …` starts a worker there.

## How messages arrive

A message asks a member something if it goes directly to the member or mentions it. `@Scout` and `@laptop/Scout` mention one member, `@all` everybody in the channel, and `@#ops` everybody in another channel.

| The member | gets a message that asks it something | gets other messages of its channels |
| --- | --- | --- |
| works | At its next step | At its next step |
| waits for this message | At once | At once, if it waits for the channel |
| is idle | In a new turn, which starts at once | In its next turn |
| is parked | Like an idle one, after its session was loaded | In its next turn |

If somebody asks an idle member directly or by name, the output of its turn goes back by itself, unless the member has answered already. Nobody answers such an automatic answer automatically, so two members cannot keep each other awake.

The members of another node can start or steer 20 turns on a node within 10 minutes. The count starts again when a person uses the node.

## Permissions

A node may do only what the policy allows. A rule names who, what and where:

```text
policy allow laptop discover,send-a2a #build
policy allow laptop spawn-worker agent://home/*
policy deny agent://laptop/Scout send-a2a #release
```

A deny rule always wins. `*` stands for everybody or everything.

| Capability | What it allows |
| --- | --- |
| `discover` | To learn that a member or service exists |
| `send-a2a` | To write to members and channels, and to read channels |
| `spawn-worker` | To start, steer and end workers |
| `invoke-tool` | To call services |
| `expose-service` | To offer services |
| `route-relay` | To work as a router, on `mesh://relay` |
| `admin-policy` | To change the policy, invite and revoke, on `mesh://policy`. Whoever has this can get every other capability |

The node that runs `oms-mesh one` may do everything. `policy revoke laptop` shuts a node out for ever, with all rights that it has passed on. With `--credentials`, the node only has to get a new credential. The control plane refuses every change after which the node of `oms-mesh one` is revoked, or after which this node or its `operator` may no longer use `admin-policy` on `mesh://policy`.

A node can pass a part of its rights on for a while. Whoever gets them can pass on only a part of that. A worker on another node has only the rights that its creator passed on to it, and cannot use those of the node where it runs.

## Use it in a program

`MeshOne` is the swarm of a process. It opens no file and no port unless it is told to. A `WorkerHost` runs the workers that `add` starts:

```rust
use std::sync::Arc;

use async_trait::async_trait;
use oms_mesh::{
    channels::{MemberEvent, MemberHandle, MemberSpec, TurnOutcome, WorkerHost},
    command::MeshCommand,
    error::MeshError,
    one::{MeshOne, MeshOneConfig},
};

/// Runs each worker as a subagent of this process.
struct Subagents;

#[async_trait]
impl WorkerHost for Subagents {
    async fn start(&self, worker: MemberHandle) -> Result<(), MeshError> {
        tokio::spawn(async move {
            while let Some(event) = worker.next_event().await {
                let input = match event {
                    MemberEvent::Wake(turn) => turn
                        .messages
                        .iter()
                        .map(|message| message.body.to_string())
                        .collect::<Vec<_>>()
                        .join("\n"),
                    MemberEvent::Steer(steer) => steer.note.to_string(),
                };
                // This is where a model works on the input.
                let output = format!("done: {input}");
                worker.finish_turn(TurnOutcome::Finished(output)).await;
            }
        });
        Ok(())
    }
}

#[tokio::main]
async fn main() -> Result<(), MeshError> {
    let mesh = MeshOne::start(MeshOneConfig {
        host: Some(Arc::new(Subagents)),
        ..MeshOneConfig::in_memory()
    })
    .await?;
    let main = mesh.bus().register(MemberSpec::main())?;
    // The input of a person starts a turn. What arrives in it waits until the agent looks.
    main.begin_turn()?;

    // What a person types after `/swarm` or `/mesh`.
    let typed = MeshCommand::parse("add Scout find the entry point")?;
    mesh.node().execute(main.id(), typed).await?;

    // What a model calls. `command::tool_schema()` describes the arguments.
    let called = MeshCommand::from_tool(&serde_json::json!({ "op": "wait", "from": "Scout" }))?;
    let answer = mesh.node().execute(main.id(), called).await?;
    assert!(answer.text.contains("done: find the entry point"));

    main.finish_turn(TurnOutcome::Finished("It is in main.rs.".into())).await;
    Ok(())
}
```

- With `listen` in the settings, other machines can join the same swarm. Nothing else changes.
- `JoinedMesh` takes part in a mesh whose control plane runs elsewhere. It has the same `node()` and `bus()`.
- `ChannelBus::subscribe` reports messages and changes of members and channels for a user interface.
- The text of a `CommandOutput` can come from other members. Clean it with `sanitize_terminal_text` from `oms-sdk` before it goes to a terminal.

Whoever runs the turns of a member has to do this:

- Call `take_unread` at each step of a turn, so that the member sees new messages.
- Call `finish_turn` after each turn, also after one that failed.
- Call `begin_turn` before a turn that no event started, for example for the input of a person.
- Stop the turn when `killed` resolves.
- Decide which tools a worker of another node gets. `MemberRecord::spawned_by` says who started it.
- Ask the user before a model uses `policy`, `token`, `expose` or `call`. The tool offers a model all commands, and the crate checks only the capabilities of the member and the policy.
- Keep the output of `token invite` away from models. Whoever has the invitation can join the mesh.

## Files

Without `--data-dir`, a program keeps its files in `oms-mesh/one`, `oms-mesh/node` or `oms-mesh/router` below the data directory of the user, which is `~/.local/share` on Linux. Only one program can use a directory at a time. A program refuses to start if other users can access the directory, a key or the messages, and names the command that closes them.

| File | Content |
| --- | --- |
| `node.key` | The key of the node |
| `control-plane.key` | The key of the control plane. Whoever has it controls the mesh |
| `control-plane.json` | Nodes, invitations and policy. With an old copy of it, revoked nodes could come back |
| `mesh.json` | Where the control plane is |
| `session.json` | The number of the last run |
| `transcript.db` | The messages of all channels. Direct messages are not stored |

## Limits

| What | Limit |
| --- | --- |
| Nodes in the lifetime of a mesh | 1,024 |
| Members of one node | 256 |
| Channels | 512 |
| Channels of one member | 32 |
| Services of one node | 128 |
| Rules in the policy | 1,024 |
| Unread messages of one member | 256 |
| Stored messages of one channel | 20,000 |
| Length of a message | 64 KiB |
| Channel messages in memory | 64 MiB |
| Time until an invitation ends | 24 hours |
| Difference between the clocks of two machines | 30 seconds |

- One router works at a time. Several routers do not share the work.
- Messages are encrypted between a node and the router, and the router can read them.
- The mesh needs its control plane. Without it, no node can join or start. With a separate router, the others go on until their credentials expire, after one hour at the latest.
- The key of the control plane cannot be exchanged.
- Tested on Linux x64 only.

[TCB.md](TCB.md) has more about what a router, a node and somebody on the network can and cannot do.

## Run the proofs

This needs [Verus](https://github.com/verus-lang/verus/releases) `0.2026.12.13.c2ee748`, which contains Z3 `4.16.0`:

```bash
VERUS_BIN_DIR=/path/to/verus-x86-linux ./scripts/verify-kernel.sh
```

The script also runs the tests of the kernel. It fails if the number of proofs differs from the one in [TCB.md](TCB.md), or if the kernel has a function that Verus does not see and that is not listed there.

## Development

Requires Rust 1.100.1. Clone `oms-contracts` and `oms-platform` next to this repo.

```bash
cargo test
```

- `crates/oms-mesh-kernel` has the verified decisions, without I/O.
- `crates/oms-mesh` has the control plane, the router, the node with its channels, the commands and the program `oms-mesh`.

## License

[MIT](LICENSE)
