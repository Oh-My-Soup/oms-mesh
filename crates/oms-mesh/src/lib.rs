//! One network for OMS agents, inside a process and across machines.
//!
//! A swarm within a process and a mesh of machines are the same thing here. Every agent is a
//! *member* with an address like `agent://<node>/<name>`. Members talk in channels such as `#main`,
//! write to each other directly, start workers and wait for answers. It makes no difference for the
//! commands and for the types whether the other member runs in this process or somewhere else.
//!
//! # Where to begin
//!
//! - [`one::MeshOne`] is a whole mesh in this process. This is the swarm of one machine, and with an
//!   address other nodes can join it.
//! - [`joined::JoinedMesh`] takes part in a mesh whose control plane runs somewhere else.
//!
//! Both have a [`node::MeshNode`], which carries out the commands of `/swarm` and `/mesh`, and a
//! [`channels::ChannelBus`] with the members, channels and mailboxes of the process:
//!
//! ```
//! use oms_mesh::{
//!     channels::MemberSpec,
//!     command::MeshCommand,
//!     one::{MeshOne, MeshOneConfig},
//! };
//!
//! # #[tokio::main(flavor = "current_thread")]
//! # async fn main() -> Result<(), oms_mesh::error::MeshError> {
//! let mesh = MeshOne::start(MeshOneConfig::in_memory()).await?;
//! let main = mesh.bus().register(MemberSpec::main())?;
//! let command = MeshCommand::parse("channel create #build how it compiles")?;
//! let created = mesh.node().execute(main.id(), command).await?;
//! assert_eq!(created.text, "#build is open");
//! # Ok(())
//! # }
//! ```
//!
//! # Whom to trust
//!
//! Nothing is allowed because of where it comes from. The [`control_plane`] signs a
//! [credential](token) for every node and the [policy] for all of them. Every envelope between nodes
//! carries the credential of its sender and a signature. Each node checks both itself before it
//! acts, so a [`router`] can lose messages, but not make them up. The decisions about credentials,
//! rules, revocations, waits and automatic answers are made by `oms-mesh-kernel`, which is verified
//! with Verus. `TCB.md` says what this proves and what it does not.
#![forbid(unsafe_code)]
#![warn(clippy::arithmetic_side_effects)]

pub mod access;
pub mod address;
mod canonical;
pub mod caps;
pub mod channels;
pub mod command;
pub mod control_plane;
mod data_dir;
pub mod error;
pub mod hub;
pub mod identity;
pub mod invite;
pub mod joined;
pub mod lifecycle;
pub mod node;
pub mod one;
pub mod policy;
pub mod profiles;
pub mod protocol;
pub mod report;
pub mod roster;
pub mod router;
mod running;
mod runtime;
pub mod server;
pub mod structured;
pub mod text;
pub mod token;
pub mod transport;
mod waiting;

/// Compiles and runs the example in the README.
#[cfg(doctest)]
#[doc = include_str!("../../../README.md")]
struct Readme;
