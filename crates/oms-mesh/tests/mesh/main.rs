//! End-to-end tests: whole swarms in this process, connected through real sockets, and the programs
//! of the command line.
#![forbid(unsafe_code)]

#[cfg(test)]
mod administration;
#[cfg(test)]
mod commands;
#[cfg(test)]
mod delegation;
#[cfg(test)]
mod enrollment;
#[cfg(test)]
mod guests;
#[cfg(test)]
mod local_swarm;
#[cfg(test)]
mod policy;
#[cfg(test)]
mod programs;
#[cfg(test)]
mod restart;
#[cfg(test)]
mod separate_router;
#[cfg(test)]
mod services;
#[cfg(test)]
mod support;
#[cfg(test)]
mod two_nodes;
#[cfg(test)]
mod wire;
