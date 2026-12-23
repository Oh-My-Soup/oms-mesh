//! Reads the same commands as `/swarm` and `/mesh` from the terminal, and shows what happens.

use oms_mesh::{
    address::MemberId,
    channels::{BusEvent, ChannelBus, Destination, MemberHandle, MemberSpec},
    command::{MeshCommand, message_text},
    error::MeshError,
    invite::redact,
    node::MeshNode,
};
use tokio::{
    io::{AsyncBufReadExt, BufReader},
    sync::broadcast::error::RecvError,
};

use super::say;

/// Runs until the person types `quit`. The end of the input only ends the commands, so the program
/// also works as a service.
pub(super) async fn run(node: &MeshNode) -> Result<(), MeshError> {
    let operator = node.bus().register(MemberSpec::operator())?;
    say("type `help` for all commands and `quit` to end")?;
    tokio::select! {
        ended = read_commands(node, operator.id()) => ended,
        ended = show_events(node.bus(), &operator) => ended,
    }
}

async fn read_commands(node: &MeshNode, operator: &MemberId) -> Result<(), MeshError> {
    let mut lines = BufReader::new(tokio::io::stdin()).lines();
    while let Some(line) = lines.next_line().await? {
        node.bus().operator_active();
        // Out of habit, some people type the name of the command first.
        let line = line.trim();
        let line = ["/swarm", "/mesh"]
            .into_iter()
            .find_map(|name| line.strip_prefix(name))
            .unwrap_or(line)
            .trim();
        match line {
            "" => {}
            "quit" | "exit" => return Ok(()),
            line => match carry_out(node, operator, line).await {
                Ok(Some(text)) => say(&text)?,
                Ok(None) => {}
                Err(error) => say(&redact(&format!("error: {error}")))?,
            },
        }
    }
    std::future::pending().await
}

/// Returns what to show, unless the person has seen it already.
async fn carry_out(
    node: &MeshNode,
    operator: &MemberId,
    line: &str,
) -> Result<Option<String>, MeshError> {
    let command = MeshCommand::parse(line)?;
    let is_wait = matches!(command, MeshCommand::Wait { .. });
    let output = node.execute(operator, command).await?;
    let message = output.data.get("message");
    // Messages appear when they arrive, also the one that ends a wait.
    let is_shown = is_wait && message.is_some_and(|message| !message.is_null());
    Ok((!is_shown).then_some(output.text))
}

/// Shows messages to the operator and to their channels as they arrive.
async fn show_events(bus: &ChannelBus, operator: &MemberHandle) -> Result<(), MeshError> {
    let mut events = bus.subscribe();
    loop {
        match events.recv().await {
            Ok(BusEvent::Message(message)) => {
                let is_visible = match &message.to {
                    Destination::Member(member) => member == operator.address(),
                    Destination::Channel(channel) => bus
                        .member(operator.id())
                        .is_ok_and(|record| record.channels.contains(channel)),
                };
                if is_visible && message.from != *operator.address() {
                    say(&message_text(bus, &message))?;
                    // It is on the screen now, so it must not fill the mailbox.
                    operator.take_unread()?;
                }
            }
            Ok(BusEvent::Notice(text)) => say(&text)?,
            Ok(_) => {}
            Err(RecvError::Lagged(missed)) => say(&format!("{missed} events were not shown"))?,
            Err(RecvError::Closed) => return Ok(()),
        }
    }
}
