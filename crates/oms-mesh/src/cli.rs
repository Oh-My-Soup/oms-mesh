//! The programs of the mesh: everything in one, a control plane, a router, or a node.

mod console;

use std::{
    borrow::Cow,
    convert::Infallible,
    fmt,
    io::{self, Write},
    path::PathBuf,
    process::ExitCode,
    str::FromStr,
    sync::Arc,
};

use clap::{Args, Parser, Subcommand};
use oms_mesh::{
    access::MeshAccess,
    address::NodeName,
    command::policy_text,
    control_plane::AdminReply,
    error::MeshError,
    identity::{MeshIdentity, NodeId},
    invite::{Invite, redact},
    joined::{JoinConfig, JoinedMesh, inspect},
    node::MeshNode,
    one::{MeshOne, MeshOneConfig},
    protocol::RouterAddress,
    report::{Report, Severity},
    router::RouterConfig,
    server::MeshServer,
    token::MeshToken,
    transport::{Endpoint, MeshListener},
};
use oms_platform_user::Termination;
use oms_sdk::{SystemClock, sanitize_terminal_text};
use zeroize::Zeroizing;

/// The exit code for arguments that make no sense, as `clap` has it.
const USAGE_ERROR: u8 = 2;

/// One network for OMS agents, inside a process and across machines.
#[derive(Debug, Parser)]
#[command(version, about)]
pub(crate) struct Arguments {
    /// Also reports connections that have ended and messages that were refused.
    #[arg(long, global = true)]
    verbose: bool,
    #[command(subcommand)]
    program: Program,
}

#[derive(Debug, Subcommand)]
enum Program {
    /// Runs a whole mesh in one process. Other nodes can join it if it listens.
    One(OneArguments),
    /// Runs only the control plane. The mesh then needs a separate router.
    ControlPlane(OneArguments),
    /// Runs a router for the mesh of a control plane. If there are several, one of them works and
    /// the others stand by.
    Router(RouterArguments),
    /// Joins the mesh of a control plane.
    Node(NodeArguments),
    /// Creates a key and shows its ID, for a node that is registered before it joins.
    ///
    /// A node finds its key as `node.key` in its data directory.
    Keygen {
        /// The new file.
        file: PathBuf,
    },
    /// Explains credentials.
    #[command(subcommand)]
    Token(TokenCommand),
    /// Asks the control plane about the node of a data directory and its mesh.
    Status {
        #[command(flatten)]
        dir: DirArguments,
    },
}

#[derive(Debug, Subcommand)]
enum TokenCommand {
    /// Shows who may do what with a credential, and for how long.
    Inspect {
        /// The text that `token delegate` prints. It is read from the standard input if missing.
        token: Option<String>,
    },
}

#[derive(Debug, Args)]
struct DirArguments {
    /// Where keys, state and transcript are kept.
    #[arg(long, value_name = "DIR")]
    data_dir: Option<PathBuf>,
}

impl DirArguments {
    fn path(self, name: &str) -> Result<PathBuf, MeshError> {
        match self.data_dir {
            Some(path) => Ok(path),
            None => oms_platform_user::data_home()
                .map(|home| home.join("oms-mesh").join(name))
                .ok_or_else(|| MeshError::NotFound {
                    what: "home directory, so `--data-dir` is needed:",
                    name: "HOME".into(),
                }),
        }
    }
}

#[derive(Debug, Args)]
struct OneArguments {
    #[command(flatten)]
    dir: DirArguments,
    /// Keeps nothing on disk. The mesh is gone at the end.
    #[arg(long, conflicts_with = "data_dir")]
    in_memory: bool,
    /// Where nodes can connect, as `<host>:<port>` or `unix:<path>`.
    #[arg(long, value_name = "ADDRESS")]
    listen: Vec<Endpoint>,
    /// The name of the node in this process.
    #[arg(long)]
    name: Option<NodeName>,
}

/// The text of an invitation. `clap` quotes a value that it cannot read, so it has to accept every
/// text here, and the program reads it later.
#[derive(Clone)]
struct InviteText(Zeroizing<String>);

impl FromStr for InviteText {
    type Err = Infallible;

    fn from_str(text: &str) -> Result<Self, Infallible> {
        Ok(Self(Zeroizing::new(text.to_owned())))
    }
}

impl fmt::Debug for InviteText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}

#[derive(Debug, Args)]
struct MembershipArguments {
    /// The address of the control plane.
    #[arg(long, value_name = "ADDRESS")]
    control_plane: Option<Endpoint>,
    /// The ID that the control plane has to prove. An invitation contains it.
    #[arg(long, value_name = "ID")]
    control_plane_id: Option<NodeId>,
    /// The invitation, for the first time. Others on this machine cannot see the variable.
    #[arg(long, env = "OMS_MESH_INVITE", hide_env_values = true)]
    invite: Option<InviteText>,
    /// The name that this program would like to have in the mesh.
    #[arg(long)]
    name: Option<NodeName>,
}

impl MembershipArguments {
    fn access(self, data_dir: PathBuf) -> Result<MeshAccess, MeshError> {
        Ok(MeshAccess {
            data_dir: Some(data_dir),
            control_plane: self.control_plane,
            control_plane_id: self.control_plane_id,
            invite: self
                .invite
                .map(|text| text.0.parse::<Invite>())
                .transpose()?,
            name: self.name,
        })
    }
}

#[derive(Debug, Args)]
struct RouterArguments {
    #[command(flatten)]
    dir: DirArguments,
    #[command(flatten)]
    mesh: MembershipArguments,
    /// Where nodes can connect, as `<host>:<port>`.
    #[arg(long, value_name = "ADDRESS", required = true)]
    listen: Vec<Endpoint>,
    /// The address that the control plane tells nodes, if it is not the first one of `--listen`.
    #[arg(long, value_name = "ADDRESS")]
    announce: Option<Endpoint>,
}

#[derive(Debug, Args)]
struct NodeArguments {
    #[command(flatten)]
    dir: DirArguments,
    #[command(flatten)]
    mesh: MembershipArguments,
    /// Where the router is for this node, such as the end of a tunnel. Without this, the control
    /// plane says it. Needs `--router-id`.
    #[arg(long, value_name = "ADDRESS", requires = "router_id")]
    router: Option<Endpoint>,
    /// The ID that the router has to prove.
    #[arg(long, value_name = "ID", requires = "router")]
    router_id: Option<NodeId>,
}

/// Writes a line for people. Everything in it can come from others.
fn say(text: &str) -> Result<(), MeshError> {
    writeln!(io::stdout().lock(), "{}", sanitize_terminal_text(text))?;
    Ok(())
}

/// Writes a line to the standard error stream. An invitation in it is hidden, because the stream
/// often ends up in a log.
#[expect(
    clippy::let_underscore_must_use,
    reason = "there is no other place for a problem if this stream is closed"
)]
pub(crate) fn complain(text: &str) {
    let _ = writeln!(
        io::stderr().lock(),
        "{}",
        sanitize_terminal_text(&redact(text))
    );
}

/// Shows what `clap` has to say instead of running the program. Its errors quote the arguments, and
/// an invitation can be among them by mistake.
pub(crate) fn explain(error: &clap::Error) -> ExitCode {
    let text = error.to_string();
    if let Cow::Borrowed(_) = redact(&text) {
        error.exit();
    }
    complain(text.trim_end());
    ExitCode::from(USAGE_ERROR)
}

fn report(is_verbose: bool) -> Report {
    Report::new(move |severity, text| {
        if severity >= Severity::Problem || is_verbose {
            complain(&text);
        }
    })
}

pub(crate) async fn run(arguments: Arguments) -> Result<(), MeshError> {
    let report = report(arguments.verbose);
    match arguments.program {
        Program::One(one) => run_one(one, true, report).await,
        Program::ControlPlane(one) => run_one(one, false, report).await,
        Program::Router(router) => run_router(router, report).await,
        Program::Node(node) => run_node(node, report).await,
        Program::Keygen { file } => {
            let identity = MeshIdentity::generate()?;
            identity.save_new(&file)?;
            say(&identity.node_id().to_string())
        }
        Program::Token(TokenCommand::Inspect { token }) => {
            let text = match token {
                Some(text) => text,
                None => io::read_to_string(io::stdin())?,
            };
            say(&text.trim().parse::<MeshToken>()?.to_string())
        }
        Program::Status { dir } => show_status(dir).await,
    }
}

async fn run_one(
    arguments: OneArguments,
    is_router: bool,
    report: Report,
) -> Result<(), MeshError> {
    let data_dir = if arguments.in_memory {
        None
    } else {
        Some(arguments.dir.path("one")?)
    };
    let mesh = MeshOne::start(MeshOneConfig {
        data_dir,
        listen: arguments.listen,
        name: arguments.name,
        is_router,
        report,
        ..MeshOneConfig::in_memory()
    })
    .await?;
    say(&format!("control plane {}", mesh.server().node()))?;
    for endpoint in mesh.endpoints() {
        say(&format!("listening at {endpoint}"))?;
    }
    serve_node(mesh.node()).await
}

async fn run_node(arguments: NodeArguments, report: Report) -> Result<(), MeshError> {
    let router = arguments
        .router
        .zip(arguments.router_id)
        .map(|(endpoint, node)| RouterAddress { node, endpoint });
    let mesh = JoinedMesh::start(JoinConfig {
        router,
        report,
        ..JoinConfig::new(arguments.mesh.access(arguments.dir.path("node")?)?)
    })
    .await?;
    serve_node(mesh.node()).await
}

/// Runs the console until the person or the system ends the program.
async fn serve_node(node: &MeshNode) -> Result<(), MeshError> {
    let status = node.status();
    say(&format!("node {} {}", status.name, status.node))?;
    let mut termination = Termination::listen()?;
    tokio::select! {
        () = termination.received() => Ok(()),
        ended = console::run(node) => ended,
    }
}

async fn run_router(arguments: RouterArguments, report: Report) -> Result<(), MeshError> {
    let mut listeners = Vec::new();
    for endpoint in &arguments.listen {
        listeners.push(MeshListener::bind(endpoint).await?);
    }
    let first = listeners.first().map(MeshListener::endpoint).transpose()?;
    let announce = arguments
        .announce
        .or(first)
        .ok_or_else(|| MeshError::Invalid {
            what: "address",
            reason: "the router listens nowhere".into(),
        })?;
    let config = RouterConfig {
        mesh: arguments.mesh.access(arguments.dir.path("router")?)?,
        announce,
    };
    let server = MeshServer::for_router(config, Arc::new(SystemClock), report).await?;
    say(&format!("router {}", server.node()))?;
    for listener in listeners {
        say(&format!("listening at {}", listener.endpoint()?))?;
        let server = server.clone();
        tokio::spawn(async move { server.listen(listener).await });
    }
    Termination::listen()?.received().await;
    server.close();
    Ok(())
}

async fn show_status(dir: DirArguments) -> Result<(), MeshError> {
    let report = inspect(dir.path("one")?).await?;
    let certificate = &report.enrollment.certificate;
    say(&format!("node {} {}", certificate.name, certificate.node))?;
    say(&report.enrollment.token.to_string())?;
    match report.registry {
        Ok(AdminReply::Status(status)) => say(&format!("\n{}", policy_text(&status))),
        Ok(_) => Ok(()),
        Err(reason) => say(&format!("\nthe rules and nodes are not visible: {reason}")),
    }
}
