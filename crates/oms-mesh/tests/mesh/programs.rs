//! The programs of the command line, used the way a person uses them.

use std::{
    process::{Output, Stdio},
    sync::{Arc, Mutex},
    time::Duration,
};

use tempfile::TempDir;
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    process::{Child, ChildStdin, Command},
    time::sleep,
};

use crate::support::{soon, until};

fn command(arguments: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_oms-mesh"));
    command
        .args(arguments)
        .env_remove("OMS_MESH_INVITE")
        .stdin(Stdio::null())
        .kill_on_drop(true);
    command
}

/// Runs a program that ends by itself.
async fn run(arguments: &[&str]) -> Output {
    soon("the end of the program", command(arguments).output())
        .await
        .unwrap()
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8(bytes.to_vec()).unwrap()
}

/// A program that runs until it is told to end. It is killed together with this value.
struct Program {
    child: Child,
    input: ChildStdin,
    lines: Arc<Mutex<Vec<String>>>,
}

impl Program {
    fn start(mut command: Command) -> Self {
        let mut child = command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let input = child.stdin.take().unwrap();
        let mut output = BufReader::new(child.stdout.take().unwrap()).lines();
        let lines = Arc::new(Mutex::new(Vec::new()));
        let list = Arc::clone(&lines);
        tokio::spawn(async move {
            while let Ok(Some(line)) = output.next_line().await {
                list.lock().unwrap().push(line);
            }
        });
        Self {
            child,
            input,
            lines,
        }
    }

    /// What stands behind `mark` in the first line that contains it.
    fn found(&self, mark: &str) -> Option<String> {
        let lines = self.lines.lock().unwrap();
        lines
            .iter()
            .find_map(|line| line.split_once(mark).map(|(_, rest)| rest.to_owned()))
    }

    async fn says(&self, mark: &str) -> String {
        until(mark, || self.found(mark).is_some()).await;
        self.found(mark).unwrap()
    }

    async fn enter(&mut self, line: &str) {
        let line = format!("{line}\n");
        self.input.write_all(line.as_bytes()).await.unwrap();
    }

    /// Enters a line and returns what stands behind `mark` in the answer.
    async fn ask(&mut self, line: &str, mark: &str) -> String {
        self.lines.lock().unwrap().clear();
        self.enter(line).await;
        self.says(mark).await
    }

    /// Repeats a command until its answer contains `mark`.
    async fn enter_until(&mut self, line: &str, mark: &str) {
        soon(mark, async {
            while self.found(mark).is_none() {
                self.enter(line).await;
                sleep(Duration::from_millis(50)).await;
            }
        })
        .await;
    }

    /// Ends the program, which must not have reported any problem until then.
    async fn quit(mut self) {
        self.enter("quit").await;
        let ended = soon("the end of the program", self.child.wait_with_output())
            .await
            .unwrap();
        assert!(ended.status.success());
        assert_eq!(text(&ended.stderr), "");
    }
}

#[tokio::test]
async fn two_programs_form_one_swarm_and_find_each_other_again() {
    let dir = TempDir::new().unwrap();
    let path = |name: &str| dir.path().join(name).to_str().unwrap().to_owned();
    let (home_dir, laptop_dir) = (path("home"), path("laptop"));
    let mut home = Program::start(command(&[
        "one",
        "--data-dir",
        &home_dir,
        "--listen",
        "127.0.0.1:0",
    ]));
    let port = home.says("listening at 127.0.0.1:").await;
    home.says("type `help`").await;
    home.enter("/mesh token invite --name laptop --caps send-a2a,discover --scope *")
        .await;
    let secret = home.says("omsmesh-invite1-").await;

    let address = format!("127.0.0.1:{port}");
    let mut join = command(&[
        "node",
        "--data-dir",
        &laptop_dir,
        "--control-plane",
        &address,
    ]);
    join.env("OMS_MESH_INVITE", format!("omsmesh-invite1-{secret}"));
    let mut laptop = Program::start(join);
    laptop.says("node laptop node:").await;
    laptop.enter_until("/swarm peers", "home").await;
    laptop
        .enter("post home/operator hello from the laptop")
        .await;
    home.says("hello from the laptop").await;
    home.enter("post #main @laptop/operator welcome").await;
    laptop.says("@laptop/operator welcome").await;

    // The message that ends a wait appears once, like every other one.
    laptop.enter("wait home/operator").await;
    home.enter_until("status", "waiting").await;
    home.enter("post laptop/operator just this").await;
    laptop.says("just this").await;
    laptop.enter("help").await;
    laptop.says("Shows all commands").await;
    let lines = laptop.lines.lock().unwrap().join("\n");
    assert_eq!(lines.matches("just this").count(), 1, "{lines}");

    // Both can be asked while they run. Only the first one may see the policy.
    let status = run(&["status", "--data-dir", &laptop_dir]).await;
    let status = text(&status.stdout);
    assert!(status.starts_with("node laptop node:"), "{status}");
    assert!(status.contains("are not visible"), "{status}");
    let status = text(&run(&["status", "--data-dir", &home_dir]).await.stdout);
    assert!(
        status.contains("send-a2a") && status.contains("laptop"),
        "{status}"
    );
    let second = run(&["one", "--data-dir", &home_dir]).await;
    assert!(!second.status.success());
    let reason = text(&second.stderr);
    assert!(
        reason.starts_with("error: ") && reason.contains("busy"),
        "{reason}"
    );

    laptop.quit().await;
    let mut laptop = Program::start(command(&["node", "--data-dir", &laptop_dir]));
    laptop.enter_until("peers", "home").await;
    laptop.quit().await;
    home.quit().await;
}

#[tokio::test]
async fn a_control_plane_and_a_router_can_be_programs_of_their_own() {
    let dir = TempDir::new().unwrap();
    let path = |name: &str| dir.path().join(name).to_str().unwrap().to_owned();
    let anywhere = ["--listen", "127.0.0.1:0"];
    let home_dir = path("home");
    let arguments = [&["control-plane", "--data-dir", &home_dir], &anywhere[..]];
    let mut home = Program::start(command(&arguments.concat()));
    let port = home.says("listening at 127.0.0.1:").await;
    home.says("type `help`").await;

    let address = format!("127.0.0.1:{port}");
    let join = |program: &str, invite: &str, rest: &[&str]| {
        let dir = path(program);
        let start = [program, "--data-dir", &dir, "--control-plane", &address];
        let mut command = command(&[&start[..], rest].concat());
        command.env("OMS_MESH_INVITE", format!("omsmesh-invite1-{invite}"));
        Program::start(command)
    };
    let invite = "token invite --caps route-relay --scope mesh://relay";
    let invite = home.ask(invite, "omsmesh-invite1-").await;
    let _router = join("router", &invite, &anywhere);
    home.enter_until("status", "connected to the router").await;

    let invite = "token invite --name laptop --caps send-a2a,discover";
    let invite = home.ask(invite, "omsmesh-invite1-").await;
    let mut laptop = join("node", &invite, &[]);
    laptop.enter_until("peers", "home").await;
    laptop
        .enter("post home/operator hello from the laptop")
        .await;
    home.says("hello from the laptop").await;
    laptop.quit().await;

    let everywhere = path("everywhere");
    let arguments = ["router", "--data-dir", &everywhere, "--listen", "0.0.0.0:0"];
    let refused = run(&arguments).await;
    assert!(!refused.status.success());
    let reason = text(&refused.stderr);
    assert!(reason.contains("announce another one"), "{reason}");
}

/// Quotes in the variable are a common mistake, for example in a file for `docker --env-file`.
#[tokio::test]
async fn a_mistyped_invitation_is_refused_without_repeating_it() {
    let dir = TempDir::new().unwrap();
    let data_dir = dir.path().join("node").to_str().unwrap().to_owned();
    let secret = "5e".repeat(32);
    let (control_plane, id) = ("ab".repeat(32), "cd".repeat(8));
    let invitation = format!("omsmesh-invite1-{control_plane}-{id}-{secret}");
    let node = ["node", "--data-dir", &data_dir];
    for wrong in [format!("\"{invitation}\""), format!("{invitation}-x")] {
        let mut by_variable = command(&node);
        by_variable.env("OMS_MESH_INVITE", &wrong);
        let wrong = wrong.as_str();
        let by_option = command(&[&node[..], &["--invite", wrong]].concat());
        for mut attempt in [by_variable, by_option] {
            let refused = soon("the refusal", attempt.output()).await.unwrap();
            assert!(!refused.status.success());
            let shown = text(&refused.stdout) + &text(&refused.stderr);
            assert!(shown.contains("invalid invitation"), "{shown}");
            assert!(!shown.contains("5e5e"), "{shown}");
        }
        // `clap` itself refuses these.
        for misplaced in [
            [&node[..], &[wrong]].concat(),
            [&node[..], &["--name", wrong]].concat(),
            vec![wrong],
        ] {
            let refused = run(&misplaced).await;
            assert_eq!(refused.status.code(), Some(2));
            let shown = text(&refused.stdout) + &text(&refused.stderr);
            assert!(shown.contains("omsmesh-invite1-<redacted>"), "{shown}");
            assert!(!shown.contains("5e5e"), "{shown}");
        }
    }
}

/// The directory is named in its own files, and other programs read them from elsewhere.
#[tokio::test]
async fn a_relative_data_directory_can_be_used_from_another_folder() {
    let dir = TempDir::new().unwrap();
    let mut one = command(&["one", "--data-dir", "mesh"]);
    one.current_dir(dir.path());
    let one = Program::start(one);
    one.says("type `help`").await;
    let data_dir = dir.path().join("mesh");
    let mut status = command(&["status", "--data-dir", data_dir.to_str().unwrap()]);
    status.current_dir("/");
    let status = soon("the status", status.output()).await.unwrap();
    assert!(status.status.success(), "{}", text(&status.stderr));
    assert!(text(&status.stdout).starts_with("node home node:"));
    one.quit().await;
}

#[tokio::test]
async fn a_key_is_created_once_and_a_credential_for_it_can_be_read() {
    let dir = TempDir::new().unwrap();
    let file = dir.path().join("node.key");
    let file_name = file.to_str().unwrap();
    let created = run(&["keygen", file_name]).await;
    assert!(created.status.success());
    let node = text(&created.stdout);
    let key = std::fs::read(&file).unwrap();
    let again = run(&["keygen", file_name]).await;
    assert!(!again.status.success(), "an existing key is not replaced");
    assert_eq!(std::fs::read(&file).unwrap(), key);

    let mut one = Program::start(command(&["one", "--in-memory"]));
    let node = node.trim();
    one.enter(&format!(
        "token delegate {node} --caps discover --scope #ops --minutes 5"
    ))
    .await;
    let token = format!("omsmesh-token1-{}", one.says("omsmesh-token1-").await);
    one.quit().await;
    // The credential comes through the standard input, so other users cannot see it.
    let mut inspect = Program::start(command(&["token", "inspect"]));
    inspect.enter(&token).await;
    drop(inspect.input);
    let status = soon("the end of the program", inspect.child.wait()).await;
    assert!(status.unwrap().success());
    let lines = inspect.lines;
    until("the explanation", || {
        let text = lines.lock().unwrap().join("\n");
        text.contains(node) && text.contains("discover on #ops")
    })
    .await;
    let refused = run(&["token", "inspect", "omsmesh-token1-nonsense"]).await;
    assert!(!refused.status.success());
}
