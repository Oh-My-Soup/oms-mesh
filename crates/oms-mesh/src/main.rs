//! The command line of the mesh.
#![forbid(unsafe_code)]

mod cli;

use std::{process::ExitCode, time::Duration};

use clap::Parser;
use tokio::runtime::Runtime;

/// How long background work may take to stop at the end.
const STOP_DEADLINE: Duration = Duration::from_secs(1);

fn main() -> ExitCode {
    let arguments = match cli::Arguments::try_parse() {
        Ok(arguments) => arguments,
        Err(error) => return cli::explain(&error),
    };
    let result = Runtime::new().map_err(Into::into).and_then(|runtime| {
        let result = runtime.block_on(cli::run(arguments));
        // A thread that still reads from the terminal would hold up the program for ever.
        runtime.shutdown_timeout(STOP_DEADLINE);
        result
    });
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            cli::complain(&format!("error: {error}"));
            ExitCode::FAILURE
        }
    }
}
