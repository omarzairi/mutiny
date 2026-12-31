use std::process::ExitCode;

use clap::Parser;
use mutiny::cli::Cli;

/// The drill itself broke, so there is no verdict.
const BROKEN: u8 = 2;

fn main() -> ExitCode {
    let _cli = Cli::parse();
    eprintln!("not built yet");
    ExitCode::from(BROKEN)
}
