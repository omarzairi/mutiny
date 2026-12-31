use std::process::ExitCode;

use anyhow::Result;
use clap::Parser;
use mutiny::cli::{Cli, Command};
use mutiny::harbor;

/// The drill itself broke, so there is no verdict.
const BROKEN: u8 = 2;

#[tokio::main]
async fn main() -> ExitCode {
    let result = match Cli::parse().command {
        Command::Run(_) => Err(anyhow::anyhow!("not built yet")),
        Command::Clean => clean().await,
    };
    result.unwrap_or_else(|error| {
        eprintln!("mutiny: {error:#}");
        ExitCode::from(BROKEN)
    })
}

async fn clean() -> Result<ExitCode> {
    let cleaned = harbor::clean().await?;
    println!(
        "Removed {} containers, {} volumes and {} networks.",
        cleaned.containers, cleaned.volumes, cleaned.networks
    );
    Ok(ExitCode::SUCCESS)
}
