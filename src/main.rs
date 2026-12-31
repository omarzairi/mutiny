use std::io::{self, Write};
use std::process::ExitCode;

use anyhow::{Context, Result};
use clap::Parser;
use mutiny::cli::{Cli, Command, RunArgs};
use mutiny::drill::{self, DrillOptions};
use mutiny::harbor::{self, Harbor};
use mutiny::report::{self, Folder};
use mutiny::verdict::Limits;
use tokio::signal::ctrl_c;

const SURVIVED: u8 = 0;
const LOST: u8 = 1;
/// The drill itself broke, so there is no verdict.
const BROKEN: u8 = 2;

#[tokio::main]
async fn main() -> ExitCode {
    let result = match Cli::parse().command {
        Command::Run(args) => run(args).await,
        Command::Clean => clean().await,
    };
    ExitCode::from(result.unwrap_or_else(|error| {
        eprintln!("mutiny: {error:#}");
        BROKEN
    }))
}

async fn run(args: RunArgs) -> Result<u8> {
    let chosen = args.out.map(Folder::claim).transpose()?;
    let harbor = match Harbor::open().await {
        Ok(harbor) => harbor,
        Err(error) => {
            chosen.into_iter().for_each(Folder::abandon);
            return Err(error);
        }
    };
    let folder = match chosen {
        Some(folder) => folder,
        None => Folder::claim(format!("mutiny-report-{}", harbor.run_id()).into())?,
    };
    let options = DrillOptions {
        ship: args.ship,
        customers: args.customers,
        alarm_delay: args.alarm_delay,
        limits: Limits {
            max_downtime: args.max_downtime,
            max_lost_after: args.max_lost_after,
        },
        cost_per_hour: args.cost_per_hour,
        seed: args.seed.unwrap_or_else(short_seed),
        sabotage: None,
    };
    let finished = tokio::select! {
        result = drill::run(&harbor, options, show) => result.map(Some),
        _ = interrupted() => stop_early(&harbor).await.map(|()| None),
    };
    let report = match finished {
        Ok(Some(report)) => report,
        unfinished => {
            folder.abandon();
            return unfinished.map(|_| BROKEN);
        }
    };
    show(&format!("\n{}", report::terminal(&report)));
    show(&format!(
        "Full report: {}",
        folder
            .save(&report::json(&report), &report::html(&report))?
            .display()
    ));
    Ok(if report.verdict.survived { SURVIVED } else { LOST })
}

/// Prints a line. If nobody is reading any more, the drill carries on and still cleans up.
fn show(line: &str) {
    let _ = writeln!(io::stdout(), "{line}");
}

/// Small enough for every JSON reader to keep exactly.
fn short_seed() -> u64 {
    rand::random::<u64>() >> 11
}

/// Waits for Ctrl+C, or for the system asking Mutiny to end.
async fn interrupted() {
    #[cfg(unix)]
    let ended = async {
        use tokio::signal::unix::{SignalKind, signal};
        match signal(SignalKind::terminate()) {
            Ok(mut signal) => signal.recv().await,
            Err(_) => std::future::pending().await,
        }
    };
    // Windows allows a few seconds after the window is closed, which may not be enough to finish.
    #[cfg(windows)]
    let ended = async {
        match tokio::signal::windows::ctrl_close() {
            Ok(mut signal) => signal.recv().await,
            Err(_) => std::future::pending().await,
        }
    };
    tokio::select! {
        _ = ctrl_c() => {}
        _ = ended => {}
    }
}

async fn stop_early(harbor: &Harbor) -> Result<()> {
    eprintln!("Stopping and cleaning up. Press Ctrl+C again to leave now.");
    tokio::select! {
        result = harbor.sink() => result.context("run \"mutiny clean\" to remove what is left")?,
        _ = ctrl_c() => eprintln!("Run \"mutiny clean\" to remove what is left."),
    }
    Ok(())
}

async fn clean() -> Result<u8> {
    let cleaned = harbor::clean().await?;
    println!(
        "Removed {} containers, {} volumes and {} networks.",
        cleaned.containers, cleaned.volumes, cleaned.networks
    );
    Ok(SURVIVED)
}
