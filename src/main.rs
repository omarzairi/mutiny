use std::io::{self, Write};
use std::process::ExitCode;

use anyhow::Result;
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
    let harbor = Harbor::open().await?;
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
        seed: args.seed.unwrap_or_else(rand::random),
        sabotage: None,
    };
    let finished = tokio::select! {
        result = drill::run(&harbor, options, show) => result.map(Some),
        _ = ctrl_c() => stop_early(&harbor).await.map(|()| None),
    };
    let report = match finished {
        Ok(Some(report)) => report,
        unfinished => {
            folder.abandon();
            return unfinished.map(|_| BROKEN);
        }
    };
    show(&format!("\n{}", report::terminal(&report)));
    show(&format!("Full report: {}", folder.save(&report)?.display()));
    Ok(if report.verdict.survived { SURVIVED } else { LOST })
}

/// Prints a line. If nobody is reading any more, the drill carries on and still cleans up.
fn show(line: &str) {
    let _ = writeln!(io::stdout(), "{line}");
}

async fn stop_early(harbor: &Harbor) -> Result<()> {
    eprintln!("Stopping and cleaning up. Press Ctrl+C again to leave now.");
    tokio::select! {
        result = harbor.sink() => result?,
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
