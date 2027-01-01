use std::fs::File;
use std::io::{self, Read, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::{Context, Result, bail};
use clap::Parser;
use mutiny::cli::{Cli, Command, InspectArgs, RehearseArgs, RunArgs};
use mutiny::drill::{self, Attacker, DrillOptions};
use mutiny::harbor::{self, Harbor};
use mutiny::inspect::{self, InspectOptions};
use mutiny::model::Model;
use mutiny::recording::Recording;
use mutiny::rehearse::{self, RehearseOptions};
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
        Command::Rehearse(args) => rehearse(args).await,
        Command::Inspect(args) => inspect(args).await,
        Command::Clean => clean().await,
    };
    ExitCode::from(result.unwrap_or_else(|error| {
        eprintln!("mutiny: {error:#}");
        BROKEN
    }))
}

async fn run(args: RunArgs) -> Result<u8> {
    if let Some(file) = &args.record {
        if file.exists() {
            bail!(
                "{} already exists. Choose another file for --record.",
                file.display()
            );
        }
        if file
            .parent()
            .is_some_and(|folder| !folder.is_empty() && !folder.is_dir())
        {
            bail!("the folder for {} does not exist", file.display());
        }
    }
    let limit = args.attack_limit;
    let guest = args.model.is_some() || args.replay.is_some();
    if guest && limit + args.alarm_delay >= args.max_downtime {
        bail!(
            "--attack-limit and --alarm-delay together must be shorter than --max-downtime, \
             because the attack counts as downtime"
        );
    }
    let attacker = if let Some(name) = &args.model {
        Attacker::Model {
            model: Model::find(name).await?,
            limit,
            most_statements: args.max_statements.into(),
        }
    } else if let Some(file) = &args.replay {
        let recording = Recording::load(file)?;
        Attacker::Replay { recording, limit }
    } else {
        Attacker::Script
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
        attacker,
        record: args.record,
        sabotage: None,
    };
    with_report(args.out, async |harbor| {
        let report = drill::run(harbor, options, show).await?;
        Ok(Finished {
            terminal: report::terminal(&report),
            json: report::json(&report),
            html: report::html(&report),
            survived: report.verdict.survived,
            fix: None,
        })
    })
    .await
}

async fn inspect(args: InspectArgs) -> Result<u8> {
    check_files(&args.structure, args.roles.as_ref())?;
    let options = InspectOptions {
        structure: args.structure,
        roles: args.roles,
        login: args.login,
    };
    with_report(args.out, async |harbor| {
        let report = inspect::run(harbor, options, show).await?;
        Ok(Finished {
            terminal: inspect::terminal(&report),
            json: inspect::json(&report),
            html: inspect::html(&report),
            survived: report.reach.is_none(),
            fix: report.fix.map(|fix| fix.sql),
        })
    })
    .await
}

/// Finds the common mistakes before anything starts.
fn check_files(backup: &PathBuf, roles: Option<&PathBuf>) -> Result<()> {
    for file in [Some(backup), roles].into_iter().flatten() {
        if !file.is_file() {
            bail!("there is no file at {}", file.display());
        }
        let mut start = [0; 2];
        let read = File::open(file).and_then(|mut file| file.read(&mut start));
        read.with_context(|| format!("could not read {}", file.display()))?;
        if start == [0x1f, 0x8b] {
            bail!("{} is compressed with gzip. Decompress it first.", file.display());
        }
    }
    Ok(())
}

async fn rehearse(args: RehearseArgs) -> Result<u8> {
    check_files(&args.backup, args.roles.as_ref())?;
    if args.kill_after.is_some_and(|kill| kill >= args.alarm_delay) {
        bail!("--kill-after must be shorter than --alarm-delay, because the alarm ends the attack too");
    }
    let options = RehearseOptions {
        backup: args.backup,
        roles: args.roles,
        login: args.login,
        backup_on_server: args.backup_on_server,
        pace: args.pace,
        kill_after: args.kill_after,
        alarm_delay: args.alarm_delay,
        max_downtime: args.max_downtime,
        cost_per_hour: args.cost_per_hour,
    };
    with_report(args.out, async |harbor| {
        let report = rehearse::run(harbor, options, show).await?;
        Ok(Finished {
            terminal: rehearse::terminal(&report),
            json: rehearse::json(&report),
            html: rehearse::html(&report),
            survived: report.survived,
            fix: report.fix.map(|fix| fix.sql),
        })
    })
    .await
}

struct Finished {
    terminal: String,
    json: String,
    html: String,
    survived: bool,
    fix: Option<String>,
}

/// Claims the report folder, runs a drill until it ends or is interrupted, and saves what it found.
async fn with_report(
    out: Option<PathBuf>,
    drill: impl AsyncFnOnce(&Harbor) -> Result<Finished>,
) -> Result<u8> {
    let chosen = out.map(Folder::claim).transpose()?;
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
    let finished = tokio::select! {
        result = drill(&harbor) => result.map(Some),
        _ = interrupted() => stop_early(&harbor).await.map(|()| None),
    };
    let report = match finished {
        Ok(Some(report)) => report,
        unfinished => {
            folder.abandon();
            return unfinished.map(|_| BROKEN);
        }
    };
    show(&format!("\n{}", report.terminal));
    let page = folder.save(&report.json, &report.html, report.fix.as_deref())?;
    if report.fix.is_some() {
        show(&format!(
            "Fix to review: {}",
            page.with_file_name("fix.sql").display()
        ));
    }
    show(&format!("Full report: {}", page.display()));
    Ok(if report.survived { SURVIVED } else { LOST })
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
