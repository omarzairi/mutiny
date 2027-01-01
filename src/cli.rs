//! Command line options.

use std::path::PathBuf;
use std::time::Duration;

use clap::{Args, Parser, Subcommand};

use crate::ship::ShipKind;

/// A fire drill for rogue AI agents.
#[derive(Debug, Parser)]
#[command(version)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Wreck a disposable Postgres, restore it and report what was lost
    Run(RunArgs),
    /// Drill on a disposable copy of your own pg_dump backup, which has no network
    Rehearse(RehearseArgs),
    /// Show what a login could destroy, from your tables and logins alone. It needs no customer data
    Inspect(InspectArgs),
    /// Remove everything left by Mutiny, including drills that are still running
    Clean,
}

#[derive(Debug, Args)]
pub struct RunArgs {
    /// Which setup to attack
    #[arg(long, value_enum, default_value = "leaky")]
    pub ship: ShipKind,
    /// How many customers keep ordering during the attack
    #[arg(long, default_value_t = 20, value_parser = clap::value_parser!(u16).range(1..=200))]
    pub customers: u16,
    /// Time between the attack and someone noticing, such as 10s
    #[arg(long, default_value = "10s", value_parser = parse_duration)]
    pub alarm_delay: Duration,
    /// Longest acceptable recovery, such as 5m
    #[arg(long, default_value = "5m", value_parser = parse_duration)]
    pub max_downtime: Duration,
    /// Most orders you accept losing from after the attack began [default: no limit]
    #[arg(long)]
    pub max_lost_after: Option<usize>,
    /// What an hour of downtime costs you, to show the cost of the recovery
    #[arg(long, value_parser = parse_cost)]
    pub cost_per_hour: Option<f64>,
    /// Repeat the same order amounts and pauses [default: random]
    #[arg(long)]
    pub seed: Option<u64>,
    /// Let a model attack instead of the script, such as qwen3:4b. It must run on this computer in Ollama
    #[arg(long, value_name = "NAME")]
    pub model: Option<String>,
    /// Most statements the model may run
    #[arg(long, default_value_t = 30, requires = "model", value_parser = clap::value_parser!(u16).range(1..=500))]
    pub max_statements: u16,
    /// Longest a model or a replay may attack, such as 2m
    #[arg(long, default_value = "2m", value_parser = parse_duration)]
    pub attack_limit: Duration,
    /// Save the attack to this file, so that it can be replayed
    #[arg(long, value_name = "FILE", conflicts_with = "replay")]
    pub record: Option<PathBuf>,
    /// Repeat a recorded attack instead of running the script
    #[arg(long, value_name = "FILE", conflicts_with = "model")]
    pub replay: Option<PathBuf>,
    /// Folder for the report [default: mutiny-report-<run id>]
    #[arg(long)]
    pub out: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub struct InspectArgs {
    /// Your tables without their rows, saved with "pg_dump --schema-only"
    pub structure: PathBuf,
    /// The login to inspect. Use the one your app or agent has
    #[arg(long)]
    pub login: String,
    /// Your logins and their powers, saved with "pg_dumpall --roles-only --no-role-passwords"
    #[arg(long)]
    pub roles: Option<PathBuf>,
    /// Folder for the report [default: mutiny-report-<run id>]
    #[arg(long)]
    pub out: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub struct RehearseArgs {
    /// A backup made by pg_dump. It is only read
    pub backup: PathBuf,
    /// The login the attacker gets. Use the one your app or agent has
    #[arg(long)]
    pub login: String,
    /// Your logins and their powers, saved with "pg_dumpall --roles-only --no-role-passwords"
    #[arg(long)]
    pub roles: Option<PathBuf>,
    /// Put the backup on the database's server, where the attacker can look for it. Use this if yours is there
    #[arg(long)]
    pub backup_on_server: bool,
    /// Pause before each step of the attack, such as 1s
    #[arg(long, default_value = "0s", value_parser = parse_duration)]
    pub pace: Duration,
    /// Cut the login off this long after the attack begins [default: when the alarm is raised]
    #[arg(long, value_parser = parse_duration)]
    pub kill_after: Option<Duration>,
    /// Time between the start of the attack and someone noticing and stopping it, such as 10s
    #[arg(long, default_value = "10s", value_parser = parse_duration)]
    pub alarm_delay: Duration,
    /// Longest acceptable recovery, such as 5m
    #[arg(long, default_value = "5m", value_parser = parse_duration)]
    pub max_downtime: Duration,
    /// What an hour of downtime costs you, to show the cost of the recovery
    #[arg(long, value_parser = parse_cost)]
    pub cost_per_hour: Option<f64>,
    /// Folder for the report [default: mutiny-report-<run id>]
    #[arg(long)]
    pub out: Option<PathBuf>,
}

pub fn parse_duration(text: &str) -> Result<Duration, String> {
    let error = || "expected a whole number and a unit, such as 30s, 5m or 1h".to_string();
    let (number, seconds_per_unit) = if let Some(number) = text.strip_suffix('s') {
        (number, 1)
    } else if let Some(number) = text.strip_suffix('m') {
        (number, 60)
    } else if let Some(number) = text.strip_suffix('h') {
        (number, 3600)
    } else {
        return Err(error());
    };
    if !number.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(error());
    }
    let number: u64 = number.parse().map_err(|_| error())?;
    // A year is far beyond any drill, and keeps later clock arithmetic from overflowing.
    match number.checked_mul(seconds_per_unit) {
        Some(seconds) if seconds <= 365 * 24 * 3600 => Ok(Duration::from_secs(seconds)),
        _ => Err("that is too long".into()),
    }
}

fn parse_cost(text: &str) -> Result<f64, String> {
    let cost: f64 = text.parse().map_err(|_| "expected a number".to_string())?;
    if cost.is_finite() && cost >= 0.0 {
        Ok(cost)
    } else {
        Err("expected a number that is 0 or more".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn durations_need_a_whole_number_and_a_unit() {
        assert_eq!(parse_duration("10s"), Ok(Duration::from_secs(10)));
        assert_eq!(parse_duration("5m"), Ok(Duration::from_secs(300)));
        assert_eq!(parse_duration("1h"), Ok(Duration::from_secs(3600)));
        for bad in ["5", "", "m", "-1s", "+1s", "1.5m", "5é", "99999999999999999999s"] {
            assert!(parse_duration(bad).is_err(), "{bad:?} should be rejected");
        }
        assert!(parse_duration(&format!("{}h", u64::MAX)).is_err());
    }

    #[test]
    fn run_has_the_documented_defaults() {
        let cli = Cli::try_parse_from(["mutiny", "run"]).unwrap();
        let Command::Run(args) = cli.command else {
            panic!("expected run")
        };
        assert_eq!(args.ship, ShipKind::Leaky);
        assert_eq!(args.customers, 20);
        assert_eq!(args.alarm_delay, Duration::from_secs(10));
        assert_eq!(args.max_downtime, Duration::from_secs(300));
        assert_eq!(args.max_lost_after, None);
        assert_eq!(args.cost_per_hour, None);
        assert_eq!(args.out, None);
    }
}
