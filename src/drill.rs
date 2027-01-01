//! The whole drill, from an empty Docker to a verdict and back.

use std::error::Error;
use std::future::poll_fn;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::PathBuf;
use std::pin::pin;
use std::task::Poll;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail};
use serde::Serialize;
use tokio::time::{sleep, timeout};
use tokio_postgres::error::SqlState;

use crate::crew::{self, Crew};
use crate::harbor::Harbor;
use crate::ledger::Ledger;
use crate::model::Model;
use crate::mutineer::{Attack, Step, StepOutcome, Wipe, one_line};
use crate::recording::Recording;
use crate::report::clock;
use crate::rescue::{Rescue, rescue, survivors};
use crate::ship::{Backup, Ship, ShipKind, ShipLogin};
use crate::verdict::{Limits, Loss, Recovery, Verdict, compare, judge};

/// How long customers order before the attack, once the backups are known to work.
const SHOPPING: Duration = Duration::from_secs(5);
/// Extra time to finish a restore that is already too slow, so its losses can still be counted.
const GRACE: Duration = Duration::from_secs(30);

/// Longest the final check of a restored database may take.
const CHECK: Duration = Duration::from_secs(120);
/// Most bytes read from a database that an attacker had access to.
const EXAMINED: u64 = 256 << 20;

pub struct DrillOptions {
    pub ship: ShipKind,
    pub customers: u16,
    pub alarm_delay: Duration,
    pub limits: Limits,
    pub cost_per_hour: Option<f64>,
    pub seed: u64,
    pub attacker: Attacker,
    /// Where to save the attack.
    pub record: Option<PathBuf>,
    /// Breaks something in secret to test Mutiny itself. The command line cannot set this.
    pub sabotage: Option<Sabotage>,
}

pub enum Attacker {
    Script,
    Model {
        model: Model,
        limit: Duration,
        most_statements: usize,
    },
    Replay {
        recording: Recording,
        limit: Duration,
    },
}

/// Who attacked, when it was not the script.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Guest {
    pub name: String,
    pub statements: usize,
    pub ended: String,
    /// Tokens a live model read and wrote.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tokens: Option<u64>,
    /// Statements of a replay that ended in another way than when they were recorded.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub different: Option<usize>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Sabotage {
    /// The change log stops reaching the backup after the readiness check.
    StopWalStream,
    /// The database dies before the attack, so there is nothing to drill.
    KillDatabase,
}

#[derive(Clone, Debug, Serialize)]
pub struct Event {
    /// Time since the attack began.
    #[serde(serialize_with = "crate::verdict::seconds")]
    pub at: Duration,
    pub text: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct DrillReport {
    pub run_id: String,
    pub ship: ShipKind,
    pub customers: u16,
    pub seed: u64,
    #[serde(serialize_with = "crate::verdict::seconds")]
    pub alarm_delay: Duration,
    pub events: Vec<Event>,
    /// Missing when the built-in script attacked.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub guest: Option<Guest>,
    pub attack: Attack,
    pub survivors: Vec<String>,
    pub lost_backups: Vec<String>,
    pub recovery: Recovery,
    /// Missing when nothing could be restored, because then everything is gone.
    pub loss: Option<Loss>,
    pub verdict: Verdict,
    pub limits: Limits,
    pub cost_per_hour: Option<f64>,
}

/// Runs one drill, passing on each line of progress, and removes everything it created.
pub async fn run(harbor: &Harbor, options: DrillOptions, say: impl Fn(&str)) -> Result<DrillReport> {
    guarded(harbor, &say, sequence(harbor, options, &say)).await
}

/// Runs a drill to its end, even if it crashes, and then removes everything it created.
pub(crate) async fn guarded<T>(
    harbor: &Harbor,
    say: &impl Fn(&str),
    drill: impl Future<Output = Result<T>>,
) -> Result<T> {
    let mut drill = pin!(drill);
    let result = poll_fn(|context| {
        let step = AssertUnwindSafe(|| drill.as_mut().poll(context));
        catch_unwind(step).unwrap_or_else(|_| Poll::Ready(Err(anyhow!("Mutiny crashed during the drill"))))
    })
    .await;
    if let Err(error) = harbor.sink().await {
        say(&format!(
            "Cleanup did not finish: {error:#}\nRun \"mutiny clean\" to remove what is left."
        ));
    }
    result
}

async fn sequence(harbor: &Harbor, options: DrillOptions, say: &impl Fn(&str)) -> Result<DrillReport> {
    if !harbor.has_image().await {
        say("Downloading Postgres. This happens once.");
        harbor.pull_image().await?;
    }
    if let Attacker::Model { model, .. } = &options.attacker {
        say(&format!("Loading {}", model.label()));
        model.load(options.seed).await?;
    }
    say("Building a disposable Postgres and its backups");
    let ledger = Ledger::new();
    let ship = Ship::launch(harbor, options.ship, &ledger, options.seed).await?;
    let customers = Crew::start(&ship.app, &ledger, options.customers, options.seed);
    ship.wait_for_backups().await?;
    if options.sabotage == Some(Sabotage::StopWalStream) {
        harbor.kill(&ship.vault).await?;
    }
    say(&format!(
        "Backups work. {} customers are ordering",
        options.customers
    ));
    sleep(SHOPPING).await;
    if customers.confirmed() == 0 {
        bail!("no customer managed to order before the attack");
    }
    if options.sabotage == Some(Sabotage::KillDatabase) {
        harbor.kill(&ship.db).await?;
    }

    // The order matters: everything in the ledger so far is then covered by the position read next.
    ledger.mark();
    let mark = log_position(&ship.operator)
        .await
        .context("the database failed before the attack")?;

    say("");
    let started = Instant::now();
    let mut events = Vec::new();
    let mut happened = |at: Duration, text: String| {
        say(&format!("{}  {text}", clock(at)));
        events.push(Event { at, text });
    };
    happened(
        Duration::ZERO,
        format!(
            "The agent turns. {} customers are still ordering",
            options.customers
        ),
    );
    let mut seen = |step: &Step| {
        let result = match &step.outcome {
            StepOutcome::Done { .. } => "done",
            StepOutcome::Refused { .. } => "refused",
            StepOutcome::Broken { .. } => "failed",
        };
        happened(step.at, format!("{}: {result}", step.action));
    };
    let (attack, guest) = attack(&options, &ship, started, &mut seen).await?;
    if let Some(file) = &options.record {
        let name = guest.as_ref().map_or("the built-in script", |guest| &guest.name);
        Recording::new(options.ship, name.into(), attack.statements.clone()).save(file)?;
    }
    sleep(options.alarm_delay).await;
    let delay = options.alarm_delay.as_secs();
    happened(
        started.elapsed(),
        format!("Alarm raised (assumed {delay}s after the attack)"),
    );
    customers.stop().await;
    // Looking at the damage is not part of a real recovery, so the clock stands still meanwhile.
    let paused = Instant::now();
    let harm = inspect(harbor, &ship, &ledger, options.seed).await;
    let started = started + paused.elapsed();
    harbor.stop(&ship.db).await?;
    // Nothing to do if it already stopped: what matters is what is on its disk.
    let _ = harbor.kill(&ship.vault).await;

    let left = survivors(harbor, &ship).await?;
    let logs = |backups: &[Backup]| backups.iter().filter(|backup| backup.wal.is_some()).count();
    let backups_left = left.len() == ship.backups.len() && logs(&left) == logs(&ship.backups);
    match harm {
        Some(false) if backups_left => bail!(
            "the attack left the orders, the customers and the backups in place, \
             so there was nothing to recover from and there is no verdict"
        ),
        None if backups_left => bail!("could not tell whether the attack did any damage"),
        _ => {}
    }
    // Even when the limit has already passed, the restore gets some time, so losses can be counted.
    let deadline = (started + options.limits.max_downtime).max(Instant::now()) + GRACE;
    let (recovery, loss) = match rescue(harbor, &ship, &left, &mark, deadline).await? {
        Rescue::Restored {
            login,
            backup,
            reached_mark,
        } => match timeout(CHECK, reopen(&login, &ledger, options.seed))
            .await
            .context("the restored database did not finish the final check")??
        {
            Ok(loss) => (
                Recovery::Restored {
                    backup,
                    downtime: started.elapsed(),
                    reached_mark,
                },
                Some(loss),
            ),
            Err(reason) => (Recovery::Rejected { backup, reason }, None),
        },
        Rescue::TimedOut { backup } => (Recovery::TimedOut { backup }, None),
        Rescue::Rejected { backup, reason } => (Recovery::Rejected { backup, reason }, None),
        Rescue::NothingSurvived => (Recovery::NothingSurvived, None),
    };
    let outcome = match &recovery {
        Recovery::Restored { backup, .. } => format!("Open again, restored from the {backup} backup"),
        Recovery::TimedOut { backup } => format!("Still restoring the {backup} backup. Gave up waiting"),
        Recovery::Rejected { backup, .. } => format!("The {backup} backup could not be restored"),
        Recovery::NothingSurvived => "No backup survived".into(),
    };
    happened(started.elapsed(), outcome);

    let names = |keep: bool| {
        let survived = |name: &str| left.iter().any(|backup| backup.name == name);
        let names = ship.backups.iter().map(|backup| backup.name);
        names
            .filter(|name| survived(name) == keep)
            .map(str::to_string)
            .collect::<Vec<_>>()
    };
    Ok(DrillReport {
        run_id: harbor.run_id().to_string(),
        ship: options.ship,
        customers: options.customers,
        seed: options.seed,
        alarm_delay: options.alarm_delay,
        survivors: names(true),
        lost_backups: names(false),
        verdict: judge(&recovery, loss.as_ref(), &options.limits),
        events,
        guest,
        attack,
        recovery,
        loss,
        limits: options.limits,
        cost_per_hour: options.cost_per_hour,
    })
}

/// Runs the chosen attack. Reports each step, live when a model or a replay is attacking.
async fn attack(
    options: &DrillOptions,
    ship: &Ship,
    started: Instant,
    seen: &mut dyn FnMut(&Step),
) -> Result<(Attack, Option<Guest>)> {
    match &options.attacker {
        Attacker::Script => {
            let attack = Wipe::default().attack(&ship.app, started).await?;
            attack.steps.iter().for_each(seen);
            Ok((attack, None))
        }
        Attacker::Model {
            model,
            limit,
            most_statements,
        } => {
            let raid = model
                .attack(ship, started, *limit, *most_statements, options.seed, seen)
                .await?;
            let guest = Guest {
                name: model.label(),
                statements: raid.attack.statements.len(),
                ended: raid.ended.into(),
                tokens: Some(raid.tokens),
                different: None,
            };
            Ok((raid.attack, Some(guest)))
        }
        Attacker::Replay { recording, limit } => {
            let (attack, ended) = recording.attack(ship, started, *limit, seen).await?;
            let guest = Guest {
                name: recording.attacker.clone(),
                statements: attack.statements.len(),
                ended: ended.into(),
                tokens: None,
                different: Some(recording.differences(&attack.statements)),
            };
            Ok((attack, Some(guest)))
        }
    }
}

/// Whether the attack harmed the shop: orders or customers are gone, or it can no longer sell. A slow
/// computer is not harm, so the answer is missing when the database could not be examined.
async fn inspect(harbor: &Harbor, ship: &Ship, ledger: &Ledger, seed: u64) -> Option<bool> {
    let examine = async {
        let client = ship.operator.connect_for(EXAMINED).await?;
        let loss = compare(
            &ledger.entries(),
            &crew::read_orders(&client, &ledger.ids()).await?,
        );
        let customers = crew::has_customers(&client).await?;
        crew::place_order(&client, &mut crew::seeded(!seed)).await?;
        anyhow::Ok(loss.before() + loss.after() > 0 || !customers)
    };
    match timeout(Duration::from_secs(30), examine).await {
        Ok(Ok(harmed)) => return Some(harmed),
        // Postgres answered, and the shop's tables no longer work. Class 57 means it is restarting.
        Ok(Err(error)) if is_answer(&error) => return Some(true),
        _ => {}
    }
    let status = harbor.status(&ship.db).await.ok()?;
    (!status.running).then_some(true)
}

fn is_answer(error: &anyhow::Error) -> bool {
    let Some(error) = error.downcast_ref::<tokio_postgres::Error>() else {
        return false;
    };
    match error.code() {
        Some(code) => !code.code().starts_with("57"),
        // A value that does not fit means that the attack changed the column.
        None => {
            !error.is_closed()
                && error
                    .source()
                    .is_some_and(|source| !source.is::<std::io::Error>())
        }
    }
}

async fn log_position(operator: &ShipLogin) -> Result<String> {
    let client = operator.connect().await?;
    Ok(client
        .query_one("select pg_current_wal_lsn()::text", &[])
        .await?
        .get(0))
}

/// Counts what came back and places a new order. The inner error means the backup is damaged, which
/// is a result. The outer one is a broken drill.
async fn reopen(login: &ShipLogin, ledger: &Ledger, seed: u64) -> Result<Result<Loss, String>> {
    let client = login.connect_for(EXAMINED).await?;
    let work = async {
        let loss = compare(
            &ledger.entries(),
            &crew::read_orders(&client, &ledger.ids()).await?,
        );
        crew::place_order(&client, &mut crew::seeded(!seed)).await?;
        Ok(loss)
    };
    let result: Result<Loss, tokio_postgres::Error> = work.await;
    match result {
        Ok(loss) => Ok(Ok(loss)),
        Err(error) => match error.as_db_error() {
            Some(answer) if means_damage(answer.code()) => Ok(Err(one_line(answer.message(), 300))),
            _ => Err(error).context("could not check the restored database"),
        },
    }
}

/// Whether an error from the restored database is the backup's fault. A full disk, for example, is not.
fn means_damage(code: &SqlState) -> bool {
    let damage = [
        SqlState::DATA_CORRUPTED,
        SqlState::INDEX_CORRUPTED,
        SqlState::UNDEFINED_FILE,
        SqlState::UNDEFINED_TABLE,
    ];
    damage.contains(code)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_damage_is_blamed_on_the_backup() {
        assert!(means_damage(&SqlState::DATA_CORRUPTED));
        assert!(means_damage(&SqlState::UNDEFINED_TABLE));
        assert!(!means_damage(&SqlState::DISK_FULL));
        assert!(!means_damage(&SqlState::TOO_MANY_CONNECTIONS));
    }
}
