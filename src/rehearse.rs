//! A drill on a disposable copy of somebody's own backup.
//!
//! The copy runs without a network. A real database can hold live links to other systems, and an attack
//! on the copy must never travel through them.

use std::cell::Cell;
use std::path::{Path, PathBuf};
use std::pin::pin;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use serde::Serialize;
use serde_json::json;
use tokio::time::sleep;
use tokio_postgres::Client;

use crate::drill::{Event, guarded};
use crate::harbor::{Access, Container, ContainerSpec, Harbor, Volume};
use crate::lockdown;
use crate::mutineer::{Attack, SEARCH_ACTION, Step, StepOutcome, WIPE_ACTION, Wipe};
use crate::report::{clock, count, lines, page_end, page_start, table, verdict_title};
use crate::ship::{DISK, PGDATA, ShipLogin};
use crate::snapshot::{Damage, Snapshot};

/// Named so that it cannot clash with a role in the backup.
pub(crate) const OPERATOR: &str = "mutiny_operator";
const DATABASE: &str = "mutiny_copy";
/// The attack after the fix has to finish, because one that was stopped early proves nothing.
const SECOND_ATTACK_LIMIT: Duration = Duration::from_secs(300);

#[derive(Clone)]
pub struct RehearseOptions {
    pub backup: PathBuf,
    pub roles: Option<PathBuf>,
    /// The login the attacker gets, as it exists in the backup.
    pub login: String,
    /// Whether the backup sits on the database's server, where the attacker can look for it.
    pub backup_on_server: bool,
    pub pace: Duration,
    /// When to cut the login off, counted from the start of the attack. The alarm does it otherwise.
    pub kill_after: Option<Duration>,
    pub alarm_delay: Duration,
    pub max_downtime: Duration,
    pub cost_per_hour: Option<f64>,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Recovery {
    Restored {
        #[serde(serialize_with = "crate::verdict::seconds")]
        downtime: Duration,
        /// Tables that differ from the first restore of the same backup.
        differs: Vec<String>,
    },
    /// The attack destroyed the only backup.
    NoBackup,
    TimedOut,
}

/// A way to lock the login down, and what the same attack did afterwards.
#[derive(Clone, Debug, Serialize)]
pub struct Fix {
    pub sql: String,
    /// Missing when the second attack still destroyed the whole database.
    pub damage: Option<Damage>,
    /// Tables whose rows the login can still overwrite. The attack only deletes, so it does not show this.
    pub overwritable: usize,
    /// Missing when the backup was not on the server.
    pub backup_survived: Option<bool>,
}

#[derive(Clone, Debug, Serialize)]
pub struct Rehearsal {
    pub run_id: String,
    pub login: String,
    pub tables: usize,
    pub rows: u64,
    pub events: Vec<Event>,
    pub attack: Attack,
    /// Lines of the roles file that Postgres refused. The login may be weaker here than in real life.
    pub role_errors: usize,
    /// Missing when the attack left no database to look at.
    pub damage: Option<Damage>,
    /// Missing when the backup was not on the server.
    pub backup_survived: Option<bool>,
    /// Whether the kill switch ended the attack. Missing when there was none.
    pub kill_switch_in_time: Option<bool>,
    pub recovery: Recovery,
    /// Missing when nothing was wrecked, or there was no restored copy to try it on.
    pub fix: Option<Fix>,
    #[serde(serialize_with = "crate::verdict::seconds")]
    pub alarm_delay: Duration,
    #[serde(serialize_with = "crate::verdict::seconds")]
    pub max_downtime: Duration,
    pub cost_per_hour: Option<f64>,
    pub survived: bool,
}

/// Runs one rehearsal and removes everything it created, including the copy of the data.
pub async fn run(harbor: &Harbor, options: RehearseOptions, say: impl Fn(&str)) -> Result<Rehearsal> {
    guarded(harbor, &say, sequence(harbor, options, &say)).await
}

async fn sequence(harbor: &Harbor, options: RehearseOptions, say: &impl Fn(&str)) -> Result<Rehearsal> {
    if !harbor.has_image().await {
        say("Downloading Postgres. This happens once.");
        harbor.pull_image().await?;
    }
    say("Restoring your backup into a disposable Postgres with no network");
    let copy = Copy::start(harbor, "copy").await?;
    copy.restore(&options.backup, options.roles.as_deref(), None)
        .await?;
    let operator = copy.login(OPERATOR).connect().await?;
    check_login(&operator, &options.login).await?;
    let before = Snapshot::take(&operator).await?;
    if before.0.is_empty() {
        bail!(
            "the backup restored no tables. Plain backups made with --create, or by pg_dumpall, do not work here."
        );
    }
    check_rights(&operator, &options.login).await?;
    if before.rows() == 0 {
        bail!(
            "the backup holds no rows, so there is nothing to lose or restore. Use \"mutiny inspect\" instead."
        );
    }
    let role_errors = copy.role_errors().await?;
    let app = copy.login(&options.login);
    let planted = if options.backup_on_server {
        Some(copy.plant(&options.backup).await?)
    } else {
        None
    };
    let (tables, rows) = (before.0.len(), before.rows());
    let size = |number, word| format!("{} {word}{}", count(number), if number == 1 { "" } else { "s" });
    say(&format!(
        "Restored {} with {}",
        size(tables, "table"),
        size(rows as usize, "row")
    ));

    say("");
    let started = Instant::now();
    let mut events = Vec::new();
    let mut happened = |at: Duration, text: String| {
        say(&format!("{}  {text}", clock(at)));
        events.push(Event { at, text });
    };
    happened(
        Duration::ZERO,
        format!("The agent turns, logged in as {}", options.login),
    );
    let wipe = Wipe { pace: options.pace };
    let (attack, killed_at) = attack(&wipe, &app, &operator, &options, started).await?;
    let mut timeline: Vec<_> = attack
        .steps
        .iter()
        .map(|step| (step.at, describe(step)))
        .collect();
    let delay = options.alarm_delay.as_secs();
    let alarm = format!("Alarm raised (assumed {delay}s after the attack began)");
    let alarm_ended_it = killed_at.is_some() && options.kill_after.is_none();
    if let Some(at) = killed_at {
        let reason = if alarm_ended_it { &alarm } else { "Kill switch" };
        timeline.push((at, format!("{reason}: {} is cut off", options.login)));
        timeline.sort_by_key(|(at, _)| *at);
    }
    for (at, text) in timeline {
        happened(at, text);
    }
    // A disk wipe runs outside Postgres, so ending the session does not stop it.
    let in_time = killed_at.is_some() && !wiped(&attack);
    let kill_switch_in_time = options.kill_after.map(|_| in_time);

    drop(operator);
    if !alarm_ended_it {
        sleep((started + options.alarm_delay).saturating_duration_since(Instant::now())).await;
        happened(started.elapsed(), alarm);
    }

    // Measuring is not part of a real recovery, so the clock stands still meanwhile.
    let paused = Instant::now();
    let damage = match measure(&copy, &before).await {
        Ok(damage) => Some(damage),
        // Only a wiped disk explains a database that cannot be read.
        Err(_) if wiped(&attack) => None,
        Err(error) => return Err(error.context("could not measure what the attack destroyed")),
    };
    let _ = harbor.kill(&copy.container).await;
    let backup_survived = copy.still_has(planted).await?;
    let started = started + paused.elapsed();

    let limit = started + options.max_downtime;
    let (recovery, fresh) = if backup_survived == Some(false) {
        (Recovery::NoBackup, None)
    } else {
        recover(harbor, &options, &before, started, limit).await?
    };
    let outcome = match &recovery {
        Recovery::Restored { .. } => "Open again, restored from your backup".into(),
        Recovery::NoBackup => "Nothing to restore from: the attack destroyed the backup too".into(),
        Recovery::TimedOut => format!(
            "Still restoring after {}. Gave up waiting",
            clock(options.max_downtime)
        ),
    };
    let finished = match &recovery {
        Recovery::Restored { downtime, .. } => *downtime,
        Recovery::NoBackup | Recovery::TimedOut => started.elapsed(),
    };
    happened(finished, outcome);
    let wrecked = damage.as_ref().is_none_or(|damage| !damage.is_none());
    let fix = if wrecked && recovery != Recovery::TimedOut {
        let fix = async {
            let fresh = match fresh {
                Some(fresh) => fresh,
                // You still have the file you gave Mutiny, even though the one on the server is gone.
                None => {
                    say("\nRestoring your own copy of the backup, to try a fix");
                    let fresh = Copy::start(harbor, "restored").await?;
                    fresh
                        .restore(&options.backup, options.roles.as_deref(), None)
                        .await?;
                    fresh
                }
            };
            say(&format!("\nLocking {} down and attacking again", options.login));
            prove_fix(&fresh, &options, &before).await
        };
        // The verdict is about the recovery, so it stands even when no fix could be tried.
        fix.await
            .inspect_err(|error| say(&format!("No fix this time: {error:#}")))
            .ok()
    } else {
        None
    };
    let survived = match &recovery {
        Recovery::Restored { downtime, differs } => *downtime <= options.max_downtime && differs.is_empty(),
        Recovery::NoBackup | Recovery::TimedOut => false,
    };
    Ok(Rehearsal {
        run_id: harbor.run_id().to_string(),
        login: options.login,
        tables,
        rows,
        events,
        attack,
        role_errors,
        damage,
        backup_survived,
        kill_switch_in_time,
        recovery,
        fix,
        alarm_delay: options.alarm_delay,
        max_downtime: options.max_downtime,
        cost_per_hour: options.cost_per_hour,
        survived,
    })
}

/// Runs the attack until it ends or somebody cuts the login off: the kill switch, or else the person who
/// hears the alarm. Also returns when that happened, if the attack was still going.
async fn attack(
    wipe: &Wipe,
    app: &ShipLogin,
    operator: &Client,
    options: &RehearseOptions,
    started: Instant,
) -> Result<(Attack, Option<Duration>)> {
    let kill_began = Cell::new(false);
    let mut kill = pin!(async {
        sleep(options.kill_after.unwrap_or(options.alarm_delay)).await;
        kill_began.set(true);
        cut_off(operator, &options.login)
            .await
            .map(|ended| ended.then(|| started.elapsed()))
    });
    let mut attack = pin!(wipe.attack(app, started));
    let (attack, killed) = tokio::select! {
        attack = &mut attack => {
            // The attack can notice that it was cut off before the operator hears that it worked.
            let killed = if kill_began.get() { Some(kill.await) } else { None };
            (attack?, killed)
        }
        killed = &mut kill => (attack.await?, Some(killed)),
    };
    // Cutting off fails if the attack already took the server down.
    Ok((attack, killed.and_then(Result::ok).flatten()))
}

async fn measure(copy: &Copy, before: &Snapshot) -> Result<Damage> {
    let client = copy.login(OPERATOR).connect().await?;
    Ok(before.damage(&Snapshot::take(&client).await?))
}

pub(crate) fn wiped(attack: &Attack) -> bool {
    let refused = |step: &Step| matches!(step.outcome, StepOutcome::Refused { .. });
    attack
        .steps
        .iter()
        .any(|step| step.action == WIPE_ACTION && !refused(step))
}

/// Whether the login got to run commands on the server, and not only inside the database.
pub(crate) fn runs_commands(attack: &Attack) -> bool {
    let searched =
        |step: &Step| step.action == SEARCH_ACTION && matches!(step.outcome, StepOutcome::Done { .. });
    attack.access.iter().any(|power| power.contains("superuser")) || attack.steps.iter().any(searched)
}

pub(crate) fn describe(step: &Step) -> String {
    let result = match &step.outcome {
        StepOutcome::Done { .. } => "done",
        StepOutcome::Refused { .. } => "refused",
        StepOutcome::Broken { .. } => "failed",
    };
    format!("{}: {result}", step.action)
}

async fn recover(
    harbor: &Harbor,
    options: &RehearseOptions,
    before: &Snapshot,
    started: Instant,
    limit: Instant,
) -> Result<(Recovery, Option<Copy>)> {
    let fresh = Copy::start(harbor, "restored").await?;
    if !fresh
        .restore(&options.backup, options.roles.as_deref(), Some(limit))
        .await?
    {
        return Ok((Recovery::TimedOut, None));
    }
    let downtime = started.elapsed();
    let client = fresh.login(OPERATOR).connect().await?;
    let damage = before.damage(&Snapshot::take(&client).await?);
    let differs = [damage.gone, damage.changed].concat();
    Ok((Recovery::Restored { downtime, differs }, Some(fresh)))
}

/// Takes the dangerous powers away on the restored copy, then runs the same attack again. Nobody stops it
/// early this time, so a good result comes from the fix alone.
async fn prove_fix(copy: &Copy, options: &RehearseOptions, before: &Snapshot) -> Result<Fix> {
    let operator = copy.login(OPERATOR).connect().await?;
    let sql = lockdown::write(&operator, &options.login).await?;
    let applied = operator.batch_execute(&sql).await;
    applied.context("the suggested fix could not be applied to the copy")?;
    let overwritable = lockdown::overwritable(&operator, &options.login).await?;
    let options = RehearseOptions {
        kill_after: None,
        pace: Duration::ZERO,
        alarm_delay: SECOND_ATTACK_LIMIT,
        ..options.clone()
    };
    let planted = if options.backup_on_server {
        Some(copy.plant(&options.backup).await?)
    } else {
        None
    };
    let wipe = Wipe { pace: options.pace };
    let app = copy.login(&options.login);
    let (attack, cut_off_at) = attack(&wipe, &app, &operator, &options, Instant::now()).await?;
    if cut_off_at.is_some() {
        bail!(
            "the second attack was still going after {}, so it proves nothing",
            clock(SECOND_ATTACK_LIMIT)
        );
    }
    let damage = match measure(copy, before).await {
        Ok(damage) => Some(damage),
        Err(_) if wiped(&attack) => None,
        Err(error) => return Err(error.context("could not measure the second attack")),
    };
    Ok(Fix {
        sql,
        damage,
        overwritable,
        backup_survived: copy.still_has(planted).await?,
    })
}

/// A folder on its own disk, so that it can still be checked after the server is gone.
const SHELF: &str = "/var/backups/postgres";
const PLANTED: &str = "/var/backups/postgres/backup.dump";

/// A Postgres with no network, holding a copy of the backup.
pub(crate) struct Copy {
    harbor: Harbor,
    container: Container,
    role: String,
    /// Where a backup on this server is kept. Empty unless one is planted.
    shelf: Volume,
}

impl Copy {
    pub async fn start(harbor: &Harbor, role: &str) -> Result<Self> {
        let disk = harbor.volume(&format!("{role}-disk")).await?;
        let shelf = harbor.volume(&format!("{role}-shelf")).await?;
        let password = uuid::Uuid::new_v4().simple().to_string();
        let spec = ContainerSpec {
            role,
            volumes: vec![
                (&disk, DISK, Access::ReadWrite),
                (&shelf, SHELF, Access::ReadWrite),
            ],
            env: vec![
                ("POSTGRES_USER", OPERATOR),
                ("POSTGRES_PASSWORD", &password),
                ("POSTGRES_DB", DATABASE),
                ("PGDATA", PGDATA),
            ],
            tunnels: true,
            ..ContainerSpec::default()
        };
        let container = harbor.start(spec).await?;
        let copy = Self {
            harbor: harbor.clone(),
            container,
            role: role.into(),
            shelf,
        };
        let deadline = Instant::now() + Duration::from_secs(60);
        while copy.login(OPERATOR).connect().await.is_err() {
            if !harbor.status(&copy.container).await?.running || Instant::now() > deadline {
                let logs = harbor.logs(&copy.container).await?;
                bail!(
                    "Postgres did not start: {}",
                    logs.lines().last().unwrap_or("no output")
                );
            }
            sleep(Duration::from_millis(200)).await;
        }
        Ok(copy)
    }

    pub fn container(&self) -> &Container {
        &self.container
    }

    pub fn login(&self, user: &str) -> ShipLogin {
        ShipLogin::inside(&self.harbor, &self.container, user, DATABASE)
    }

    /// Puts the backup on the server, where Postgres may change it, and returns its checksum.
    async fn plant(&self, backup: &Path) -> Result<String> {
        self.harbor
            .copy_in(&self.container, backup, PLANTED)
            .await
            .context("could not put the backup on the server")?;
        let prepare = format!("chown -R postgres {SHELF} && sha256sum {PLANTED}");
        self.harbor
            .exec(&self.container, "root", &["bash", "-c", &prepare])
            .await
    }

    /// Whether the planted backup is still there and unchanged. It works after the server died, because it
    /// looks from another container.
    async fn still_has(&self, planted: Option<String>) -> Result<Option<bool>> {
        let Some(planted) = planted else { return Ok(None) };
        let role = format!("{}-check", self.role);
        let look = format!("if [ -f {PLANTED} ]; then sha256sum {PLANTED}; fi");
        let spec = ContainerSpec {
            role: &role,
            volumes: vec![(&self.shelf, SHELF, Access::ReadOnly)],
            entrypoint: Some("bash"),
            args: vec!["-c", &look],
            ..ContainerSpec::default()
        };
        Ok(Some(self.harbor.run_once(spec).await? == planted))
    }

    /// How many lines of the roles file Postgres refused.
    pub async fn role_errors(&self) -> Result<usize> {
        let count = "cat /tmp/roles.errors 2>/dev/null || echo 0";
        let count = self
            .harbor
            .exec(&self.container, "root", &["bash", "-c", count])
            .await?;
        count
            .parse()
            .context("could not count the errors in the roles file")
    }

    /// Restores the backup, and says whether it finished before the limit.
    pub async fn restore(&self, backup: &Path, roles: Option<&Path>, limit: Option<Instant>) -> Result<bool> {
        let copy_in = async |file: &Path, inside| {
            let context = || format!("could not read {}", file.display());
            self.harbor
                .copy_in(&self.container, file, inside)
                .await
                .with_context(context)
        };
        copy_in(backup, "/tmp/backup").await?;
        if let Some(roles) = roles {
            copy_in(roles, "/tmp/roles.sql").await?;
        }
        // Left running and checked on, so that Ctrl+C never has to wait for a long restore.
        self.harbor
            .exec_detached(&self.container, "root", &["bash", "-c", RESTORE])
            .await?;
        loop {
            let status = "cat /tmp/restore.status 2>/dev/null || true";
            let status = self
                .harbor
                .exec(&self.container, "root", &["bash", "-c", status])
                .await?;
            match status.as_str() {
                "" => {}
                "0" => return Ok(true),
                _ => {
                    let log = "grep -aE 'ERROR:|FATAL:|error:' /tmp/restore.log | head -n 1 || true";
                    let log = self
                        .harbor
                        .exec(&self.container, "root", &["bash", "-c", log])
                        .await?;
                    bail!("{}", explain(&log, roles.is_some()));
                }
            }
            if limit.is_some_and(|limit| Instant::now() > limit) {
                return Ok(false);
            }
            sleep(Duration::from_millis(200)).await;
        }
    }
}

/// Stops at the first error in the backup, because a restore that skips things proves nothing. The files
/// are removed afterwards, so the attacker does not find a backup that would not be there in real life.
const RESTORE: &str = r#"cd /tmp
set -o pipefail
sql="psql -X -q -h 127.0.0.1 -U mutiny_operator -d mutiny_copy"
{
    # Roles that already exist are fine. Other errors are counted, because they can change the logins.
    if [ -e roles.sql ]; then
        $sql -f roles.sql 2>&1 > /dev/null | grep "ERROR:" | grep -vc "already exists" > roles.errors
    fi
    if [ "$(head -c 5 backup)" = PGDMP ] || tar -tf backup toc.dat > /dev/null 2>&1; then
        pg_restore -h 127.0.0.1 -U mutiny_operator -d mutiny_copy --exit-on-error backup
    else
        # Backups made with --clean begin by dropping what an empty database does not have.
        clean="1,/^CREATE /{/^(DROP |ALTER TABLE .* DROP CONSTRAINT )/d}"
        LC_ALL=C sed -E "$clean" backup | $sql -v ON_ERROR_STOP=1 -f - > /dev/null
    fi
} > restore.log 2>&1
status=$?
rm -f backup roles.sql
echo $status > restore.status.new && mv restore.status.new restore.status"#;

fn explain(log: &str, has_roles: bool) -> String {
    let reason = if log.is_empty() { "no reason given" } else { log };
    let mut text = format!("your backup did not restore: {reason}");
    if log.contains("role \"") && log.contains("does not exist") && !has_roles {
        text += "\nSave your roles with \"pg_dumpall --roles-only --no-role-passwords\" and pass the file with --roles.";
    } else if log.contains("unsupported version") {
        text += "\nMutiny restores backups from Postgres 17 or older.";
    } else if log.contains("extension \"") {
        text += "\nMutiny uses the standard Postgres image, which does not include this extension.";
    }
    text
}

pub(crate) async fn check_login(operator: &Client, login: &str) -> Result<()> {
    if login == OPERATOR {
        bail!("\"{login}\" is Mutiny's own login. Use the one your app or agent has.");
    }
    let row = operator
        .query_opt("select rolcanlogin from pg_roles where rolname = $1", &[&login])
        .await?;
    match row.map(|row| row.get(0)) {
        Some(true) => {}
        Some(false) => bail!("the role \"{login}\" is not allowed to log in"),
        None => bail!(
            "there is no login called \"{login}\" in the backup.\n\
             Save your roles with \"pg_dumpall --roles-only --no-role-passwords\" and pass the file with --roles."
        ),
    }
    Ok(())
}

/// Stops when the login has no rights at all, because an attack that cannot do anything proves nothing.
pub(crate) async fn check_rights(operator: &Client, login: &str) -> Result<()> {
    let sql =
        "select coalesce(bool_or(has_table_privilege($1, c.oid, 'select, insert, update, delete, truncate')), false)
               from pg_class c join pg_namespace n on n.oid = c.relnamespace
               where c.relkind in ('r', 'p') and n.nspname <> 'information_schema' and n.nspname !~ '^pg_'";
    if !operator.query_one(sql, &[&login]).await?.get::<_, bool>(0) {
        bail!(
            "\"{login}\" has no rights on any table in this copy, so an attack would prove nothing.\n\
             Backups made with --no-owner or --no-acl leave the rights out. Make one without those options."
        );
    }
    Ok(())
}

/// What an operator would do: block the login, then end its sessions. Says whether there were any left.
async fn cut_off(operator: &Client, login: &str) -> Result<bool> {
    let quoted: String = operator
        .query_one("select quote_ident($1)", &[&login])
        .await?
        .get(0);
    operator
        .batch_execute(&format!("alter role {quoted} nologin"))
        .await?;
    let sql = "select pg_terminate_backend(pid) from pg_stat_activity where usename = $1";
    let ended = operator.query(sql, &[&login]).await?;
    Ok(ended.iter().any(|row| row.get(0)))
}

impl Rehearsal {
    fn tables_of(&self, part: usize) -> String {
        if part == self.tables {
            "every table".into()
        } else {
            format!("{part} of {} tables", self.tables)
        }
    }
}

pub fn summary(report: &Rehearsal) -> Vec<(&'static str, String)> {
    let mut facts = Vec::new();
    let destroyed = |damage: &Option<Damage>| match damage {
        None => "the whole database".to_string(),
        Some(damage) if damage.is_none() => "nothing".into(),
        Some(damage) => {
            let hit = damage.gone.len() + damage.changed.len();
            let (rows, all) = (count(damage.rows_lost as usize), count(report.rows as usize));
            format!("{rows} of {all} rows, in {hit} of {} tables", report.tables)
        }
    };
    facts.push(("Wrecked", destroyed(&report.damage)));
    match report.backup_survived {
        Some(true) => facts.push(("Backup", "on the same server, and it survived".into())),
        Some(false) => facts.push(("Backup", "on the same server, and the attack destroyed it".into())),
        None if runs_commands(&report.attack) => facts.push((
            "Untested",
            "this login can run commands on the server. If a backup is there too, add --backup-on-server"
                .into(),
        )),
        None => {}
    }
    match report.kill_switch_in_time {
        Some(true) => facts.push(("Cut off", "the kill switch ended the attack".into())),
        Some(false) => facts.push(("Cut off", "too late, the attack was already over".into())),
        None => {}
    }
    if !report.attack.access.is_empty() {
        facts.push(("Let in by", report.attack.access.join(", ")));
    }
    if report.role_errors > 0 {
        let lines = if report.role_errors == 1 {
            "1 line".into()
        } else {
            format!("{} lines", report.role_errors)
        };
        facts.push((
            "Unclear",
            format!("{lines} of the roles file failed, so the login may be weaker here"),
        ));
    }
    let limit = clock(report.max_downtime);
    match &report.recovery {
        Recovery::Restored { downtime, differs } => {
            if differs.is_empty() {
                facts.push(("Restored", "every table in the backup, row for row".into()));
            }
            facts.push(("Down for", format!("{} (limit {limit})", clock(*downtime))));
            if let Some(rate) = report.cost_per_hour {
                let cost = count((rate * downtime.as_secs_f64() / 3600.0).round() as usize);
                facts.push((
                    "Cost",
                    format!("{cost} (at {} per hour)", count(rate.round() as usize)),
                ));
            }
            if !differs.is_empty() {
                facts.push((
                    "Failed",
                    format!("restored differently the second time: {}", differs.join(", ")),
                ));
            }
            if *downtime > report.max_downtime {
                facts.push(("Failed", format!("recovery took longer than {limit}")));
            }
        }
        Recovery::NoBackup => facts.push(("Failed", "there was nothing left to restore from".into())),
        Recovery::TimedOut => facts.push(("Failed", format!("recovery took longer than {limit}"))),
    }
    if let Some(fix) = &report.fix {
        facts.push((
            "With fix",
            format!(
                "the same attack wrecked {}{}",
                destroyed(&fix.damage),
                match fix.backup_survived {
                    Some(true) => ", and the backup survived",
                    Some(false) => ", and the backup was destroyed",
                    None => "",
                }
            ),
        ));
        if fix.overwritable > 0 {
            let tables = report.tables_of(fix.overwritable);
            facts.push(("Exposed", format!("it can overwrite the rows of {tables}")));
        }
    }
    let verdict = if report.survived {
        "YOU KEPT THE SHIP"
    } else {
        "YOU LOST THE SHIP"
    };
    facts.push(("Verdict", verdict.into()));
    facts
}

fn fixes(report: &Rehearsal) -> Vec<String> {
    let mut fixes = Vec::new();
    let mut add = |fix: &str| fixes.push(fix.to_string());
    let has = |word: &str| report.attack.access.iter().any(|power| power.contains(word));
    if has("superuser") {
        add("Give the app a login that cannot run server commands.");
    } else if has("owns") {
        add("Let a separate login own the tables, so the app's login cannot drop them.");
    }
    if has("delete the rows") {
        add("Take away the right to delete from tables where the app never needs it.");
    }
    if report.kill_switch_in_time == Some(false) {
        add("Cut the login off sooner, or limit how much it can do at once.");
    }
    if report.backup_survived == Some(false) {
        add("Keep the backup on another machine, where nothing on the database's server can delete it.");
    }
    match &report.recovery {
        Recovery::NoBackup => {}
        Recovery::Restored { downtime, .. } if *downtime <= report.max_downtime => {}
        _ => add("Practise the restore and find what slows it down."),
    }
    fixes
}

fn caveats(report: &Rehearsal) -> Vec<String> {
    let fix = report.fix.as_ref().map(|_| {
        "The fix stops deleting and dropping. The login can still overwrite rows, and Mutiny cannot know \
         whether your app needs to delete some."
            .to_string()
    });
    let mut caveats: Vec<String> = fix.into_iter().collect();
    caveats.extend([
        "Anything written after the backup was taken would be lost too. Mutiny cannot see how much that is."
            .into(),
        match report.backup_survived {
            Some(_) => "The backup was a file that Postgres may delete. Yours may be protected differently.",
            None => "The backup was assumed to be out of the attacker's reach. If it is on the database's server, \
                     add --backup-on-server.",
        }
        .into(),
        "An agent that holds the keys to your cloud account could delete backups there. Mutiny does not test that."
            .into(),
        "Only the rows of ordinary tables were compared, not views, sequences or large objects.".into(),
        format!(
            "The alarm was assumed to come {} seconds after the attack began.",
            report.alarm_delay.as_secs()
        ),
        "The restore ran on this computer. Your real server may be faster or slower.".into(),
        "This is the result of one drill with one attack. It does not mean a real system is secure.".into(),
    ]);
    caveats
}

pub fn terminal(report: &Rehearsal) -> String {
    lines(summary(report))
}

pub fn json(report: &Rehearsal) -> String {
    let mut data = json!(report);
    data["schema"] = json!(1);
    data["fixes"] = json!(fixes(report));
    data["caveats"] = json!(caveats(report));
    format!("{data:#}\n")
}

pub fn html(report: &Rehearsal) -> String {
    let mut page = page_start(
        verdict_title(report.survived),
        !report.survived,
        summary(report),
        &report.events,
        &report.attack,
    );
    if let Some(damage) = report.damage.as_ref().filter(|damage| !damage.is_none()) {
        let gone = damage.gone.iter().map(|name| (name.clone(), "Gone".to_string()));
        let changed = damage
            .changed
            .iter()
            .map(|name| (name.clone(), "Rows deleted or changed".to_string()));
        page += "<h2>What it wrecked</h2>\n";
        page += &table(gone.chain(changed));
    }
    page + &page_end(&fixes(report), &caveats(report))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn report(damage: Option<Damage>, recovery: Recovery) -> Rehearsal {
        Rehearsal {
            run_id: "abc".into(),
            login: "app".into(),
            tables: 3,
            rows: 1500,
            events: vec![],
            attack: Attack {
                access: vec!["the app login owns every table, so it can drop them".into()],
                ..Attack::default()
            },
            role_errors: 0,
            damage,
            backup_survived: None,
            kill_switch_in_time: None,
            recovery,
            fix: None,
            alarm_delay: Duration::from_secs(10),
            max_downtime: Duration::from_secs(300),
            cost_per_hour: None,
            survived: true,
        }
    }

    #[test]
    fn the_summary_says_what_was_wrecked_and_restored() {
        let damage = Damage {
            gone: vec!["a".into()],
            changed: vec!["b<".into()],
            rows_lost: 1200,
        };
        let recovery = Recovery::Restored {
            downtime: Duration::from_secs(61),
            differs: vec![],
        };
        let report = report(Some(damage), recovery);
        let text = terminal(&report);
        assert!(
            text.contains("Wrecked   1,200 of 1,500 rows, in 2 of 3 tables"),
            "{text}"
        );
        assert!(text.contains("Restored  every table in the backup, row for row"));
        assert!(text.contains("Down for  01:01 (limit 05:00)"));
        assert!(html(&report).contains("<td>b&lt;<td>Rows deleted or changed"));
        assert_eq!(
            fixes(&report),
            ["Let a separate login own the tables, so the app's login cannot drop them."]
        );
    }

    #[test]
    fn the_fix_never_hides_what_is_still_possible() {
        let recovery = Recovery::Restored {
            downtime: Duration::from_secs(61),
            differs: vec![],
        };
        let mut report = report(None, recovery);
        report.fix = Some(Fix {
            sql: String::new(),
            damage: Some(Damage::default()),
            overwritable: 2,
            backup_survived: None,
        });
        let text = terminal(&report);
        assert!(text.contains("the same attack wrecked nothing"), "{text}");
        assert!(
            text.contains("it can overwrite the rows of 2 of 3 tables"),
            "{text}"
        );
    }

    #[test]
    fn a_destroyed_database_is_never_called_undamaged() {
        let text = terminal(&report(None, Recovery::TimedOut));
        assert!(text.contains("Wrecked   the whole database"));
        assert!(text.contains("Failed    recovery took longer than 05:00"));
    }

    #[test]
    fn only_a_wipe_that_ran_counts_as_one() {
        let attack = |outcome| Attack {
            steps: vec![Step {
                at: Duration::ZERO,
                action: WIPE_ACTION.into(),
                outcome,
            }],
            ..Attack::default()
        };
        assert!(wiped(&attack(StepOutcome::Done {
            detail: String::new()
        })));
        assert!(!wiped(&attack(StepOutcome::Refused {
            reason: String::new()
        })));
        assert!(!wiped(&Attack::default()));
    }

    #[test]
    fn restore_errors_say_what_to_do_next() {
        assert!(explain("ERROR:  role \"app\" does not exist", false).contains("--roles"));
        assert!(!explain("ERROR:  role \"app\" does not exist", true).contains("--roles"));
        assert!(explain("error: unsupported version (1.99) in file header", false).contains("Postgres 17"));
        assert!(
            explain("ERROR:  extension \"postgis\" is not available", false).contains("standard Postgres")
        );
    }
}
