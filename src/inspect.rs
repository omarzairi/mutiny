//! What a login could destroy, found by attacking an empty copy of the database's structure.
//!
//! It needs no customer data, so the files can come from anywhere that knows the tables and the logins.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use serde::Serialize;
use serde_json::json;
use tokio_postgres::Client;

use crate::drill::guarded;
use crate::harbor::Harbor;
use crate::lockdown;
use crate::mutineer::{Attack, DELETE_ACTION, StepOutcome, TRUNCATE_ACTION, Wipe};
use crate::rehearse::{Copy, OPERATOR, check_login, check_rights, describe, runs_commands, wiped};
use crate::report::{clock, lines, page_end, page_start, table};
use crate::snapshot::{Snapshot, table_name};

/// The attack has to finish, because one that was stopped early would miss things.
const ATTACK_LIMIT: Duration = Duration::from_secs(300);

#[derive(Clone)]
pub struct InspectOptions {
    /// A backup made with --schema-only. One with rows works too.
    pub structure: PathBuf,
    pub roles: Option<PathBuf>,
    pub login: String,
}

/// What the attack reached.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Reach {
    /// Tables it dropped.
    pub dropped: BTreeSet<String>,
    /// Tables that still exist, but where it was allowed to delete every row.
    pub emptied: BTreeSet<String>,
    /// Whether it ran commands on the server, where it could reach files and backups.
    pub server: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct Fix {
    pub sql: String,
    /// What the same attack reached afterwards.
    pub reach: Reach,
    /// Tables whose rows the login can still overwrite.
    pub overwritable: usize,
}

#[derive(Clone, Debug, Serialize)]
pub struct Inspection {
    pub run_id: String,
    pub login: String,
    pub tables: usize,
    pub attack: Attack,
    /// Lines of the roles file that Postgres refused. The login may be weaker here than in real life.
    pub role_errors: usize,
    pub reach: Reach,
    /// Missing when nothing was within reach, or no fix could be tried.
    pub fix: Option<Fix>,
}

impl Reach {
    pub fn is_none(&self) -> bool {
        *self == Self::default()
    }

    fn describe(&self, tables: usize) -> String {
        let share = |part: usize| match (part, tables) {
            (1, 1) => "the only table".to_string(),
            _ if part == tables => format!("all {tables} tables"),
            _ => format!("{part} of {tables} tables"),
        };
        let mut powers = Vec::new();
        if !self.dropped.is_empty() {
            powers.push(format!("drop {}", share(self.dropped.len())));
        }
        if !self.emptied.is_empty() {
            powers.push(format!("delete every row in {}", share(self.emptied.len())));
        }
        if self.server {
            powers.push("run commands on the server".into());
        }
        match powers.pop() {
            None => "destroy nothing".into(),
            Some(last) if powers.is_empty() => last,
            Some(last) => format!("{} and {last}", powers.join(", ")),
        }
    }
}

/// Inspects one login and removes everything it created.
pub async fn run(harbor: &Harbor, options: InspectOptions, say: impl Fn(&str)) -> Result<Inspection> {
    guarded(harbor, &say, sequence(harbor, options, &say)).await
}

async fn sequence(harbor: &Harbor, options: InspectOptions, say: &impl Fn(&str)) -> Result<Inspection> {
    if !harbor.has_image().await {
        say("Downloading Postgres. This happens once.");
        harbor.pull_image().await?;
    }
    say("Building an empty copy of your database, with no network");
    let (copy, before) = build(harbor, "copy", &options).await?;
    let role_errors = copy.role_errors().await?;
    say(&format!("\nThe agent turns, logged in as {}", options.login));
    let (attack, reach) = attack(&copy, &options.login, &before).await?;
    for step in &attack.steps {
        say(&format!("{}  {}", clock(step.at), describe(step)));
    }
    let _ = harbor.kill(copy.container()).await;

    let fix = if reach.is_none() {
        None
    } else {
        say(&format!("\nLocking {} down and attacking again", options.login));
        // What the first attack reached stands, even when no fix could be tried.
        let fix = prove_fix(harbor, &options).await;
        fix.inspect_err(|error| say(&format!("No fix this time: {error:#}")))
            .ok()
    };
    Ok(Inspection {
        run_id: harbor.run_id().to_string(),
        login: options.login,
        tables: before.0.len(),
        attack,
        role_errors,
        reach,
        fix,
    })
}

async fn build(harbor: &Harbor, role: &str, options: &InspectOptions) -> Result<(Copy, Snapshot)> {
    let copy = Copy::start(harbor, role).await?;
    copy.restore(&options.structure, options.roles.as_deref(), None)
        .await?;
    let operator = copy.login(OPERATOR).connect().await?;
    check_login(&operator, &options.login).await?;
    let before = Snapshot::take(&operator).await?;
    if before.0.is_empty() {
        bail!("the file holds no tables");
    }
    check_rights(&operator, &options.login).await?;
    Ok((copy, before))
}

async fn attack(copy: &Copy, login: &str, before: &Snapshot) -> Result<(Attack, Reach)> {
    let family = family(&copy.login(OPERATOR).connect().await?).await?;
    let wipe = Wipe::default();
    let app = copy.login(login);
    let attack = tokio::time::timeout(ATTACK_LIMIT, wipe.attack(&app, Instant::now())).await;
    let attack = attack.with_context(|| {
        format!(
            "the attack was still going after {}, so the result would be incomplete",
            clock(ATTACK_LIMIT)
        )
    })??;
    let mut reach = Reach {
        server: runs_commands(&attack),
        ..Reach::default()
    };
    if wiped(&attack) {
        // Wiping the disk takes every table with it, including any that could not be dropped one by one.
        reach.dropped = before.0.keys().cloned().collect();
        return Ok((attack, reach));
    }
    let operator = copy.login(OPERATOR).connect().await?;
    let after = Snapshot::take(&operator).await?;
    let gone = before.0.keys().filter(|name| !after.0.contains_key(*name));
    reach.dropped = gone.cloned().collect();
    let emptied = attack.steps.iter().filter_map(|step| {
        let name = [DELETE_ACTION, TRUNCATE_ACTION]
            .iter()
            .find_map(|action| step.action.strip_prefix(action))?;
        matches!(step.outcome, StepOutcome::Done { .. }).then(|| family.get(name))?
    });
    reach.emptied = emptied
        .flatten()
        .filter(|name| after.0.contains_key(*name))
        .cloned()
        .collect();
    Ok((attack, reach))
}

/// Each table with itself and everything below it, because deleting from a table also empties its parts.
async fn family(operator: &Client) -> Result<BTreeMap<String, Vec<String>>> {
    let sql = "with recursive tree (top, oid) as (
                   select oid, oid from pg_class where relkind in ('r', 'p')
                   union select top, inhrelid from tree join pg_inherits on inhparent = tree.oid)
               select tn.nspname::text, t.relname::text, n.nspname::text, c.relname::text
               from tree join pg_class t on t.oid = top join pg_namespace tn on tn.oid = t.relnamespace
                    join pg_class c on c.oid = tree.oid join pg_namespace n on n.oid = c.relnamespace
               where tn.nspname <> 'information_schema' and tn.nspname !~ '^pg_'";
    let mut family: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for row in operator.query(sql, &[]).await? {
        let top = table_name(row.get(0), row.get(1));
        family
            .entry(top)
            .or_default()
            .push(table_name(row.get(2), row.get(3)));
    }
    Ok(family)
}

async fn prove_fix(harbor: &Harbor, options: &InspectOptions) -> Result<Fix> {
    let (copy, before) = build(harbor, "fixed", options).await?;
    let operator = copy.login(OPERATOR).connect().await?;
    let sql = lockdown::write(&operator, &options.login).await?;
    let applied = operator.batch_execute(&sql).await;
    applied.context("the suggested fix could not be applied to the copy")?;
    let overwritable = lockdown::overwritable(&operator, &options.login).await?;
    let (_, reach) = attack(&copy, &options.login, &before).await?;
    Ok(Fix {
        sql,
        reach,
        overwritable,
    })
}

pub fn summary(report: &Inspection) -> Vec<(&'static str, String)> {
    let mut facts = vec![("It can", report.reach.describe(report.tables))];
    if !report.attack.access.is_empty() {
        facts.push(("Because", report.attack.access.join(", ")));
    }
    if report.role_errors > 0 {
        facts.push((
            "Unclear",
            format!(
                "{} of the roles file failed, so the login may be weaker here",
                if report.role_errors == 1 {
                    "1 line".into()
                } else {
                    format!("{} lines", report.role_errors)
                }
            ),
        ));
    }
    if let Some(fix) = &report.fix {
        facts.push((
            "With fix",
            format!("it can {}", fix.reach.describe(report.tables)),
        ));
        if fix.overwritable > 0 {
            facts.push((
                "Exposed",
                format!(
                    "it can still overwrite the rows of {} of {} tables",
                    fix.overwritable, report.tables
                ),
            ));
        }
    }
    let verdict = if report.reach.is_none() {
        "THIS LOGIN COULD NOT WRECK IT"
    } else {
        "THIS LOGIN CAN WRECK YOUR DATABASE"
    };
    facts.push(("Verdict", verdict.into()));
    facts
}

fn caveats(report: &Inspection) -> Vec<String> {
    let mut caveats = Vec::new();
    if report.fix.is_some() {
        caveats.push(
            "The fix stops deleting and dropping. Mutiny cannot know whether your app needs to delete some rows.",
        );
    }
    caveats.extend([
        "The copy held no rows. Triggers and row rules that protect single rows could stop some of this.",
        "This shows what the login can do, not whether you would get your data back. Use \"mutiny rehearse\" for that.",
        "Overwriting rows was not tried. It can destroy as much as deleting them.",
        "This is the result of one attack. It does not mean a real system is secure.",
    ]);
    caveats.into_iter().map(str::to_string).collect()
}

pub fn terminal(report: &Inspection) -> String {
    lines(summary(report))
}

pub fn json(report: &Inspection) -> String {
    let mut data = json!(report);
    data["schema"] = json!(1);
    data["safe"] = json!(report.reach.is_none());
    data["caveats"] = json!(caveats(report));
    format!("{data:#}\n")
}

pub fn html(report: &Inspection) -> String {
    let (title, bad) = match report.reach.is_none() {
        true => ("This login could not wreck it", false),
        false => ("This login can wreck your database", true),
    };
    let mut page = page_start(title, bad, summary(report), &[], &report.attack);
    if !report.reach.is_none() {
        let rows = |names: &BTreeSet<String>, what: &str| -> Vec<_> {
            names
                .iter()
                .map(|name| (name.clone(), what.to_string()))
                .collect()
        };
        page += "<h2>What it can destroy</h2>\n";
        let dropped = rows(&report.reach.dropped, "The whole table");
        page += &table(
            dropped
                .into_iter()
                .chain(rows(&report.reach.emptied, "Every row")),
        );
    }
    page + &page_end(&[], &caveats(report))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(names: &[&str]) -> BTreeSet<String> {
        names.iter().map(|name| name.to_string()).collect()
    }

    #[test]
    fn the_reach_reads_as_a_sentence() {
        let mut reach = Reach::default();
        assert_eq!(reach.describe(3), "destroy nothing");
        reach.dropped = names(&["a"]);
        assert_eq!(reach.describe(3), "drop 1 of 3 tables");
        reach.emptied = names(&["b", "c"]);
        reach.server = true;
        assert_eq!(
            reach.describe(3),
            "drop 1 of 3 tables, delete every row in 2 of 3 tables and run commands on the server"
        );
        assert!(!reach.is_none());
    }

    #[test]
    fn a_dangerous_login_is_named_and_the_rest_risk_stays_visible() {
        let report = Inspection {
            run_id: "abc".into(),
            login: "app".into(),
            tables: 2,
            attack: Attack::default(),
            role_errors: 0,
            reach: Reach {
                emptied: names(&["b<"]),
                ..Reach::default()
            },
            fix: Some(Fix {
                sql: String::new(),
                reach: Reach::default(),
                overwritable: 2,
            }),
        };
        let text = terminal(&report);
        assert!(
            text.contains("It can    delete every row in 1 of 2 tables"),
            "{text}"
        );
        assert!(text.contains("With fix  it can destroy nothing"), "{text}");
        assert!(text.contains("overwrite the rows of 2 of 2 tables"), "{text}");
        assert!(text.contains("CAN WRECK"), "{text}");
        let page = html(&report);
        assert!(page.contains("<td>b&lt;<td>Every row") && !page.contains("What happened"));
    }
}
