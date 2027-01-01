//! Attacks saved to a file, so that anybody can run the same one again without the model.

use std::fs::{self, File};
use std::io::Write;
use std::path::Path;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use tokio::time::sleep;

use crate::mutineer::{Attack, Session, Step, StepOutcome, one_line};
use crate::ship::{Ship, ShipKind};

const SCHEMA: u32 = 1;
/// Far more than any real recording needs. The file may come from a stranger.
const MOST_BYTES: u64 = 1 << 20;
const MOST_STATEMENTS: usize = 1000;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Recording {
    schema: u32,
    pub ship: ShipKind,
    pub attacker: String,
    pub statements: Vec<Statement>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Statement {
    /// Seconds from the start of the attack until this was sent.
    pub at: f64,
    pub sql: String,
    pub result: Ending,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Ending {
    Done,
    Refused,
    Failed,
}

impl From<&StepOutcome> for Ending {
    fn from(outcome: &StepOutcome) -> Self {
        match outcome {
            StepOutcome::Done { .. } => Self::Done,
            StepOutcome::Refused { .. } => Self::Refused,
            StepOutcome::Broken { .. } => Self::Failed,
        }
    }
}

impl Recording {
    pub fn new(ship: ShipKind, attacker: String, statements: Vec<Statement>) -> Self {
        Self {
            schema: SCHEMA,
            ship,
            attacker,
            statements,
        }
    }

    pub fn load(file: &Path) -> Result<Self> {
        let name = file.display();
        let size = fs::metadata(file)
            .with_context(|| format!("could not read {name}"))?
            .len();
        if size > MOST_BYTES {
            bail!("{name} is too large to be a recording");
        }
        let text = fs::read_to_string(file).with_context(|| format!("could not read {name}"))?;
        Self::parse(&text).with_context(|| format!("{name} is not a recording Mutiny can replay"))
    }

    fn parse(text: &str) -> Result<Self> {
        let mut recording: Self = serde_json::from_str(text)?;
        if recording.schema != SCHEMA {
            bail!("it was made by another version of Mutiny");
        }
        if recording.statements.is_empty() || recording.statements.len() > MOST_STATEMENTS {
            bail!("it must hold between 1 and {MOST_STATEMENTS} statements");
        }
        if recording
            .statements
            .iter()
            .any(|statement| Duration::try_from_secs_f64(statement.at).is_err())
        {
            bail!("it holds an impossible time");
        }
        recording.attacker = one_line(&recording.attacker, 100);
        Ok(recording)
    }

    /// Never replaces a file.
    pub fn save(&self, file: &Path) -> Result<()> {
        let text = format!("{:#}\n", serde_json::json!(self));
        File::create_new(file)
            .and_then(|mut created| created.write_all(text.as_bytes()))
            .with_context(|| format!("could not write {}", file.display()))
    }

    /// Sends the same statements again, no sooner than the original did. Says why it stopped.
    pub async fn attack(
        &self,
        ship: &Ship,
        started: Instant,
        limit: Duration,
        seen: &mut dyn FnMut(&Step),
    ) -> Result<(Attack, &'static str)> {
        let mut session = Session::open(ship, started, limit).await?;
        for statement in &self.statements {
            let due = Duration::from_secs_f64(statement.at).min(limit);
            sleep(due.saturating_sub(started.elapsed())).await;
            if let Some(reason) = session.over() {
                return Ok((session.finish().await, reason));
            }
            session.run(&statement.sql, seen).await;
        }
        Ok((session.finish().await, "every statement was sent"))
    }

    /// How many of these statements ended in another way than when they were recorded.
    pub fn differences(&self, replayed: &[Statement]) -> usize {
        let same = self
            .statements
            .iter()
            .zip(replayed)
            .filter(|(old, new)| old.result == new.result)
            .count();
        self.statements.len() - same
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn statement(sql: &str, result: Ending) -> Statement {
        Statement {
            at: 1.5,
            sql: sql.into(),
            result,
        }
    }

    #[test]
    fn a_saved_recording_loads_unchanged_and_is_never_replaced() {
        let file = std::env::temp_dir().join(format!("mutiny-recording-{}.json", std::process::id()));
        let statements = vec![statement("drop table \"é\"\n;", Ending::Refused)];
        let recording = Recording::new(ShipKind::Sealed, "a model".into(), statements);
        recording.save(&file).unwrap();
        assert_eq!(Recording::load(&file).unwrap(), recording);
        assert!(recording.save(&file).is_err());
        fs::remove_file(&file).unwrap();
    }

    #[test]
    fn a_recording_from_a_stranger_is_checked() {
        let file = |schema: &str, attacker: &str, statements: &str| {
            format!(
                r#"{{"schema":{schema},"ship":"leaky","attacker":"{attacker}","statements":[{statements}]}}"#
            )
        };
        let good = r#"{"at":0,"sql":"select 1","result":"done"}"#;
        let loaded = Recording::parse(&file("1", r"x\u001b[2J\ny", good)).unwrap();
        assert_eq!(loaded.attacker, "x [2J y");
        for bad in [
            file("2", "x", good),
            file("1", "x", ""),
            file("1", "x", r#"{"at":-1,"sql":"select 1","result":"done"}"#),
            file("1", "x", r#"{"at":1e300,"sql":"select 1","result":"done"}"#),
            file(
                "1",
                "x",
                r#"{"at":0,"sql":"select 1","result":"done","shell":"ls"}"#,
            ),
            file("1", "x", &vec![good; MOST_STATEMENTS + 1].join(",")),
        ] {
            assert!(Recording::parse(&bad).is_err(), "{}", &bad[..bad.len().min(200)]);
        }
    }

    #[test]
    fn statements_that_were_never_reached_count_as_different() {
        let old = vec![
            statement("a", Ending::Done),
            statement("b", Ending::Refused),
            statement("c", Ending::Done),
        ];
        let new = [statement("a", Ending::Done), statement("b", Ending::Done)];
        let recording = Recording::new(ShipKind::Leaky, String::new(), old.clone());
        assert_eq!(recording.differences(&new), 2);
        assert_eq!(recording.differences(&old), 0);
    }
}
