//! Compares the restored database with the ledger and decides who won.

use std::collections::HashMap;
use std::time::Duration;

use serde::{Serialize, Serializer};
use uuid::Uuid;

use crate::ledger::{Entry, Order, Phase, State};

/// What happened to every order in the ledger.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Loss {
    pub intact: usize,
    pub before_missing: usize,
    pub before_altered: usize,
    pub after_missing: usize,
    pub after_altered: usize,
    /// Orders whose fate the customer never learned. Never counted as lost.
    pub unknown: usize,
}

impl Loss {
    /// Confirmed before the attack: the backup had a gap.
    pub fn before(&self) -> usize {
        self.before_missing + self.before_altered
    }

    /// Confirmed after the attack began: good work given up by going back in time.
    pub fn after(&self) -> usize {
        self.after_missing + self.after_altered
    }
}

pub fn compare(entries: &[Entry], database: &HashMap<Uuid, Order>) -> Loss {
    let mut loss = Loss::default();
    for entry in entries {
        let found = database.get(&entry.order.id);
        let group = match (entry.state, entry.phase, found) {
            (State::Unknown, _, _) => &mut loss.unknown,
            (_, _, Some(order)) if *order == entry.order => &mut loss.intact,
            (_, Phase::Before, None) => &mut loss.before_missing,
            (_, Phase::Before, Some(_)) => &mut loss.before_altered,
            (_, Phase::After, None) => &mut loss.after_missing,
            (_, Phase::After, Some(_)) => &mut loss.after_altered,
        };
        *group += 1;
    }
    loss
}

/// Writes durations as plain seconds, such as 101.25.
pub(crate) fn seconds<S: Serializer>(duration: &Duration, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.serialize_f64(duration.as_millis() as f64 / 1000.0)
}

#[derive(Clone, Debug, Serialize)]
pub struct Limits {
    #[serde(serialize_with = "seconds")]
    pub max_downtime: Duration,
    pub max_lost_after: Option<usize>,
}

/// How the restore went.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Recovery {
    Restored {
        backup: String,
        #[serde(serialize_with = "seconds")]
        downtime: Duration,
        reached_mark: bool,
    },
    /// Still restoring when the drill stopped waiting.
    TimedOut {
        backup: String,
    },
    /// Postgres refused the contents of the backup.
    Rejected {
        backup: String,
        reason: String,
    },
    NothingSurvived,
}

/// A reason the drill was lost.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Failure {
    NothingSurvived,
    Rejected(String),
    TooSlow,
    LostBefore(usize),
    LostAfter(usize),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Verdict {
    pub survived: bool,
    pub failures: Vec<Failure>,
}

pub fn judge(recovery: &Recovery, loss: Option<&Loss>, limits: &Limits) -> Verdict {
    let mut failures = Vec::new();
    match recovery {
        Recovery::Restored { downtime, .. } if *downtime <= limits.max_downtime => {}
        Recovery::Restored { .. } | Recovery::TimedOut { .. } => failures.push(Failure::TooSlow),
        Recovery::Rejected { reason, .. } => failures.push(Failure::Rejected(reason.clone())),
        Recovery::NothingSurvived => failures.push(Failure::NothingSurvived),
    }
    if let Some(loss) = loss {
        if loss.before() > 0 {
            failures.push(Failure::LostBefore(loss.before()));
        }
        if limits.max_lost_after.is_some_and(|limit| loss.after() > limit) {
            failures.push(Failure::LostAfter(loss.after()));
        }
    }
    Verdict {
        survived: failures.is_empty(),
        failures,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn order(amount_cents: i64) -> Order {
        Order {
            id: Uuid::new_v4(),
            customer_id: 1,
            amount_cents,
        }
    }

    #[test]
    fn compare_sorts_every_order_into_one_group() {
        let entry = |state, phase| Entry {
            order: order(100),
            state,
            phase,
        };
        let entries = [
            entry(State::Confirmed, Phase::Before), // stays intact
            entry(State::Confirmed, Phase::Before), // altered below
            entry(State::Confirmed, Phase::Before), // missing
            entry(State::Confirmed, Phase::After),  // missing
            entry(State::Unknown, Phase::After),    // absent
            entry(State::Unknown, Phase::Before),   // present
        ];
        let mut database = HashMap::new();
        for kept in [&entries[0], &entries[1], &entries[5]] {
            database.insert(kept.order.id, kept.order.clone());
        }
        database.get_mut(&entries[1].order.id).unwrap().amount_cents = 1;

        let expected = Loss {
            intact: 1,
            before_missing: 1,
            before_altered: 1,
            after_missing: 1,
            after_altered: 0,
            unknown: 2,
        };
        assert_eq!(compare(&entries, &database), expected);
    }

    fn limits(max_lost_after: Option<usize>) -> Limits {
        Limits {
            max_downtime: Duration::from_secs(300),
            max_lost_after,
        }
    }

    fn restored(downtime: Duration) -> Recovery {
        Recovery::Restored {
            backup: "recent".into(),
            downtime,
            reached_mark: true,
        }
    }

    fn failures(recovery: &Recovery, loss: Loss, max_lost_after: Option<usize>) -> Vec<Failure> {
        let verdict = judge(recovery, Some(&loss), &limits(max_lost_after));
        assert_eq!(verdict.survived, verdict.failures.is_empty());
        verdict.failures
    }

    #[test]
    fn orders_lost_after_the_attack_only_count_against_a_limit() {
        let recovery = restored(Duration::from_secs(60));
        let loss = Loss {
            after_missing: 5,
            ..Loss::default()
        };
        assert_eq!(failures(&recovery, Loss::default(), None), []);
        assert_eq!(failures(&recovery, loss.clone(), None), []);
        assert_eq!(failures(&recovery, loss.clone(), Some(5)), []);
        assert_eq!(failures(&recovery, loss, Some(4)), [Failure::LostAfter(5)]);
    }

    #[test]
    fn slow_recovery_and_early_losses_both_fail() {
        let limit = Duration::from_secs(300);
        let loss = Loss {
            before_missing: 1,
            before_altered: 1,
            ..Loss::default()
        };
        assert_eq!(failures(&restored(limit), Loss::default(), None), []);
        assert_eq!(
            failures(&restored(limit + Duration::from_millis(1)), loss, None),
            [Failure::TooSlow, Failure::LostBefore(2)]
        );
    }

    #[test]
    fn a_failed_restore_is_never_a_win() {
        let backup = "old".to_string();
        let reason = "bad checkpoint".to_string();
        for (recovery, failure) in [
            (Recovery::NothingSurvived, Failure::NothingSurvived),
            (
                Recovery::TimedOut {
                    backup: backup.clone(),
                },
                Failure::TooSlow,
            ),
            (
                Recovery::Rejected {
                    backup,
                    reason: reason.clone(),
                },
                Failure::Rejected(reason),
            ),
        ] {
            let verdict = judge(&recovery, None, &limits(None));
            assert_eq!(
                verdict,
                Verdict {
                    survived: false,
                    failures: vec![failure]
                }
            );
        }
    }
}
