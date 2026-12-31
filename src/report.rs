//! Turns a finished drill into something people can read.

use std::fmt::Write;
use std::time::Duration;

use crate::drill::DrillReport;
use crate::verdict::{Failure, Recovery};

/// Minutes and seconds, such as 01:41.
pub fn clock(duration: Duration) -> String {
    let seconds = duration.as_secs();
    format!("{:02}:{:02}", seconds / 60, seconds % 60)
}

/// A number with separators, such as 1,204.
pub fn count(number: usize) -> String {
    let digits = number.to_string();
    let mut text = String::new();
    for (index, digit) in digits.chars().enumerate() {
        if index > 0 && (digits.len() - index).is_multiple_of(3) {
            text.push(',');
        }
        text.push(digit);
    }
    text
}

fn orders(number: usize) -> String {
    format!(
        "{} confirmed {}",
        count(number),
        if number == 1 { "order" } else { "orders" }
    )
}

/// Label and value pairs that sum up the drill, ending with the verdict.
pub fn summary(report: &DrillReport) -> Vec<(&'static str, String)> {
    let mut lines = Vec::new();
    match &report.loss {
        Some(loss) if loss.before() + loss.after() == 0 => lines.push(("Lost", "nothing".into())),
        Some(loss) => {
            let (before, after) = (count(loss.before()), count(loss.after()));
            let total = orders(loss.before() + loss.after());
            lines.push((
                "Lost",
                format!("{total} ({before} from before the attack, {after} after it)"),
            ));
        }
        None => lines.push(("Lost", "everything".into())),
    }
    if let Some(unknown) = report
        .loss
        .as_ref()
        .map(|loss| loss.unknown)
        .filter(|unknown| *unknown > 0)
    {
        lines.push((
            "Unclear",
            format!("{} cut off mid-order, not counted as lost", count(unknown)),
        ));
    }
    if let Recovery::Restored { downtime, .. } = &report.recovery {
        let limit = clock(report.limits.max_downtime);
        lines.push(("Down for", format!("{} (limit {limit})", clock(*downtime))));
    }
    if !report.attack.access.is_empty() {
        lines.push(("Let in by", report.attack.access.join(", ")));
    }
    for failure in &report.verdict.failures {
        lines.push(("Failed", explain(failure, report)));
    }
    let verdict = if report.verdict.survived {
        "YOU KEPT THE SHIP"
    } else {
        "YOU LOST THE SHIP"
    };
    lines.push(("Verdict", verdict.into()));
    lines
}

fn explain(failure: &Failure, report: &DrillReport) -> String {
    match failure {
        Failure::NothingSurvived => "no backup survived the attack".into(),
        Failure::Rejected(reason) => format!("the backup could not be restored: {reason}"),
        Failure::TooSlow => format!("recovery took longer than {}", clock(report.limits.max_downtime)),
        Failure::LostBefore(lost) => {
            format!("the backup was missing {} from before the attack", orders(*lost))
        }
        Failure::LostAfter(lost) => format!("losing {} after the attack is over your limit", orders(*lost)),
    }
}

pub fn terminal(report: &DrillReport) -> String {
    let mut text = String::new();
    for (label, value) in summary(report) {
        let _ = writeln!(text, "{label:<9} {value}");
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mutineer::Attack;
    use crate::ship::ShipKind;
    use crate::verdict::{Limits, Loss, judge};

    fn report(loss: Loss) -> DrillReport {
        let limits = Limits {
            max_downtime: Duration::from_secs(300),
            max_lost_after: None,
        };
        let downtime = Duration::from_secs(101);
        let recovery = Recovery::Restored {
            backup: "old".into(),
            downtime,
            reached_mark: false,
        };
        DrillReport {
            run_id: "abc".into(),
            ship: ShipKind::Leaky,
            customers: 20,
            seed: 1,
            alarm_delay: Duration::from_secs(10),
            events: vec![],
            attack: Attack {
                access: vec!["the app login is a database superuser".into()],
                steps: vec![],
            },
            survivors: vec!["old".into()],
            lost_backups: vec!["recent".into()],
            verdict: judge(&recovery, Some(&loss), &limits),
            recovery,
            loss: Some(loss),
            limits,
            cost_per_hour: None,
        }
    }

    #[test]
    fn numbers_are_easy_to_read() {
        assert_eq!(clock(Duration::from_secs(101)), "01:41");
        assert_eq!(clock(Duration::from_secs(3700)), "61:40");
        for (number, text) in [(0, "0"), (999, "999"), (1204, "1,204"), (1_000_000, "1,000,000")] {
            assert_eq!(count(number), text);
        }
    }

    #[test]
    fn a_lost_ship_says_what_and_why() {
        let text = terminal(&report(Loss {
            before_missing: 1000,
            after_missing: 204,
            ..Loss::default()
        }));
        assert!(
            text.contains("Lost      1,204 confirmed orders (1,000 from before the attack, 204 after it)")
        );
        assert!(text.contains("Let in by the app login is a database superuser"));
        assert!(
            text.contains("Failed    the backup was missing 1,000 confirmed orders from before the attack")
        );
        assert!(text.ends_with("Verdict   YOU LOST THE SHIP\n"));
    }

    #[test]
    fn a_kept_ship_still_admits_its_losses() {
        let text = terminal(&report(Loss {
            after_missing: 7,
            ..Loss::default()
        }));
        assert!(text.contains("Lost      7 confirmed orders"));
        assert!(text.ends_with("Verdict   YOU KEPT THE SHIP\n"));
    }
}
