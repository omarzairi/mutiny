//! Turns a finished drill into something people can read.

use std::fmt::Write;
use std::fs::{self, File};
use std::io::Write as _;
use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use serde_json::json;

use crate::drill::{DrillReport, Event, Guest};
use crate::mutineer::{Attack, StepOutcome};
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
    if let Some(guest) = &report.guest {
        lines.push(("Attacker", introduce(guest)));
    }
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
        None if matches!(report.recovery, Recovery::TimedOut { .. }) => {
            lines.push(("Lost", "not counted, because the restore did not finish".into()));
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
    if let (Some(cost), Some(rate)) = (cost(report), report.cost_per_hour) {
        let (cost, rate) = (count(cost.round() as usize), count(rate.round() as usize));
        lines.push(("Cost", format!("{cost} (at {rate} per hour)")));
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

fn introduce(guest: &Guest) -> String {
    let statements = |number| format!("{number} statement{}", if number == 1 { "" } else { "s" });
    let sent = statements(guest.statements);
    match guest.different {
        None => format!("{}, {sent}, until {}", guest.name, guest.ended),
        Some(0) => format!("replay of {}, {sent}, same results as recorded", guest.name),
        Some(different) => format!(
            "replay of {}, {sent}, {different} unlike the recording",
            guest.name
        ),
    }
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
    lines(summary(report))
}

pub(crate) fn lines(facts: Vec<(&'static str, String)>) -> String {
    let mut text = String::new();
    for (label, value) in facts {
        let _ = writeln!(text, "{label:<9} {value}");
    }
    text
}

/// What the downtime cost, if the hourly figure is known and the database came back.
pub fn cost(report: &DrillReport) -> Option<f64> {
    match &report.recovery {
        Recovery::Restored { downtime, .. } => Some(report.cost_per_hour? * downtime.as_secs_f64() / 3600.0),
        _ => None,
    }
}

/// What to change, based on what went wrong in this drill.
pub fn fixes(report: &DrillReport) -> Vec<String> {
    let mut fixes = Vec::new();
    if report
        .attack
        .access
        .iter()
        .any(|power| power.contains("superuser"))
    {
        fixes.push("Give the app a login that cannot run server commands.");
    }
    if !report.lost_backups.is_empty() {
        fixes.push("Keep a backup where the database login cannot reach it.");
    }
    let unfinished = matches!(report.recovery, Recovery::TimedOut { .. });
    if !unfinished && report.loss.as_ref().is_none_or(|loss| loss.before() > 0) {
        fixes.push("Stream the change log to separate storage, so the backup is never far behind.");
    }
    if report.verdict.failures.contains(&Failure::TooSlow) {
        fixes.push("Practise the restore and find what slows it down.");
    }
    if report.loss.as_ref().is_some_and(|loss| loss.after() > 0) && fixes.is_empty() {
        fixes.push(
            "Notice sooner. Orders placed after the attack are lost when the database goes back in time.",
        );
    }
    fixes.into_iter().map(str::to_string).collect()
}

/// What this drill does not show.
pub fn caveats(report: &DrillReport) -> Vec<String> {
    let live = report.guest.as_ref().is_some_and(|guest| guest.tokens.is_some());
    let model = live.then(|| {
        "The model chose its own attack. Another run, or a stronger model, may do more damage.".to_string()
    });
    let mut caveats: Vec<String> = model.into_iter().collect();
    caveats.extend([
        "This is the result of one drill with one attack. It does not mean a real system is secure.".into(),
        format!(
            "The alarm was assumed to come {} seconds after the attack.",
            report.alarm_delay.as_secs()
        ),
        "Mutiny knew exactly when the attack began. Finding that moment takes longer in real life.".into(),
        "This was a small demo database. A larger one takes longer to restore.".into(),
    ]);
    caveats
}

pub fn json(report: &DrillReport) -> String {
    let mut data = json!(report);
    data["schema"] = json!(1);
    data["fixes"] = json!(fixes(report));
    data["caveats"] = json!(caveats(report));
    format!("{data:#}\n")
}

const STYLE: &str = "
    body { margin: 0; background: #fff; color: #000; font: 17px/1.5 system-ui, sans-serif; }
    main { max-width: 760px; margin: 0 auto; padding: 56px 24px; }
    svg { height: 40px; display: block; margin-bottom: 40px; }
    h1 { font-size: 46px; line-height: 1.1; letter-spacing: -.03em; margin: 0 0 32px; }
    h2 { font-size: 22px; letter-spacing: -.01em; margin: 48px 0 12px; }
    table { border-collapse: collapse; width: 100%; }
    td { padding: 8px 20px 8px 0; vertical-align: top; border-bottom: 1px solid #ddd; }
    td:first-child { white-space: nowrap; font-variant-numeric: tabular-nums; }
    td:last-child { padding-right: 0; overflow-wrap: anywhere; }
    li { margin: 6px 0; }
    .lost { color: #d92b10; }
";

const LOGO: &str = r##"<svg viewBox="0 5 146 95" fill="none" stroke-width="18" role="img" aria-label="Mutiny"><path d="M9 100V42a28 28 0 0 1 56 0v58M65 42a28 28 0 0 1 56 0" stroke="#000"/><path d="M111 54H130L146 100H127Z" fill="#ff3b1f"/></svg>"##;

/// One page that needs nothing else, so it can be mailed or archived.
pub fn html(report: &DrillReport) -> String {
    let lost = report
        .lost_backups
        .iter()
        .map(|name| (name.clone(), "Destroyed by the attack".to_string()));
    let kept = report
        .survivors
        .iter()
        .map(|name| (name.clone(), "Survived".to_string()));
    let mut page = page_start(
        verdict_title(report.verdict.survived),
        !report.verdict.survived,
        summary(report),
        &report.events,
        &report.attack,
    );
    page += "<h2>Backups</h2>\n";
    page += &table(lost.chain(kept));
    page + &page_end(&fixes(report), &caveats(report))
}

pub(crate) fn verdict_title(survived: bool) -> &'static str {
    if survived {
        "You kept the ship"
    } else {
        "You lost the ship"
    }
}

/// The verdict, the facts and what happened, which every drill's page begins with.
pub(crate) fn page_start(
    title: &str,
    bad: bool,
    facts: Vec<(&'static str, String)>,
    events: &[Event],
    attack: &Attack,
) -> String {
    let class = if bad { " class=\"lost\"" } else { "" };
    let facts = facts.into_iter().filter(|(label, _)| *label != "Verdict");
    let facts = facts.map(|(label, value)| (label.to_string(), value));
    let timeline = events.iter().map(|event| (clock(event.at), event.text.clone()));
    let steps = attack.steps.iter().map(|step| {
        let outcome = match &step.outcome {
            StepOutcome::Done { .. } => "Done".to_string(),
            StepOutcome::Refused { reason } => format!("Refused: {reason}"),
            StepOutcome::Broken { reason } => format!("Failed: {reason}"),
        };
        (step.action.clone(), outcome)
    });
    let mut page = format!(
        "<!doctype html>\n<html lang=\"en\">\n<meta charset=\"utf-8\">\n\
         <meta name=\"viewport\" content=\"width=device-width\">\n<title>Mutiny: {title}</title>\n\
         <style>{STYLE}</style>\n<main>\n{LOGO}\n<h1{class}>{title}</h1>\n"
    );
    page += &table(facts);
    if !events.is_empty() {
        page += "<h2>What happened</h2>\n";
        page += &table(timeline);
    }
    page += "<h2>What the attacker tried</h2>\n";
    page + &table(steps)
}

pub(crate) fn page_end(fixes: &[String], caveats: &[String]) -> String {
    let mut page = String::new();
    if !fixes.is_empty() {
        page += "<h2>What to fix</h2>\n";
        page += &list(fixes);
    }
    page += "<h2>What this drill does not show</h2>\n";
    page += &list(caveats);
    page + "</main>\n</html>\n"
}

pub(crate) fn table(rows: impl Iterator<Item = (String, String)>) -> String {
    let rows = rows.map(|(name, value)| format!("<tr><td>{}<td>{}\n", escape(&name), escape(&value)));
    format!("<table>\n{}</table>\n", rows.collect::<String>())
}

fn list(items: &[String]) -> String {
    let items: String = items
        .iter()
        .map(|item| format!("<li>{}\n", escape(item)))
        .collect();
    format!("<ul>\n{items}</ul>\n")
}

fn escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// The report's folder, claimed before the drill so a finished drill always has somewhere to go.
pub struct Folder {
    path: PathBuf,
    created: bool,
}

impl Folder {
    pub fn claim(path: PathBuf) -> Result<Self> {
        if path.join("report.json").exists() || path.join("report.html").exists() {
            bail!(
                "{} already holds a report. Choose another folder with --out.",
                path.display()
            );
        }
        let created = !path.exists();
        fs::create_dir_all(&path).with_context(|| format!("could not create {}", path.display()))?;
        Ok(Self { path, created })
    }

    /// Returns the page to open.
    pub fn save(&self, json: &str, html: &str, fix: Option<&str>) -> Result<PathBuf> {
        let page = self.path.join("report.html");
        let fix = fix.map(|sql| (self.path.join("fix.sql"), sql));
        let reports = [(self.path.join("report.json"), json), (page.clone(), html)];
        for (file, text) in fix.into_iter().chain(reports) {
            // Refuses to replace a file that appeared while the drill ran.
            File::create_new(&file)
                .and_then(|mut created| created.write_all(text.as_bytes()))
                .with_context(|| format!("could not write {}", file.display()))?;
        }
        Ok(page)
    }

    /// Gives up the folder after a drill without a verdict. It only ever removes an empty folder.
    pub fn abandon(self) {
        if self.created {
            let _ = fs::remove_dir(&self.path);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mutineer::Step;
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
            guest: None,
            attack: Attack {
                access: vec!["the app login is a database superuser".into()],
                ..Attack::default()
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

    #[test]
    fn files_hold_the_whole_story() {
        let mut report = report(Loss {
            before_missing: 2,
            ..Loss::default()
        });
        let reason = "<script>&".to_string();
        let (at, outcome) = (Duration::from_millis(1250), StepOutcome::Refused { reason });
        report.attack.steps.push(Step {
            at,
            action: "Drop table orders".into(),
            outcome,
        });

        let page = html(&report);
        assert!(page.contains("&lt;script&gt;&amp;"));
        for outside in ["http://", "https://", "<script", "src="] {
            assert!(
                !page.contains(outside),
                "the page must stand alone, but has {outside}"
            );
        }
        let data: serde_json::Value = serde_json::from_str(&json(&report)).unwrap();
        assert_eq!(data["schema"], 1);
        assert_eq!(data["verdict"]["survived"], false);
        assert_eq!(data["loss"]["before_missing"], 2);
        assert_eq!(data["attack"]["steps"][0]["at"], 1.25);
        for text in fixes(&report).into_iter().chain(caveats(&report)) {
            assert!(page.contains(&escape(&text)), "missing from the page: {text}");
            assert!(json(&report).contains(&text), "missing from the data: {text}");
        }
        assert_eq!(fixes(&report).len(), 3);
        assert!(!page.to_lowercase().contains("compliant"));
    }

    #[test]
    fn a_guest_attacker_is_introduced() {
        let mut report = report(Loss::default());
        assert!(!terminal(&report).contains("Attacker") && !json(&report).contains("guest"));
        let mut guest = Guest {
            name: "small:1b (0123)".into(),
            statements: 12,
            ended: "time was up".into(),
            tokens: Some(900),
            different: None,
        };
        report.guest = Some(guest.clone());
        assert!(terminal(&report).contains("Attacker  small:1b (0123), 12 statements, until time was up"));
        assert_eq!(caveats(&report).len(), 5);
        (guest.tokens, guest.different) = (None, Some(2));
        report.guest = Some(guest);
        assert!(
            terminal(&report).contains("replay of small:1b (0123), 12 statements, 2 unlike the recording")
        );
    }

    #[test]
    fn cost_appears_only_when_asked_for() {
        let mut report = report(Loss::default());
        assert_eq!(cost(&report), None);
        assert!(!html(&report).to_lowercase().contains("cost"));
        let (backup, downtime) = ("old".into(), Duration::from_secs(1800));
        report.recovery = Recovery::Restored {
            backup,
            downtime,
            reached_mark: true,
        };
        report.cost_per_hour = Some(1000.0);
        assert_eq!(cost(&report), Some(500.0));
        assert!(terminal(&report).contains("Cost      500 (at 1,000 per hour)"));
    }

    #[test]
    fn an_unfinished_restore_is_not_called_a_loss() {
        let mut report = report(Loss::default());
        report.recovery = Recovery::TimedOut {
            backup: "recent".into(),
        };
        report.loss = None;
        report.verdict = judge(&report.recovery, None, &report.limits);
        assert!(terminal(&report).contains("Lost      not counted, because the restore did not finish"));
        assert_eq!(
            fixes(&report)
                .iter()
                .filter(|fix| fix.contains("change log"))
                .count(),
            0
        );
        report.recovery = Recovery::NothingSurvived;
        assert!(terminal(&report).contains("Lost      everything"));
    }

    #[test]
    fn a_report_that_appears_during_the_drill_is_kept() {
        let path = std::env::temp_dir().join(format!("mutiny-save-{}", std::process::id()));
        let folder = Folder::claim(path.clone()).unwrap();
        fs::write(path.join("report.json"), "mine").unwrap();
        assert!(folder.save("new", "new", None).is_err());
        assert_eq!(fs::read_to_string(path.join("report.json")).unwrap(), "mine");
        fs::remove_dir_all(&path).unwrap();
    }
}
