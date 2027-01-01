use std::process::{Command, Output};

fn mutiny(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_mutiny"))
        .args(args)
        .output()
        .unwrap()
}

#[test]
fn bad_options_are_rejected_before_anything_starts() {
    for (args, option) in [
        (["run", "--customers", "0"], "--customers"),
        (["run", "--max-downtime", "5"], "--max-downtime"),
        (["run", "--cost-per-hour", "nan"], "--cost-per-hour"),
    ] {
        let output = mutiny(&args);
        assert_eq!(output.status.code(), Some(2), "{args:?}");
        assert!(
            String::from_utf8_lossy(&output.stderr).contains(option),
            "{args:?}"
        );
    }
    assert_eq!(mutiny(&["run", "--cost-per-hour=-1"]).status.code(), Some(2));
}

#[test]
fn run_offers_no_way_to_name_a_database() {
    let help = String::from_utf8(mutiny(&["run", "--help"]).stdout)
        .unwrap()
        .to_lowercase();
    assert!(help.contains("--ship"));
    for word in ["host", "url", "password", "connection"] {
        assert!(!help.contains(word), "help mentions {word}");
    }
}

#[test]
fn an_existing_report_is_never_overwritten() {
    let folder = std::env::temp_dir().join(format!("mutiny-test-{}", std::process::id()));
    std::fs::create_dir_all(&folder).unwrap();
    let file = folder.join("report.json");
    std::fs::write(&file, "mine").unwrap();
    let started = std::time::Instant::now();
    let output = mutiny(&["run", "--out", folder.to_str().unwrap()]);
    assert_eq!(output.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&output.stderr).contains("already holds a report"));
    assert!(started.elapsed().as_secs() < 2);
    assert_eq!(std::fs::read_to_string(&file).unwrap(), "mine");
    std::fs::remove_file(&file).unwrap();
    std::fs::remove_dir(&folder).unwrap();
}

#[test]
fn an_unreachable_docker_leaves_no_folder_behind() {
    let folder = std::env::temp_dir().join(format!("mutiny-unreachable-{}", std::process::id()));
    let output = Command::new(env!("CARGO_BIN_EXE_mutiny"))
        .args(["run", "--out", folder.to_str().unwrap()])
        .env("DOCKER_HOST", "tcp://127.0.0.1:1")
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(!folder.exists());
}

#[test]
fn a_kill_switch_must_come_before_the_alarm() {
    let output = mutiny(&["rehearse", "Cargo.toml", "--login", "app", "--kill-after", "10s"]);
    assert_eq!(output.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&output.stderr).contains("--alarm-delay"));
}

#[test]
fn a_compressed_backup_is_refused_with_advice() {
    let file = std::env::temp_dir().join(format!("mutiny-{}.sql.gz", std::process::id()));
    std::fs::write(&file, [0x1f, 0x8b, 8, 0]).unwrap();
    let output = mutiny(&["rehearse", file.to_str().unwrap(), "--login", "app"]);
    std::fs::remove_file(&file).unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&output.stderr).contains("Decompress"));
}

#[test]
fn an_attack_must_leave_time_to_recover() {
    let output = mutiny(&["run", "--replay", "missing.json", "--attack-limit", "5m"]);
    assert_eq!(output.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&output.stderr).contains("--max-downtime"));
}

#[test]
fn a_recording_is_checked_before_anything_starts() {
    for (args, words) in [
        (["run", "--replay", "missing.json"], "missing.json"),
        (["run", "--replay", "Cargo.toml"], "not a recording"),
        (["run", "--record", "Cargo.toml"], "already exists"),
    ] {
        let output = mutiny(&args);
        assert_eq!(output.status.code(), Some(2), "{args:?}");
        let said = String::from_utf8_lossy(&output.stderr).into_owned();
        assert!(said.contains(words), "{said}");
    }
}
