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
    assert_eq!(
        mutiny(&["run", "--cost-per-hour=-1"]).status.code(),
        Some(2)
    );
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
