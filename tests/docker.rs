//! Real drills against real containers. Run with `cargo test --test docker -- --ignored`.

use std::process::Command;

use mutiny::harbor::{Access, ContainerSpec, Harbor};

fn docker(args: &[&str]) -> String {
    let output = Command::new("docker").args(args).output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap()
}

/// Everything Docker still holds for a run.
fn leftovers(run: &str) -> String {
    let filter = format!("label=mutiny.run={run}");
    let lists: [&[&str]; 3] = [&["ps", "-aq"], &["volume", "ls", "-q"], &["network", "ls", "-q"]];
    lists
        .iter()
        .map(|list| docker(&[list, &["--filter", &filter][..]].concat()))
        .collect()
}

#[tokio::test]
#[ignore = "needs Docker"]
async fn sink_removes_only_its_own_run() {
    let (first, second) = (Harbor::open().await.unwrap(), Harbor::open().await.unwrap());
    let mut unnamed = Vec::new();
    for harbor in [&first, &second] {
        harbor.network().await.unwrap();
        let volume = harbor.volume("data").await.unwrap();
        let spec = ContainerSpec {
            role: "idle",
            volumes: vec![(&volume, "/data", Access::ReadWrite)],
            entrypoint: Some("sleep"),
            args: vec!["300"],
            network: true,
            ..ContainerSpec::default()
        };
        let container = harbor.start(spec).await.unwrap();
        assert!(harbor.status(&container).await.unwrap().running);
        // The Postgres image adds an unnamed, unlabelled volume of its own.
        let format = "{{range .Mounts}}{{.Name}} {{end}}";
        let mounts = docker(&["inspect", "-f", format, &harbor.name("idle")]);
        unnamed.extend(
            mounts
                .split_whitespace()
                .filter(|name| !name.starts_with("mutiny-"))
                .map(String::from),
        );
    }
    first.sink().await.unwrap();
    assert_eq!(leftovers(first.run_id()), "");
    assert_eq!(leftovers(second.run_id()).lines().count(), 3);
    second.sink().await.unwrap();
    assert_eq!(leftovers(second.run_id()), "");
    let volumes = docker(&["volume", "ls", "-q"]);
    assert_eq!(unnamed.len(), 2);
    assert!(unnamed.iter().all(|name| !volumes.contains(name)));
}
