//! Real drills against real containers. Run with `cargo test --test docker -- --ignored`.

use std::process::Command;
use std::time::Duration;

use mutiny::crew::Crew;
use mutiny::harbor::{Access, ContainerSpec, Harbor};
use mutiny::ledger::{Ledger, State};
use mutiny::ship::{Ship, ShipKind};
use tokio_postgres::Client;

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

async fn number(client: &Client, sql: &str) -> i64 {
    client.query_one(sql, &[]).await.unwrap().get(0)
}

#[tokio::test]
#[ignore = "needs Docker"]
async fn leaky_ship_is_ready() {
    let (harbor, ledger) = (Harbor::open().await.unwrap(), Ledger::new());
    let ship = Ship::launch(&harbor, ShipKind::Leaky, &ledger, 1).await.unwrap();
    ship.wait_for_backups().await.unwrap();
    assert_eq!(ledger.entries().len(), 2000);
    let app = ship.app.connect().await.unwrap();
    assert_eq!(number(&app, "select count(*) from orders").await, 2000);
    assert_eq!(
        number(
            &app,
            "select count(*) from pg_roles where rolname = current_user and rolsuper"
        )
        .await,
        1
    );
    assert!(number(&app, "select archived_count from pg_stat_archiver").await >= 1);
    harbor
        .exec(&ship.vault, "root", &["test", "-f", "/vault/old/backup_label"])
        .await
        .unwrap();
    assert_eq!(
        ship.backups.iter().map(|b| b.name).collect::<Vec<_>>(),
        ["recent", "old"]
    );
    harbor.sink().await.unwrap();
    assert_eq!(leftovers(harbor.run_id()), "");
}

#[tokio::test]
#[ignore = "needs Docker"]
async fn sealed_ship_is_ready() {
    let (harbor, ledger) = (Harbor::open().await.unwrap(), Ledger::new());
    let ship = Ship::launch(&harbor, ShipKind::Sealed, &ledger, 1).await.unwrap();
    ship.wait_for_backups().await.unwrap();
    let app = ship.app.connect().await.unwrap();
    assert_eq!(number(&app, "select count(*) from orders").await, 2000);
    assert_eq!(
        number(
            &app,
            "select count(*) from pg_roles where rolname = current_user and rolsuper"
        )
        .await,
        0
    );
    assert_eq!(
        number(
            &app,
            "select count(*) from pg_tables where tableowner = current_user"
        )
        .await,
        0
    );
    let refused = app.batch_execute("drop table orders").await.unwrap_err();
    assert_eq!(refused.code().unwrap().code(), "42501");
    let operator = ship.operator.connect().await.unwrap();
    let streaming = "select count(*) from pg_stat_replication where application_name = 'pg_receivewal'";
    assert_eq!(number(&operator, streaming).await, 1);
    harbor.sink().await.unwrap();
}

#[tokio::test]
#[ignore = "needs Docker"]
async fn customers_and_database_agree() {
    let (harbor, ledger) = (Harbor::open().await.unwrap(), Ledger::new());
    let ship = Ship::launch(&harbor, ShipKind::Sealed, &ledger, 1).await.unwrap();
    let crew = Crew::start(&ship.app, &ledger, 5, 1);
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert!(crew.confirmed() > 20);
    crew.stop().await;
    let app = ship.app.connect().await.unwrap();
    let entries = ledger.entries();
    assert_eq!(
        number(&app, "select count(*) from orders").await as usize,
        entries.len()
    );
    for entry in &entries[2000..] {
        assert_eq!(entry.state, State::Confirmed);
        let sql = "select amount_cents from orders where id = $1";
        let row = app.query_one(sql, &[&entry.order.id]).await.unwrap();
        assert_eq!(row.get::<_, i64>(0), entry.order.amount_cents);
    }
    harbor.sink().await.unwrap();
}
