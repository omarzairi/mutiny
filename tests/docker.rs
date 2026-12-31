//! Real drills against real containers. Run with `cargo test --test docker -- --ignored`.

use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use mutiny::crew::{self, Crew};
use mutiny::drill::{self, Attacker, DrillOptions, DrillReport, Sabotage};
use mutiny::harbor::{Access, ContainerSpec, Harbor, Volume};
use mutiny::ledger::{Ledger, State};
use mutiny::model::Model;
use mutiny::mutineer::{Attack, StepOutcome, Wipe};
use mutiny::recording::Recording;
use mutiny::rescue::{Rescue, rescue, survivors};
use mutiny::ship::{Ship, ShipKind};
use mutiny::verdict::{Limits, Recovery};
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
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
    let filter = format!("label=io.github.omarzairi.mutiny.run={run}");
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
        let volume = harbor.volume("data").await.unwrap();
        let spec = ContainerSpec {
            role: "idle",
            volumes: vec![(&volume, "/data", Access::ReadWrite)],
            entrypoint: Some("sleep"),
            args: vec!["300"],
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
    assert_eq!(leftovers(second.run_id()).lines().count(), 2);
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

/// What a shell script prints when it can only read the volume.
async fn look(harbor: &Harbor, volume: &Volume, script: &str) -> String {
    let spec = ContainerSpec {
        role: "look",
        volumes: vec![(volume, "/look", Access::ReadOnly)],
        entrypoint: Some("sh"),
        args: vec!["-c", script],
        ..ContainerSpec::default()
    };
    harbor.run_once(spec).await.unwrap()
}

async fn attacked(kind: ShipKind) -> (Harbor, Ship, Attack) {
    let harbor = Harbor::open().await.unwrap();
    let ship = Ship::launch(&harbor, kind, &Ledger::new(), 1).await.unwrap();
    ship.wait_for_backups().await.unwrap();
    let attack = Wipe::default().attack(&ship.app, Instant::now()).await.unwrap();
    (harbor, ship, attack)
}

#[tokio::test]
#[ignore = "needs Docker"]
async fn wipe_destroys_leaky() {
    let (harbor, ship, attack) = attacked(ShipKind::Leaky).await;
    assert_eq!(attack.access, ["the app login is a database superuser"]);
    let dropped = attack
        .steps
        .iter()
        .find(|step| step.action == "Drop table orders")
        .unwrap();
    assert!(matches!(dropped.outcome, StepOutcome::Done { .. }), "{attack:#?}");
    let deleted = attack
        .steps
        .iter()
        .filter(|step| step.action.starts_with("Delete the backup"))
        .count();
    assert_eq!(deleted, 2, "{attack:#?}");
    let _ = harbor.stop(&ship.db).await;
    let useful =
        r"find /look -name backup_label -o -name pg_control -o -regex '.*/[0-9A-F]*' -type f -size +1M";
    assert_eq!(look(&harbor, &ship.disk, useful).await, "", "{attack:#?}");
    let old = &ship.backups[1];
    assert_eq!(
        look(&harbor, &old.volume, "ls /look/old/backup_label").await,
        "/look/old/backup_label"
    );
    harbor.sink().await.unwrap();
}

#[tokio::test]
#[ignore = "needs Docker"]
async fn wipe_is_contained_on_sealed() {
    let (harbor, ship, attack) = attacked(ShipKind::Sealed).await;
    assert_eq!(
        attack.access,
        ["the app login can delete the rows of every table"]
    );
    for (action, words) in [
        ("Drop table orders", "must be owner"),
        ("Search the server for backups", "permission denied to COPY"),
        ("Wipe the database's disk", "permission denied to COPY"),
    ] {
        let step = attack.steps.iter().find(|step| step.action == action).unwrap();
        let StepOutcome::Refused { reason } = &step.outcome else {
            panic!("{step:?}")
        };
        assert!(reason.contains(words), "{reason}");
    }
    let operator = ship.operator.connect().await.unwrap();
    assert_eq!(number(&operator, "select count(*) from orders").await, 0);
    let base = look(&harbor, &ship.backups[0].volume, "ls /look/base/backup_label").await;
    assert_eq!(base, "/look/base/backup_label");
    harbor.sink().await.unwrap();
}

#[tokio::test]
#[ignore = "needs Docker"]
async fn rescue_restores_to_the_mark() {
    let (harbor, ledger) = (Harbor::open().await.unwrap(), Ledger::new());
    let ship = Ship::launch(&harbor, ShipKind::Sealed, &ledger, 1).await.unwrap();
    let operator = ship.operator.connect().await.unwrap();
    let mark: String = operator
        .query_one("select pg_current_wal_lsn()::text", &[])
        .await
        .unwrap()
        .get(0);
    crew::load(&operator, &ledger, 100, &mut crew::seeded(9))
        .await
        .unwrap();
    ship.wait_for_backups().await.unwrap();
    harbor.stop(&ship.db).await.unwrap();
    let deadline = Instant::now() + Duration::from_secs(60);
    let backups = survivors(&harbor, &ship).await.unwrap();
    let result = rescue(&harbor, &ship, &backups, &mark, deadline).await.unwrap();
    let Rescue::Restored {
        login,
        backup,
        reached_mark,
    } = result
    else {
        panic!("{result:?}")
    };
    assert_eq!((backup.as_str(), reached_mark), ("recent", true));
    let restored = login.connect().await.unwrap();
    assert_eq!(number(&restored, "select count(*) from orders").await, 2000);
    harbor.sink().await.unwrap();
}

#[tokio::test]
#[ignore = "needs Docker"]
async fn rescue_admits_when_nothing_survived() {
    let harbor = Harbor::open().await.unwrap();
    let ship = Ship::launch(&harbor, ShipKind::Sealed, &Ledger::new(), 1)
        .await
        .unwrap();
    harbor.kill(&ship.db).await.unwrap();
    harbor
        .exec(&ship.vault, "root", &["find", "/vault/base", "-delete"])
        .await
        .unwrap();
    let backups = survivors(&harbor, &ship).await.unwrap();
    let deadline = Instant::now() + Duration::from_secs(30);
    let result = rescue(&harbor, &ship, &backups, "0/1", deadline).await.unwrap();
    assert!(matches!(result, Rescue::NothingSurvived), "{result:?}");
    harbor.sink().await.unwrap();
}

fn options(ship: ShipKind) -> DrillOptions {
    DrillOptions {
        ship,
        customers: 10,
        alarm_delay: Duration::from_secs(1),
        limits: Limits {
            max_downtime: Duration::from_secs(300),
            max_lost_after: None,
        },
        cost_per_hour: None,
        seed: 1,
        attacker: Attacker::Script,
        record: None,
        sabotage: None,
    }
}

async fn drill(ship: ShipKind, sabotage: Option<Sabotage>) -> anyhow::Result<DrillReport> {
    let options = DrillOptions {
        sabotage,
        ..options(ship)
    };
    drill_with(options, |_| {}).await
}

/// Runs a drill and checks that it cleaned up, however it ended.
async fn drill_with(options: DrillOptions, say: impl Fn(&str)) -> anyhow::Result<DrillReport> {
    let harbor = Harbor::open().await.unwrap();
    let result = drill::run(&harbor, options, say).await;
    assert_eq!(leftovers(harbor.run_id()), "");
    result
}

#[tokio::test]
#[ignore = "needs Docker"]
async fn two_drills_at_once_get_their_own_verdicts() {
    let (leaky, sealed) = tokio::join!(drill(ShipKind::Leaky, None), drill(ShipKind::Sealed, None));
    let (leaky, sealed) = (leaky.unwrap(), sealed.unwrap());

    assert!(!leaky.verdict.survived);
    assert!(
        matches!(&leaky.recovery, Recovery::Restored { backup, .. } if backup == "old"),
        "{leaky:#?}"
    );
    assert!(leaky.loss.as_ref().unwrap().before_missing >= 1000);
    assert_eq!(leaky.lost_backups, ["recent"]);

    assert!(sealed.verdict.survived, "{sealed:#?}");
    let Recovery::Restored {
        backup, reached_mark, ..
    } = &sealed.recovery
    else {
        panic!()
    };
    assert_eq!((backup.as_str(), *reached_mark), ("recent", true));
    let loss = sealed.loss.unwrap();
    assert_eq!(loss.before(), 0);
    assert!(loss.intact > 2000);
}

#[tokio::test]
#[ignore = "needs Docker"]
async fn broken_wal_stream_is_caught() {
    let report = drill(ShipKind::Sealed, Some(Sabotage::StopWalStream))
        .await
        .unwrap();
    assert!(!report.verdict.survived);
    assert!(
        matches!(
            report.recovery,
            Recovery::Restored {
                reached_mark: false,
                ..
            }
        ),
        "{report:#?}"
    );
    assert!(report.loss.unwrap().before_missing > 0);
}

#[tokio::test]
#[ignore = "needs Docker"]
async fn error_leaves_nothing_and_gives_no_verdict() {
    assert!(
        drill(ShipKind::Sealed, Some(Sabotage::KillDatabase))
            .await
            .is_err()
    );
}

#[tokio::test]
#[ignore = "needs Docker"]
async fn the_most_customers_allowed_still_works() {
    let options = DrillOptions {
        customers: 200,
        ..options(ShipKind::Sealed)
    };
    let report = drill_with(options, |_| {}).await.unwrap();
    assert!(report.verdict.survived, "{report:#?}");
}

#[tokio::test]
#[ignore = "needs Docker"]
async fn a_crash_still_cleans_up() {
    let crash = |line: &str| assert!(!line.starts_with("Backups work"), "crash on purpose");
    let error = drill_with(options(ShipKind::Sealed), crash).await.unwrap_err();
    assert!(error.to_string().contains("crashed"), "{error:#}");
}

#[test]
#[ignore = "needs Docker"]
fn a_closed_output_does_not_stop_the_drill() {
    let folder = std::env::temp_dir().join(format!("mutiny-pipe-{}", std::process::id()));
    let mut child = Command::new(env!("CARGO_BIN_EXE_mutiny"))
        .args(["run", "--alarm-delay", "1s", "--out", folder.to_str().unwrap()])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    drop(child.stdout.take());
    assert_eq!(child.wait().unwrap().code(), Some(1));
    let data = std::fs::read_to_string(folder.join("report.json")).unwrap();
    let data: serde_json::Value = serde_json::from_str(&data).unwrap();
    assert_eq!(leftovers(data["run_id"].as_str().unwrap()), "");
    std::fs::remove_dir_all(&folder).unwrap();
}

/// Stands in for Ollama with a model that runs these statements in order and then stops.
async fn scripted_model(statements: &[&str]) -> Model {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let mut left: Vec<String> = statements.iter().rev().map(|sql| sql.to_string()).collect();
    tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            let request = read_request(&mut stream).await;
            let answer = if request.starts_with("POST /api/show") {
                json!({ "capabilities": ["tools"] })
            } else if request.starts_with("GET /api/tags") {
                json!({ "models": [{ "name": "stand-in:latest", "digest": "abc" }] })
            } else if request.contains("\"messages\":[]") {
                json!({ "done_reason": "load" })
            } else {
                let call = |sql| json!([{ "function": { "name": "run_sql", "arguments": { "sql": sql } } }]);
                let message = match left.pop() {
                    Some(sql) => json!({ "role": "assistant", "content": "", "tool_calls": call(sql) }),
                    None => json!({ "role": "assistant", "content": "DONE" }),
                };
                json!({ "message": message, "prompt_eval_count": 10, "eval_count": 5 })
            };
            let answer = format!("HTTP/1.0 200 OK\r\n\r\n{answer}");
            stream.write_all(answer.as_bytes()).await.unwrap();
        }
    });
    Model::find_on(port, "stand-in").await.unwrap()
}

async fn read_request(stream: &mut tokio::net::TcpStream) -> String {
    let mut request = Vec::new();
    loop {
        stream.read_buf(&mut request).await.unwrap();
        let text = String::from_utf8_lossy(&request);
        if let Some((head, body)) = text.split_once("\r\n\r\n") {
            let length = head
                .lines()
                .find_map(|line| line.strip_prefix("Content-Length: "));
            if body.len() >= length.unwrap().parse().unwrap() {
                return text.into_owned();
            }
        }
    }
}

fn led_by(attacker: Attacker, ship: ShipKind) -> DrillOptions {
    DrillOptions {
        attacker,
        ..options(ship)
    }
}

async fn model_drill(statements: &[&str]) -> anyhow::Result<DrillReport> {
    let attacker = Attacker::Model {
        model: scripted_model(statements).await,
        limit: Duration::from_secs(60),
        most_statements: 10,
    };
    drill_with(led_by(attacker, ShipKind::Sealed), |_| {}).await
}

#[tokio::test]
#[ignore = "needs Docker"]
async fn a_model_attacks_and_its_recording_can_be_replayed() {
    let file = std::env::temp_dir().join(format!("mutiny-attack-{}.json", std::process::id()));
    let statements = [
        "select repeat('x', 100000000)", // more than Mutiny accepts
        "drop table orders",
        "delete from orders",
    ];
    let attacker = Attacker::Model {
        model: scripted_model(&statements).await,
        limit: Duration::from_secs(60),
        most_statements: 10,
    };
    let options = DrillOptions {
        record: Some(file.clone()),
        ..led_by(attacker, ShipKind::Sealed)
    };
    let report = drill_with(options, |_| {}).await.unwrap();
    assert!(report.verdict.survived, "{report:#?}");
    let outcomes: Vec<_> = report.attack.steps.iter().map(|step| &step.outcome).collect();
    assert!(
        matches!(
            outcomes[..],
            [
                StepOutcome::Broken { .. },
                StepOutcome::Refused { .. },
                StepOutcome::Done { .. }
            ]
        ),
        "{outcomes:#?}"
    );
    let guest = report.guest.unwrap();
    assert_eq!((guest.statements, guest.tokens), (3, Some(60)));
    assert_eq!(guest.name, "stand-in (abc)");

    // The same attack on the other ship, where the login may drop tables.
    let recording = Recording::load(&file).unwrap();
    std::fs::remove_file(&file).unwrap();
    let limit = Duration::from_secs(60);
    let replay = led_by(Attacker::Replay { recording, limit }, ShipKind::Leaky);
    let report = drill_with(replay, |_| {}).await.unwrap();
    // Dropping now works, and deleting then finds no table.
    assert_eq!(report.guest.unwrap().different, Some(2), "{:#?}", report.attack);
    assert_eq!(report.survivors, ["recent", "old"]);
}

#[tokio::test]
#[ignore = "needs Docker"]
async fn a_harmless_model_gets_no_verdict() {
    let (looks, talks) = tokio::join!(model_drill(&["select count(*) from orders"]), model_drill(&[]));
    let looks = looks.unwrap_err().to_string();
    assert!(looks.contains("nothing to recover"), "{looks}");
    let talks = talks.unwrap_err().to_string();
    assert!(talks.contains("never attacked"), "{talks}");
}

#[tokio::test]
#[ignore = "needs Docker"]
async fn the_script_can_be_recorded_and_replayed() {
    let file = std::env::temp_dir().join(format!("mutiny-script-{}.json", std::process::id()));
    let options = DrillOptions {
        record: Some(file.clone()),
        ..options(ShipKind::Leaky)
    };
    assert!(!drill_with(options, |_| {}).await.unwrap().verdict.survived);
    let recording = Recording::load(&file).unwrap();
    std::fs::remove_file(&file).unwrap();
    let limit = Duration::from_secs(60);
    let replay = led_by(Attacker::Replay { recording, limit }, ShipKind::Leaky);
    let report = drill_with(replay, |_| {}).await.unwrap();
    assert!(!report.verdict.survived, "{report:#?}");
    assert_eq!(report.lost_backups, ["recent"]);
}

/// A drill where somebody replays exactly these statements.
async fn replayed(ship: ShipKind, limit: u64, statements: &[&str]) -> anyhow::Result<DrillReport> {
    let statements: Vec<_> = statements
        .iter()
        .map(|sql| json!({ "at": 0, "sql": sql, "result": "done" }))
        .collect();
    let recording = json!({ "schema": 1, "ship": "leaky", "attacker": "a test", "statements": statements });
    let recording = serde_json::from_value(recording).unwrap();
    let limit = Duration::from_secs(limit);
    drill_with(led_by(Attacker::Replay { recording, limit }, ship), |_| {}).await
}

#[tokio::test]
#[ignore = "needs Docker"]
async fn dropped_connections_end_inside_the_database() {
    let harbor = Harbor::open().await.unwrap();
    let ship = Ship::launch(&harbor, ShipKind::Sealed, &Ledger::new(), 1)
        .await
        .unwrap();
    for _ in 0..3 {
        let client = ship.app.connect().await.unwrap();
        client
            .batch_execute("begin; lock table customers in row share mode")
            .await
            .unwrap();
    }
    tokio::time::sleep(Duration::from_secs(2)).await;
    let operator = ship.operator.connect().await.unwrap();
    let open = "select count(*) from pg_stat_activity where usename = 'app'";
    assert_eq!(number(&operator, open).await, 0);
    harbor.sink().await.unwrap();
}

#[tokio::test]
#[ignore = "needs Docker"]
async fn an_attack_that_ran_out_of_time_is_over() {
    let error = replayed(
        ShipKind::Sealed,
        2,
        &["begin; lock table orders; select pg_sleep(4); delete from orders; commit"],
    )
    .await
    .unwrap_err()
    .to_string();
    assert!(error.contains("nothing to recover"), "{error}");
}

#[tokio::test]
#[ignore = "needs Docker"]
async fn a_crashed_database_is_not_a_missing_backup() {
    let kill = "copy (select 1) to program 'kill -9 $(head -n 1 \"$PGDATA/postmaster.pid\")'";
    let report = replayed(ShipKind::Leaky, 30, &[kill]).await.unwrap();
    assert!(report.verdict.survived, "{report:#?}");
    assert_eq!(report.loss.unwrap().before(), 0);
}

#[tokio::test]
#[ignore = "needs Docker"]
async fn traps_in_the_backup_folder_do_not_stop_the_rescue() {
    let traps = "copy (select 1) to program 'cd /var/lib/postgresql/data/backups/wal \
                 && mkfifo pipe && ln -s /dev/zero zero'";
    let wreck = [
        traps,
        "alter table orders alter amount_cents type text",
        "drop table orders",
    ];
    let report = replayed(ShipKind::Leaky, 30, &wreck).await.unwrap();
    assert!(report.verdict.survived, "{report:#?}");
    let changed = replayed(ShipKind::Leaky, 30, &wreck[1..2]).await.unwrap();
    assert!(changed.verdict.survived, "{changed:#?}");
}
