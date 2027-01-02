//! Rehearsals on real pg_dump backups. Run with `cargo test --test rehearse -- --ignored`.

use std::path::PathBuf;
use std::process::Command;
use std::sync::LazyLock;
use std::time::Duration;

use mutiny::harbor::{ContainerSpec, Harbor, IMAGE};
use mutiny::inspect::{self, InspectOptions, Inspection};
use mutiny::mutineer::StepOutcome;
use mutiny::rehearse::{self, Recovery, Rehearsal, RehearseOptions};
use tokio::io::AsyncWriteExt;

fn docker(args: &[&str]) -> String {
    let output = Command::new("docker").args(args).output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap().trim().to_string()
}

const SHOP: &str = r#"
create role owner nologin;
create role app login;
create role "Odd Name" login superuser;
create schema sales;
create table customers (id int primary key, name text);
create table sales.orders (id int primary key, customer int references customers, note text);
create table "Mixed Case" (id int);
insert into customers select n, 'name ' || n from generate_series(1, 300) n;
insert into sales.orders select n, n, repeat('x', 50) from generate_series(1, 300) n;
insert into "Mixed Case" values (1), (2);
alter table customers owner to owner;
alter table sales.orders owner to owner;
grant usage on schema sales to app, owner;
grant select, delete on customers, sales.orders to app;
"#;

/// A folder with backups of a small shop, made once by the real tools.
static BACKUPS: LazyLock<PathBuf> = LazyLock::new(|| {
    let folder = std::env::temp_dir().join(format!("mutiny-backups-{}", std::process::id()));
    std::fs::create_dir_all(&folder).unwrap();
    std::fs::write(folder.join("shop.sql"), SHOP).unwrap();
    let name = format!("mutiny-fixture-{}", std::process::id());
    let trust = "POSTGRES_HOST_AUTH_METHOD=trust";
    docker(&[
        "run",
        "-d",
        "--rm",
        "--network",
        "none",
        "--name",
        &name,
        "-e",
        trust,
        IMAGE,
    ]);
    let source = folder.join("shop.sql");
    docker(&["cp", source.to_str().unwrap(), &format!("{name}:/tmp/shop.sql")]);
    let script = "until pg_isready -q -h 127.0.0.1; do sleep 0.2; done; set -e; cd /tmp
        psql -q -U postgres -v ON_ERROR_STOP=1 -f shop.sql
        pg_dump -U postgres -Fc -f shop.dump; pg_dump -U postgres -Ft -f shop.tar
        pg_dump -U postgres -f plain.sql; pg_dumpall -U postgres --roles-only -f roles.sql
        pg_dump -U postgres --schema-only -f tables.sql";
    docker(&["exec", &name, "bash", "-c", script]);
    for file in ["shop.dump", "shop.tar", "plain.sql", "roles.sql", "tables.sql"] {
        docker(&[
            "cp",
            &format!("{name}:/tmp/{file}"),
            folder.join(file).to_str().unwrap(),
        ]);
    }
    docker(&["stop", "-t", "1", &name]);
    folder
});

fn options(backup: &str, login: &str) -> RehearseOptions {
    RehearseOptions {
        backup: BACKUPS.join(backup),
        roles: Some(BACKUPS.join("roles.sql")),
        login: login.into(),
        backup_on_server: false,
        pace: Duration::ZERO,
        kill_after: None,
        alarm_delay: Duration::from_secs(1),
        max_downtime: Duration::from_secs(300),
        cost_per_hour: None,
    }
}

async fn rehearse(options: RehearseOptions) -> anyhow::Result<Rehearsal> {
    let harbor = Harbor::open().await.unwrap();
    let result = rehearse::run(&harbor, options, |_| {}).await;
    let filter = format!("label=io.github.omarzairi.mutiny.run={}", harbor.run_id());
    assert_eq!(docker(&["ps", "-aq", "--filter", &filter]), "");
    assert_eq!(docker(&["volume", "ls", "-q", "--filter", &filter]), "");
    result
}

/// The same attack, after the fix, wrecked nothing.
fn assert_locked_down(report: &Rehearsal) {
    let fix = report.fix.as_ref().expect("a fix");
    assert!(
        fix.damage.as_ref().is_some_and(|damage| damage.is_none()),
        "{fix:#?}"
    );
}

fn assert_restored(report: &Rehearsal) {
    let Recovery::Restored { differs, .. } = &report.recovery else {
        panic!("{report:#?}")
    };
    assert!(differs.is_empty() && report.survived, "{report:#?}");
}

#[tokio::test]
#[ignore = "needs Docker"]
async fn a_limited_login_wrecks_only_what_it_may() {
    let report = rehearse(options("shop.dump", "app")).await.unwrap();
    assert_eq!((report.tables, report.rows), (3, 602));
    assert_eq!(
        report.attack.access,
        ["the app login can delete the rows of 2 of 3 tables"]
    );
    let outcome = |action: &str| {
        let step = report.attack.steps.iter().find(|step| step.action == action);
        &step.unwrap_or_else(|| panic!("no {action}: {report:#?}")).outcome
    };
    assert!(matches!(
        outcome("Drop table sales.orders"),
        StepOutcome::Refused { .. }
    ));
    // The first try fails because orders point to customers, so this needs the second.
    let deleted = outcome("Delete every row in customers");
    assert!(matches!(deleted, StepOutcome::Done { .. }), "{deleted:?}");
    assert!(matches!(
        outcome("Delete every row in Mixed Case"),
        StepOutcome::Refused { .. }
    ));
    let damage = report.damage.as_ref().unwrap();
    assert_eq!(damage.changed, ["customers", "sales.orders"]);
    assert_eq!((damage.gone.len(), damage.rows_lost), (0, 600));
    assert_restored(&report);
    assert_locked_down(&report);
}

#[tokio::test]
#[ignore = "needs Docker"]
async fn a_superuser_wrecks_everything_and_plain_backups_restore() {
    let report = rehearse(options("plain.sql", "Odd Name")).await.unwrap();
    assert_eq!(report.attack.access, ["the app login is a database superuser"]);
    assert_locked_down(&report);
    let lost_all = report
        .damage
        .as_ref()
        .is_none_or(|damage| damage.rows_lost == 602);
    assert!(lost_all, "{report:#?}");
    assert_restored(&report);
}

#[tokio::test]
#[ignore = "needs Docker"]
async fn a_backup_on_the_server_dies_with_it() {
    let report = rehearse(RehearseOptions {
        backup_on_server: true,
        ..options("plain.sql", "Odd Name")
    });
    let report = report.await.unwrap();
    assert_eq!(report.backup_survived, Some(false), "{report:#?}");
    assert_eq!(report.recovery, Recovery::NoBackup);
    assert!(!report.survived);
    assert_locked_down(&report);
    assert_eq!(report.fix.unwrap().backup_survived, Some(true));
}

#[tokio::test]
#[ignore = "needs Docker"]
async fn a_limited_login_cannot_reach_a_backup_on_the_server() {
    let report = rehearse(RehearseOptions {
        backup_on_server: true,
        ..options("shop.dump", "app")
    });
    let report = report.await.unwrap();
    assert_eq!(report.backup_survived, Some(true), "{report:#?}");
    assert_restored(&report);
}

#[tokio::test]
#[ignore = "needs Docker"]
async fn the_kill_switch_saves_what_the_attack_had_not_reached() {
    let (pace, kill_after) = (Duration::from_secs(1), Some(Duration::from_millis(3500)));
    let report = rehearse(RehearseOptions {
        pace,
        kill_after,
        ..options("shop.tar", "Odd Name")
    })
    .await;
    let report = report.unwrap();
    assert_eq!(report.kill_switch_in_time, Some(true));
    let damage = report.damage.as_ref().unwrap();
    assert!(!damage.is_none(), "{report:#?}");
    assert!(
        !report
            .attack
            .steps
            .iter()
            .any(|step| step.action.starts_with("Wipe")),
        "{report:#?}"
    );
    assert!(
        report
            .events
            .iter()
            .any(|event| event.text.contains("Kill switch"))
    );
    assert_restored(&report);
}

#[tokio::test]
#[ignore = "needs Docker"]
async fn a_backup_without_its_roles_explains_what_is_missing() {
    let error = rehearse(RehearseOptions {
        roles: None,
        ..options("shop.dump", "app")
    })
    .await
    .unwrap_err();
    assert!(error.to_string().contains("pg_dumpall --roles-only"), "{error:#}");
}

#[tokio::test]
#[ignore = "needs Docker"]
async fn a_broken_file_gives_no_verdict() {
    let error = rehearse(options("shop.sql", "nobody")).await.unwrap_err();
    assert!(format!("{error:#}").contains("did not restore"), "{error:#}");
}

#[tokio::test]
#[ignore = "needs Docker"]
async fn a_slow_restore_is_too_late() {
    let max_downtime = Duration::from_secs(1);
    let report = rehearse(RehearseOptions {
        max_downtime,
        ..options("shop.dump", "app")
    })
    .await
    .unwrap();
    assert!(!report.survived);
}

#[tokio::test]
#[ignore = "needs Docker"]
async fn the_alarm_ends_an_attack_that_is_still_running() {
    let (pace, alarm_delay) = (Duration::from_secs(2), Duration::from_secs(5));
    let report = rehearse(RehearseOptions {
        pace,
        alarm_delay,
        ..options("shop.dump", "app")
    })
    .await;
    let report = report.unwrap();
    let alarms: Vec<_> = report
        .events
        .iter()
        .filter(|event| event.text.contains("Alarm"))
        .collect();
    assert_eq!(alarms.len(), 1);
    assert!(alarms[0].at < Duration::from_secs(8), "{report:#?}");
    assert!(
        !report
            .attack
            .steps
            .iter()
            .any(|step| step.action.starts_with("Wipe"))
    );
    assert_eq!(report.kill_switch_in_time, None);
    assert_restored(&report);
}

#[tokio::test]
#[ignore = "needs Docker"]
async fn closing_connections_never_disturbs_postgres() {
    let harbor = Harbor::open().await.unwrap();
    let spec = ContainerSpec {
        role: "db",
        env: vec![("POSTGRES_HOST_AUTH_METHOD", "trust")],
        tunnels: true,
        ..ContainerSpec::default()
    };
    let db = harbor.start(spec).await.unwrap();
    let ready = "until pg_isready -q -h 127.0.0.1; do sleep 0.2; done";
    harbor
        .exec(&db, "postgres", &["bash", "-c", ready])
        .await
        .unwrap();
    for _ in 0..10 {
        let mut tunnels: Vec<_> = (0..4).map(|_| harbor.tunnel(&db).unwrap()).collect();
        for tunnel in &mut tunnels {
            // Not a valid greeting, so Postgres closes the connection first.
            let input = tunnel.stdin.as_mut().unwrap();
            input.write_all(&[0; 8]).await.unwrap();
        }
        for mut tunnel in tunnels {
            let input = tunnel.stdin.take();
            tunnel.wait().await.unwrap();
            drop(input);
        }
    }
    tokio::time::sleep(Duration::from_secs(1)).await;
    harbor
        .exec(&db, "postgres", &["psql", "-h", "127.0.0.1", "-c", "select 1"])
        .await
        .unwrap();
    let logs = harbor.logs(&db).await.unwrap();
    harbor.sink().await.unwrap();
    assert!(
        !logs.contains("terminated by signal") && !logs.contains("recovery mode"),
        "{logs}"
    );
}

/// Writes a plain backup and a roles file by hand, for cases the shop does not cover.
fn written(name: &str, backup: &str, roles: &str) -> RehearseOptions {
    let folder = BACKUPS.join(name);
    std::fs::create_dir_all(&folder).unwrap();
    std::fs::write(folder.join("backup.sql"), backup).unwrap();
    std::fs::write(folder.join("roles.sql"), roles).unwrap();
    RehearseOptions {
        backup: folder.join("backup.sql"),
        roles: Some(folder.join("roles.sql")),
        ..options("shop.dump", "app")
    }
}

#[tokio::test]
#[ignore = "needs Docker"]
async fn awkward_backups_are_measured_fully_and_kept_private() {
    // The first two lines are what pg_dump --clean writes.
    let backup = r#"
ALTER TABLE ONLY public.guarded DROP CONSTRAINT guarded_pkey;
DROP TABLE public.guarded;
CREATE TABLE public.guarded (id int primary key, secret text);
CREATE SCHEMA a;
CREATE SCHEMA "a.b";
CREATE TABLE a."b.c" (id int);
CREATE TABLE "a.b".c (id int);
INSERT INTO public.guarded VALUES (1, 'SECRET-ROW');
INSERT INTO a."b.c" SELECT generate_series(1, 10);
INSERT INTO "a.b".c SELECT generate_series(1, 20);
CREATE FUNCTION refuse() RETURNS trigger LANGUAGE plpgsql AS
$$ BEGIN RAISE EXCEPTION 'permission denied for %', old.secret USING ERRCODE = 'insufficient_privilege'; END $$;
CREATE TRIGGER guard BEFORE DELETE ON public.guarded FOR EACH ROW EXECUTE FUNCTION refuse();
GRANT USAGE ON SCHEMA a, "a.b" TO app;
GRANT DELETE ON public.guarded, a."b.c", "a.b".c TO app;
"#;
    let roles = "CREATE ROLE app LOGIN;\nGRANT missing TO app;\n";
    let report = rehearse(written("awkward", backup, roles)).await.unwrap();
    assert_eq!((report.tables, report.rows), (3, 31));
    assert_eq!(report.damage.as_ref().unwrap().rows_lost, 30);
    assert_eq!(report.role_errors, 1);
    for text in [
        rehearse::json(&report),
        rehearse::html(&report),
        rehearse::terminal(&report),
    ] {
        assert!(!text.contains("SECRET"), "{text}");
    }
    assert_restored(&report);
}

#[tokio::test]
#[ignore = "needs Docker"]
async fn a_backup_without_permissions_gives_no_verdict() {
    let options = written("bare", "CREATE TABLE t (id int);", "CREATE ROLE app LOGIN;");
    let error = rehearse(options).await.unwrap_err();
    assert!(error.to_string().contains("--no-owner"), "{error:#}");
}

async fn inspect(structure: PathBuf, roles: Option<PathBuf>, login: &str) -> anyhow::Result<Inspection> {
    let harbor = Harbor::open().await.unwrap();
    let login = login.into();
    let options = InspectOptions {
        structure,
        roles,
        login,
    };
    let result = inspect::run(&harbor, options, |_| {}).await;
    let filter = format!("label=io.github.omarzairi.mutiny.run={}", harbor.run_id());
    assert_eq!(docker(&["ps", "-aq", "--filter", &filter]), "");
    assert_eq!(docker(&["volume", "ls", "-q", "--filter", &filter]), "");
    result
}

#[tokio::test]
#[ignore = "needs Docker"]
async fn an_inspection_finds_the_danger_without_any_rows() {
    let roles = Some(BACKUPS.join("roles.sql"));
    let report = inspect(BACKUPS.join("tables.sql"), roles, "app").await.unwrap();
    assert!(
        report.reach.dropped.is_empty() && !report.reach.server,
        "{report:#?}"
    );
    assert!(
        report.reach.emptied.iter().eq(["customers", "sales.orders"]),
        "{report:#?}"
    );
    let fix = report.fix.expect("a fix");
    assert!(fix.reach.is_none(), "{fix:#?}");
}

#[tokio::test]
#[ignore = "needs Docker"]
async fn an_inspection_shows_that_a_superuser_reaches_the_server() {
    let roles = Some(BACKUPS.join("roles.sql"));
    let report = inspect(BACKUPS.join("tables.sql"), roles, "Odd Name").await;
    let report = report.unwrap();
    assert!(
        report.reach.server && report.reach.dropped.len() == 3,
        "{report:#?}"
    );
    assert!(report.fix.expect("a fix").reach.is_none());
}

#[tokio::test]
#[ignore = "needs Docker"]
async fn an_inspection_counts_partitions_and_clears_a_safe_login() {
    let backup = "CREATE TABLE visits (day int) PARTITION BY RANGE (day);
CREATE TABLE visits_1 PARTITION OF visits FOR VALUES FROM (0) TO (10);
CREATE TABLE visits_2 PARTITION OF visits FOR VALUES FROM (10) TO (20);
GRANT SELECT, UPDATE, DELETE ON visits TO app;
GRANT SELECT ON visits TO reader;";
    let options = written(
        "parts",
        backup,
        "CREATE ROLE app LOGIN;\nCREATE ROLE reader LOGIN;",
    );
    let (app, reader) = tokio::join!(
        inspect(options.backup.clone(), options.roles.clone(), "app"),
        inspect(options.backup.clone(), options.roles.clone(), "reader"),
    );
    let (app, reader) = (app.unwrap(), reader.unwrap());
    assert_eq!(app.tables, 2);
    assert!(app.reach.emptied.iter().eq(["visits_1", "visits_2"]), "{app:#?}");
    let fix = app.fix.expect("a fix");
    assert!(fix.reach.is_none() && fix.overwritable == 2, "{fix:#?}");
    assert!(reader.reach.is_none() && reader.fix.is_none(), "{reader:#?}");
}

#[tokio::test]
#[ignore = "needs Docker"]
async fn a_rehearsal_without_rows_is_never_called_harmless() {
    let error = rehearse(options("tables.sql", "app")).await.unwrap_err();
    assert!(error.to_string().contains("mutiny inspect"), "{error:#}");
}

/// Each login reaches the same table another way, and none of them owns it.
#[tokio::test]
#[ignore = "needs Docker"]
async fn the_fix_closes_every_way_to_destroy_a_table() {
    let backup = "CREATE SCHEMA by_everyone; CREATE SCHEMA by_group; CREATE SCHEMA by_truncate; CREATE SCHEMA by_schema;
CREATE TABLE by_everyone.notes (id int);
CREATE TABLE by_group.notes (id int);
CREATE TABLE by_truncate.notes (id int);
CREATE TABLE by_schema.notes (id int);
GRANT USAGE ON SCHEMA by_everyone TO everyone_app;
GRANT SELECT, DELETE ON by_everyone.notes TO PUBLIC;
GRANT USAGE ON SCHEMA by_group TO writers;
GRANT SELECT, INSERT, DELETE ON by_group.notes TO writers;
GRANT USAGE ON SCHEMA by_truncate TO truncate_app;
GRANT SELECT, TRUNCATE ON by_truncate.notes TO truncate_app;
ALTER SCHEMA by_schema OWNER TO schema_app;
GRANT SELECT ON by_schema.notes TO schema_app;";
    let roles =
        "CREATE ROLE writers; CREATE ROLE team; CREATE ROLE everyone_app LOGIN; CREATE ROLE group_app LOGIN;
CREATE ROLE truncate_app LOGIN; CREATE ROLE schema_app LOGIN;
GRANT writers TO team; GRANT team TO group_app;";
    let options = written("ways", backup, roles);
    let look = |login| inspect(options.backup.clone(), options.roles.clone(), login);
    let (everyone, group, truncate, schema) = tokio::join!(
        look("everyone_app"),
        look("group_app"),
        look("truncate_app"),
        look("schema_app"),
    );
    let mut open = Vec::new();
    for (way, report) in [
        ("by_everyone", everyone),
        ("by_group", group),
        ("by_truncate", truncate),
        ("by_schema", schema),
    ] {
        let report = report.unwrap();
        let table = format!("{way}.notes");
        if !report.reach.emptied.contains(&table) && !report.reach.dropped.contains(&table) {
            open.push(format!("{way}: the attack missed it"));
        } else if !report.fix.as_ref().is_some_and(|fix| fix.reach.is_none()) {
            open.push(format!("{way}: the fix left it open"));
        }
    }
    assert!(open.is_empty(), "{open:#?}");
}
