//! The two setups a drill can attack: a real Postgres, its logins and its backups.

use std::time::Duration;

use anyhow::{Context, Result, bail};
use clap::ValueEnum;
use serde::Serialize;
use tokio::io::join;
use tokio::time::{Instant, sleep, timeout};
use tokio_postgres::{Client, Config, NoTls};
use uuid::Uuid;

use crate::crew;
use crate::harbor::{Access, Container, ContainerSpec, Harbor, Volume};
use crate::ledger::Ledger;

/// Where the database's own volume is mounted. Postgres keeps its files in `pgdata` inside it.
pub(crate) const DISK: &str = "/var/lib/postgresql/data";
/// Room for every customer. A restored copy needs it too: Postgres refuses to replay the change log with
/// a lower limit than the original had.
pub(crate) const CONNECTIONS: [&str; 2] = ["-c", "max_connections=250"];
pub(crate) const PGDATA: &str = "/var/lib/postgresql/data/pgdata";
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const OPERATOR: &str = "postgres";
const APP: &str = "app";
const DATABASE: &str = "shop";
const ORDERS_PER_LOAD: usize = 1000;

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ShipKind {
    /// Superuser login, recent backup on the database's own disk
    Leaky,
    /// Limited login, backup in a separate container
    Sealed,
}

/// A login to a database this run created. There is no public way to make one, so an attacker can
/// never be pointed at anything else.
///
/// ```compile_fail
/// let login = mutiny::ship::ShipLogin { port: 5432, user: "me".into(), password: "x".into() };
/// ```
#[derive(Clone)]
pub struct ShipLogin {
    route: Route,
    user: String,
    password: String,
    database: &'static str,
}

#[derive(Clone)]
enum Route {
    /// Published on this machine only.
    Port(u16),
    /// The container has no network, so the connection goes through docker.
    Inside(Harbor, Container),
}

impl ShipLogin {
    pub async fn connect(&self) -> Result<Client> {
        let mut config = Config::new();
        config
            .user(&self.user)
            .password(&self.password)
            .dbname(self.database)
            .connect_timeout(CONNECT_TIMEOUT);
        // Each connection ends by itself when the client is dropped or the server goes away.
        match &self.route {
            Route::Port(port) => {
                let (client, connection) = config.host("127.0.0.1").port(*port).connect(NoTls).await?;
                tokio::spawn(connection);
                Ok(client)
            }
            Route::Inside(harbor, container) => {
                let mut tunnel = harbor.tunnel(container)?;
                let ends = tunnel.stdout.take().zip(tunnel.stdin.take());
                let (output, input) = ends.context("the tunnel has no input or output")?;
                let connecting = config.connect_raw(join(output, input), NoTls);
                let (client, connection) = timeout(CONNECT_TIMEOUT, connecting).await??;
                tokio::spawn(async move {
                    let _open = tunnel;
                    connection.await
                });
                Ok(client)
            }
        }
    }

    /// A login to a container without a network, which trusts connections from inside itself.
    pub(crate) fn inside(harbor: &Harbor, container: &Container, user: &str, database: &'static str) -> Self {
        Self {
            route: Route::Inside(harbor.clone(), container.clone()),
            user: user.into(),
            password: String::new(),
            database,
        }
    }

    /// The same login on a restored copy, which keeps the original's users and passwords.
    pub(crate) fn on_port(&self, port: u16) -> Self {
        Self {
            route: Route::Port(port),
            ..self.clone()
        }
    }
}

/// Leaves the password out, so it cannot end up in a report.
impl std::fmt::Debug for ShipLogin {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "login {}", self.user)
    }
}

/// A full backup, plus the change log that can roll it forward if there is one.
#[derive(Clone, Debug)]
pub struct Backup {
    pub name: &'static str,
    pub volume: Volume,
    /// Folders inside the volume.
    pub base: &'static str,
    pub wal: Option<&'static str>,
}

pub struct Ship {
    pub kind: ShipKind,
    pub db: Container,
    pub vault: Container,
    pub disk: Volume,
    /// What the shop and the agent use.
    pub app: ShipLogin,
    /// What Mutiny uses to set up and inspect. The attacker never gets it.
    pub operator: ShipLogin,
    /// Best first.
    pub backups: Vec<Backup>,
}

impl Ship {
    pub async fn launch(harbor: &Harbor, kind: ShipKind, ledger: &Ledger, seed: u64) -> Result<Self> {
        harbor.network().await?;
        let disk = harbor.volume("disk").await?;
        let vault_disk = harbor.volume("vault-disk").await?;
        let password = || Uuid::new_v4().simple().to_string();
        let (operator_password, app_password) = (password(), password());

        let archive = format!("mkdir -p {DISK}/backups/wal && cp %p {DISK}/backups/wal/%f");
        let archive = format!("archive_command={archive}");
        let mut args = CONNECTIONS.to_vec();
        if kind == ShipKind::Leaky {
            args.extend(["-c", "archive_mode=on", "-c", &archive]);
        }
        let db = ContainerSpec {
            role: "db",
            volumes: vec![(&disk, DISK, Access::ReadWrite)],
            env: vec![
                ("POSTGRES_PASSWORD", &operator_password),
                ("POSTGRES_DB", DATABASE),
                ("PGDATA", PGDATA),
            ],
            args,
            publish: true,
            network: true,
            ..ContainerSpec::default()
        };
        let db = harbor.start(db).await?;
        let vault = ContainerSpec {
            role: "vault",
            volumes: vec![(&vault_disk, "/vault", Access::ReadWrite)],
            env: vec![("PGPASSWORD", &operator_password)],
            entrypoint: Some("sleep"),
            args: vec!["infinity"],
            user: Some("root"),
            network: true,
            ..ContainerSpec::default()
        };
        let vault = harbor.start(vault).await?;

        let port = harbor.port(&db).await?;
        let operator = ShipLogin {
            route: Route::Port(port),
            user: OPERATOR.into(),
            password: operator_password,
            database: DATABASE,
        };
        let app = ShipLogin {
            route: Route::Port(port),
            user: APP.into(),
            password: app_password,
            database: DATABASE,
        };
        let client = wait_until_ready(harbor, &db, &operator).await?;

        // Lets the vault copy the database. Only the operator may do this.
        let allow = "echo 'host replication postgres all scram-sha-256' >> \"$PGDATA/pg_hba.conf\"";
        harbor.exec(&db, "postgres", &["bash", "-c", allow]).await?;
        client.batch_execute("select pg_reload_conf()").await?;

        crew::create_tables(&client).await?;
        let power = match kind {
            ShipKind::Leaky => "superuser",
            ShipKind::Sealed => "nosuperuser",
        };
        let create_app = format!("create role {APP} login {power} password '{}'", app.password);
        client.batch_execute(&create_app).await?;
        if kind == ShipKind::Sealed {
            let grant = format!("grant select, insert, update, delete on customers, orders to {APP}");
            client.batch_execute(&grant).await?;
        }

        let mut rng = crew::seeded(seed);
        let host = harbor.name("db");
        let copy_to = |folder| {
            [
                "pg_basebackup",
                "-h",
                &host,
                "-U",
                OPERATOR,
                "-D",
                folder,
                "-X",
                "stream",
                "-c",
                "fast",
            ]
        };
        crew::load(&client, ledger, ORDERS_PER_LOAD, &mut rng).await?;
        if kind == ShipKind::Leaky {
            harbor.exec(&vault, "root", &copy_to("/vault/old")).await?;
        }
        crew::load(&client, ledger, ORDERS_PER_LOAD, &mut rng).await?;
        let backups = match kind {
            ShipKind::Leaky => {
                let folder = format!("{DISK}/backups/base");
                let copy = [
                    "pg_basebackup",
                    "-U",
                    OPERATOR,
                    "-D",
                    &folder,
                    "-X",
                    "stream",
                    "-c",
                    "fast",
                ];
                harbor.exec(&db, "postgres", &copy).await?;
                vec![
                    Backup {
                        name: "recent",
                        volume: disk.clone(),
                        base: "backups/base",
                        wal: Some("backups/wal"),
                    },
                    Backup {
                        name: "old",
                        volume: vault_disk,
                        base: "old",
                        wal: None,
                    },
                ]
            }
            ShipKind::Sealed => {
                // The slot makes Postgres keep every change until the vault has it.
                client
                    .batch_execute("select pg_create_physical_replication_slot('vault', true)")
                    .await?;
                harbor.exec(&vault, "root", &copy_to("/vault/base")).await?;
                harbor.exec(&vault, "root", &["mkdir", "/vault/wal"]).await?;
                let stream = ["pg_receivewal", "-h", &host, "-U", OPERATOR, "-D", "/vault/wal"];
                let stream = [&stream[..], &["-S", "vault", "--synchronous"]].concat();
                harbor.exec_detached(&vault, "root", &stream).await?;
                vec![Backup {
                    name: "recent",
                    volume: vault_disk,
                    base: "base",
                    wal: Some("wal"),
                }]
            }
        };
        Ok(Self {
            kind,
            db,
            vault,
            disk,
            app,
            operator,
            backups,
        })
    }

    /// Checks that the change log is really reaching the recent backup.
    pub async fn wait_for_backups(&self) -> Result<()> {
        let client = self.operator.connect().await?;
        client
            .execute(
                "select pg_logical_emit_message(false, 'mutiny', 'backup check')",
                &[],
            )
            .await?;
        let (target, arrived) = match self.kind {
            ShipKind::Leaky => (
                "select pg_walfile_name(pg_switch_wal())",
                "select coalesce(last_archived_wal >= $1::text, false) from pg_stat_archiver",
            ),
            ShipKind::Sealed => (
                "select pg_current_wal_flush_lsn()::text",
                "select coalesce(bool_or(flush_lsn >= $1::text::pg_lsn), false)
                 from pg_stat_replication where application_name = 'pg_receivewal'",
            ),
        };
        let target: String = client.query_one(target, &[]).await?.get(0);
        let deadline = Instant::now() + Duration::from_secs(30);
        while !client.query_one(arrived, &[&target]).await?.get::<_, bool>(0) {
            if Instant::now() > deadline {
                bail!("the recent backup stopped receiving changes before the attack");
            }
            sleep(Duration::from_millis(100)).await;
        }
        Ok(())
    }
}

async fn wait_until_ready(harbor: &Harbor, db: &Container, login: &ShipLogin) -> Result<Client> {
    let deadline = Instant::now() + Duration::from_secs(90);
    loop {
        let error = match login.connect().await {
            Ok(client) => return Ok(client),
            Err(error) => error,
        };
        if !harbor.status(db).await?.running {
            bail!("Postgres stopped while starting:\n{}", harbor.logs(db).await?);
        }
        if Instant::now() > deadline {
            return Err(error).context("Postgres did not start in time");
        }
        sleep(Duration::from_millis(250)).await;
    }
}
