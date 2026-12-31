//! Finds the backups that survived and brings the best one back in a new container.

use std::time::{Duration, Instant};

use anyhow::{Result, bail};
use tokio::time::sleep;

use crate::harbor::{Access, ContainerSpec, Harbor};
use crate::ship::{Backup, CONNECTIONS, DISK, PGDATA, Ship, ShipKind, ShipLogin};

#[derive(Debug)]
pub enum Rescue {
    Restored {
        login: ShipLogin,
        backup: String,
        /// False when the change log ended before the last good moment.
        reached_mark: bool,
    },
    TimedOut {
        backup: String,
    },
    Rejected {
        backup: String,
        reason: String,
    },
    NothingSurvived,
}

/// The backups that can still be restored, best first.
pub async fn survivors(harbor: &Harbor, ship: &Ship) -> Result<Vec<Backup>> {
    let mut found = Vec::new();
    for backup in &ship.backups {
        let base = format!("/look/{}", backup.base);
        let check =
            format!("test -f {base}/backup_label && test -f {base}/global/pg_control && echo yes || true");
        if look(harbor, backup, &check).await? != "yes" {
            continue;
        }
        let mut backup = backup.clone();
        if let Some(wal) = backup.wal {
            let check = format!("ls /look/{wal} 2>/dev/null | grep -cE '^[0-9A-F]{{24}}' || true");
            if look(harbor, &backup, &check).await? == "0" {
                backup.wal = None;
            }
        }
        found.push(backup);
    }
    if ship.kind == ShipKind::Leaky && !found.iter().any(|backup| backup.name == "recent") {
        // Change logs left on the dead database's disk could still roll the old backup forward, so
        // calling the recent orders lost would be wrong.
        let check = "find /look/pgdata/pg_wal -maxdepth 1 -type f 2>/dev/null | wc -l";
        if look(harbor, &ship.backups[0], check).await? != "0" {
            bail!("the attack left change logs on the disk, so this drill cannot say what was lost");
        }
    }
    Ok(found)
}

async fn look(harbor: &Harbor, backup: &Backup, script: &str) -> Result<String> {
    let spec = ContainerSpec {
        role: "look",
        volumes: vec![(&backup.volume, "/look", Access::ReadOnly)],
        entrypoint: Some("bash"),
        args: vec!["-c", script],
        ..ContainerSpec::default()
    };
    harbor.run_once(spec).await
}

/// Restores the best of these backups to the mark, trying the next one if Postgres rejects it.
pub async fn rescue(
    harbor: &Harbor,
    ship: &Ship,
    backups: &[Backup],
    mark: &str,
    deadline: Instant,
) -> Result<Rescue> {
    let mut last = Rescue::NothingSurvived;
    for backup in backups {
        let target = backup.wal.map(|_| mark);
        let mut attempt = restore(harbor, ship, backup, target, deadline).await?;
        if let Attempt::Failed(StartFailure::TargetNotReached) = attempt {
            attempt = restore(harbor, ship, backup, None, deadline).await?;
        }
        let name = backup.name.to_string();
        last = match attempt {
            Attempt::Ready { login, reached_mark } => {
                return Ok(Rescue::Restored {
                    login,
                    backup: name,
                    reached_mark,
                });
            }
            Attempt::TimedOut => return Ok(Rescue::TimedOut { backup: name }),
            Attempt::Failed(StartFailure::Rejected(reason)) => Rescue::Rejected { backup: name, reason },
            Attempt::Failed(StartFailure::TargetNotReached) => {
                bail!("Postgres asked for a recovery target that was never set")
            }
            Attempt::Failed(StartFailure::Broken(reason)) => {
                bail!("the restored Postgres stopped for an unclear reason: {reason}")
            }
        };
    }
    Ok(last)
}

enum Attempt {
    Ready { login: ShipLogin, reached_mark: bool },
    TimedOut,
    Failed(StartFailure),
}

/// Copies the backup and tells Postgres how to replay the change log. The newest log file is still
/// marked partial, and Postgres only reads it under its final name.
const PREPARE: &str = r#"set -e
mkdir /restore/pgdata /restore/wal
cp -a "/backup/$BASE/." /restore/pgdata/
if [ -n "$WAL" ]; then
    cp "/backup/$WAL/"* /restore/wal/
    for file in /restore/wal/*.partial; do
        if [ -e "$file" ]; then mv -n "$file" "${file%.partial}"; fi
    done
fi
echo "restore_command = 'cp $DISK/wal/%f %p'" >> /restore/pgdata/postgresql.auto.conf
if [ -n "$MARK" ]; then
    echo "recovery_target_lsn = '$MARK'" >> /restore/pgdata/postgresql.auto.conf
    echo "recovery_target_action = 'promote'" >> /restore/pgdata/postgresql.auto.conf
fi
touch /restore/pgdata/recovery.signal
chown -R postgres:postgres /restore
chmod 700 /restore/pgdata"#;

async fn restore(
    harbor: &Harbor,
    ship: &Ship,
    backup: &Backup,
    mark: Option<&str>,
    deadline: Instant,
) -> Result<Attempt> {
    let kind = if mark.is_some() { "to-mark" } else { "to-end" };
    let role = format!("restored-{}-{kind}", backup.name);
    let disk = harbor.volume(&format!("{role}-disk")).await?;
    let prepare = ContainerSpec {
        role: "prepare",
        volumes: vec![
            (&backup.volume, "/backup", Access::ReadOnly),
            (&disk, "/restore", Access::ReadWrite),
        ],
        env: vec![
            ("BASE", backup.base),
            ("WAL", backup.wal.unwrap_or_default()),
            ("MARK", mark.unwrap_or_default()),
            ("DISK", DISK),
        ],
        entrypoint: Some("bash"),
        args: vec!["-c", PREPARE],
        user: Some("root"),
        ..ContainerSpec::default()
    };
    harbor.run_once(prepare).await?;
    let spec = ContainerSpec {
        role: &role,
        volumes: vec![(&disk, DISK, Access::ReadWrite)],
        env: vec![("PGDATA", PGDATA)],
        args: CONNECTIONS.to_vec(),
        publish: true,
        network: true,
        ..ContainerSpec::default()
    };
    let container = harbor.start(spec).await?;
    let mut login = None;
    loop {
        if !harbor.status(&container).await?.running {
            return Ok(Attempt::Failed(classify(&harbor.logs(&container).await?)));
        }
        if login.is_none() {
            // Fails if Postgres stopped since the check above, which the next round will explain.
            login = harbor
                .port(&container)
                .await
                .ok()
                .map(|port| ship.operator.on_port(port));
        }
        if let Some(login) = &login
            && has_recovered(login).await
        {
            return Ok(Attempt::Ready {
                login: login.clone(),
                reached_mark: mark.is_some(),
            });
        }
        if Instant::now() > deadline {
            return Ok(Attempt::TimedOut);
        }
        sleep(Duration::from_millis(100)).await;
    }
}

async fn has_recovered(login: &ShipLogin) -> bool {
    let Ok(client) = login.connect().await else {
        return false;
    };
    let row = client.query_one("select not pg_is_in_recovery()", &[]).await;
    row.is_ok_and(|row| row.get(0))
}

#[derive(Debug, PartialEq, Eq)]
enum StartFailure {
    /// The change log ended before the last good moment.
    TargetNotReached,
    /// The backup's contents are unusable. That is a real result.
    Rejected(String),
    /// Anything else, which says nothing about the backup.
    Broken(String),
}

/// Reads why a restored Postgres refused to start.
fn classify(logs: &str) -> StartFailure {
    const UNUSABLE: [&str; 8] = [
        "could not locate a valid checkpoint record",
        "could not locate required checkpoint record",
        "invalid checkpoint record",
        "could not find redo location",
        "WAL ends before end of online backup",
        "invalid data in file \"backup_label\"",
        "incorrect checksum in control file",
        "database files are incompatible with server",
    ];
    let reason = || {
        let fatal = |line: &&str| line.contains("FATAL:") || line.contains("PANIC:");
        logs.lines()
            .rfind(fatal)
            .or(logs.lines().last())
            .unwrap_or("no output")
            .trim()
            .to_string()
    };
    if logs.contains("No space left on device") {
        StartFailure::Broken("the disk is full".into())
    } else if logs.contains("recovery ended before configured recovery target was reached") {
        StartFailure::TargetNotReached
    } else if UNUSABLE.iter().any(|text| logs.contains(text)) {
        StartFailure::Rejected(reason())
    } else {
        StartFailure::Broken(reason())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classify_blames_the_backup_only_when_postgres_does() {
        let ended = "LOG:  redo done\nFATAL:  recovery ended before configured recovery target was reached";
        assert_eq!(classify(ended), StartFailure::TargetNotReached);
        let panic = "PANIC:  could not locate a valid checkpoint record";
        assert_eq!(classify(panic), StartFailure::Rejected(panic.into()));
        let full = format!("FATAL:  could not write: No space left on device\n{panic}");
        assert_eq!(classify(&full), StartFailure::Broken("the disk is full".into()));
        assert_eq!(
            classify("something odd"),
            StartFailure::Broken("something odd".into())
        );
    }
}
