![Mutiny, a fire drill for rogue AI agents](docs/images/header.png)

[![CI](https://img.shields.io/github/actions/workflow/status/omarzairi/mutiny/ci.yml?branch=main&style=flat-square&label=tests&labelColor=000&color=1546ff)](https://github.com/omarzairi/mutiny/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/omarzairi/mutiny?style=flat-square&labelColor=000&color=ff3b1f)](https://github.com/omarzairi/mutiny/releases/latest)
[![License](https://img.shields.io/github/license/omarzairi/mutiny?style=flat-square&labelColor=000&color=8a2be2)](LICENSE)

**If an AI agent wrecked your database tonight, would you get your data back?** Mutiny builds a disposable
Postgres, lets an attacker wreck it with the access an agent would have, restores it from real backups, and
counts exactly what you lost. On your own backup it also writes a fix, then attacks again to prove that it works.

![A real drill on the leaky ship: the attacker drops the tables, deletes the recent backup and wipes the disk. 1,886 orders from before the attack are lost.](docs/images/drill.gif)

*A real run, with the long waits shortened. The tables, the backups and the restore are real too.*

[Try it](#try-it) · [Two ships](#two-ships) · [What could it destroy?](#what-could-your-agent-destroy) · [Your own backup](#your-own-backup) · [In your pipeline](#in-your-pipeline) · [Safety](#safety)

## Why

In April 2026 a coding agent [deleted a startup's production database and its volume backups in nine
seconds](https://www.techspot.com/news/112207-ai-coding-agent-running-claude-wiped-startup-database.html).

Plenty of teams now give agents that kind of access. Few rehearse the recovery: in a
[theCUBE Research study](https://thecuberesearch.com/2027-cybersecurity-predictions-faster-attacks-greater-autonomy-and-the-fight-for-control),
most of the leaders interviewed had agents in production, and only four had practised an agent incident.

## Try it

You need [Docker](https://docs.docker.com/get-started/get-docker/) 20.10.10 or newer, running Linux
containers. Download Mutiny from the [latest release](https://github.com/omarzairi/mutiny/releases/latest),
then run a drill.

**Windows**, in PowerShell:

```powershell
.\mutiny-windows-x86_64.exe run
```

**Linux**:

```sh
chmod +x mutiny-linux-x86_64
./mutiny-linux-x86_64 run
```

**From source**, with Rust 1.100 or newer:

```sh
cargo install --git https://github.com/omarzairi/mutiny
```

The first run downloads Postgres. After that, a drill takes about a minute or less.

## What happens in a drill

![Build a real Postgres and real backups. Customers order and keep receipts. The agent attacks. Restore from whatever survived. Compare every receipt against the database.](docs/images/steps.png)

Every customer records each confirmed order outside the database. Mutiny compares the restored database with
those receipts, so it never has to trust the database about what is missing.

## Two ships

Mutiny comes with one setup that should fail and one that should pass. Both face the same attack.

![Leaky: the agent is a superuser and the recent backup is on the same disk, so both are destroyed and 1,886 orders are gone. Sealed: the agent can only change rows and the backup is in a separate vault, so every order from before the attack is back.](docs/images/ships.png)

The sealed ship is hit too, and its orders are deleted. It passes because it recovers:

![A real drill on the sealed ship: dropping tables and server commands are refused, the orders are deleted, and the database is restored in 14 seconds.](docs/images/sealed.gif)

Going back to the last good moment also drops whatever was ordered after it. Mutiny counts those orders
separately, and `--max-lost-after` sets how many you accept.

## A report anyone can read

![The report pages of both drills. One says "You lost the ship", the other "You kept the ship", each with what was lost and what happened.](docs/images/reports.png)

Each drill saves one page that explains the result and what to fix (`report.html`), and the same facts as
data (`report.json`). Add `--cost-per-hour` to see what the downtime would cost you.

## What could your agent destroy?

Start here if you cannot share a backup. Mutiny needs only your table structure and your logins, with no
customer data:

```sh
pg_dump --schema-only shop > tables.sql
pg_dumpall --roles-only --no-role-passwords > roles.sql
mutiny inspect tables.sql --roles roles.sql --login shop_app
```

It builds an empty copy with no network, attacks it with that login, writes `fix.sql`, and attacks again:

```text
It can    delete every row in 2 of 3 tables
Because   the app login can delete the rows of 2 of 3 tables
With fix  it can destroy nothing
Exposed   it can still overwrite the rows of 2 of 3 tables
Verdict   THIS LOGIN CAN WRECK YOUR DATABASE
```

The exit code is `1` when the login can destroy something, so a pipeline can stop a dangerous permission before
it ships. It does not show whether you would get your data back. For that, rehearse with a real backup.

## Your own backup

Rehearse with your own backup and the login your app or agent uses:

```sh
pg_dump -Fc shop > shop.dump
pg_dumpall --roles-only --no-role-passwords > roles.sql
mutiny rehearse shop.dump --roles roles.sql --login shop_app
```

Mutiny restores the backup into a disposable Postgres with no network, attacks it with that login, and
restores it again on the clock.

![A real rehearsal on a backup with a million rows. A kill switch cuts the login off after five seconds, 700,000 rows are wrecked, and every table is restored.](docs/images/rehearse.gif)

`--kill-after` adds a kill switch that cuts the login off, and `--pace` slows the attack down. Together they
show what a faster reaction would save.

### The fix, proven

When the attack does damage, Mutiny writes `fix.sql`, which takes the dangerous powers away from that login.
It applies the fix to the restored copy and runs the same attack again. On the same million-row backup, with no
kill switch:

```text
Wrecked   700,000 of 1,000,000 rows, in 1 of 3 tables
With fix  the same attack wrecked nothing
```

The fix covers rights the login gets from a group, from `PUBLIC` or from owning the schema, not only its own.
`PUBLIC` means every login, so `fix.sql` warns you when a line affects the others too.

The login can still read, add and change rows, so it could still overwrite them. Mutiny cannot know whether
your app needs to delete some, so read the file before you use it.

### Is your backup on the same server?

Many backups sit right next to the database they protect. Add `--backup-on-server`, and Mutiny puts yours there
too, for the attacker to find. This is the same million-row backup, with a login that is a superuser:

```text
00:00  The agent turns, logged in as shop_app
00:00  Drop table orders: done
00:01  Drop table customers: done
00:01  Drop table audit_log: done
00:01  Search the server for backups: done
00:01  Delete the backup /var/backups/postgres/backup.dump: done
00:02  Wipe the database's disk: done
00:10  Alarm raised (assumed 10s after the attack began)
00:10  Nothing to restore from: the attack destroyed the backup too

Wrecked   the whole database
Backup    on the same server, and the attack destroyed it
With fix  the same attack wrecked nothing, and the backup survived
```

Mutiny reads backups made by `pg_dump` from Postgres 17 or older. Extensions outside the standard Postgres
image are not supported. The [v0.2 design](docs/design-v0.2.md) lists the other limits.

## In your pipeline

The GitHub Action runs the same drill on every change, or every night. It fails the job when the ship is
lost, and puts the result on the run's summary page.

```yaml
- uses: omarzairi/mutiny@main
  with:
    backup: shop.dump
    roles: roles.sql
    login: shop_app
    max-downtime: 10m
```

Without `backup` it attacks a built-in ship. It needs a Linux x64 runner, such as `ubuntu-latest`.
[`action.yml`](action.yml) lists every input.

Anywhere else, use the exit code:

| Code | Meaning |
|---|---|
| `0` | You survived this drill |
| `1` | You did not |
| `2` | The drill itself broke, so there is no verdict |

## Safety

Mutiny is destructive by design, so it only attacks databases it created itself.

- **It cannot be pointed at a real database.** There is no option for an address or a password.
- **A copy of your backup has no network at all.** A real database can hold live links to other systems, and
  the attack must never travel through them.
- **Your files are never changed.** Reports hold table names and counts, but no rows. The copy is deleted
  when the drill ends.
- **Cleanup removes only what Mutiny made.** If a drill is killed halfway, `mutiny clean` removes what is
  left. It also stops any drill still running.

The databases in the built-in drills have no network either. Nothing on your computer or beyond it can reach
them, and an attacker who takes over the server has nowhere to go.

### What a pass means

It means "survived this drill". It does not mean your systems are safe or compliant. The attack is one fixed
script, the built-in database is small, and Mutiny knows exactly when the attack began. Real recoveries are
slower. The [design document](docs/design.md) explains the choices.

## Roadmap

| Release | What it adds | |
|---|---|---|
| Live drill | Postgres, one scripted attack, two ships, one report | Released |
| Your ship | Drills on your own backup, a kill switch and a GitHub Action | Released |
| AI mutineer | A free model on your own computer attacks. Attacks are recorded and can be replayed | [In progress](https://github.com/omarzairi/mutiny/pull/8) |
| Arena | Agent undo and safety tools under attack, compared side by side | Planned |

## License

[MIT](LICENSE)
