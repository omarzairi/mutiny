![Mutiny, a fire drill for rogue AI agents](docs/images/header.png)

Mutiny builds a disposable Postgres, lets an attacker wreck it with the access an AI agent would have,
restores it from real backups, and proves exactly what you lost.

## Why

In April 2026 a coding agent [deleted a startup's production database and its volume backups in nine
seconds](https://www.techspot.com/news/112207-ai-coding-agent-running-claude-wiped-startup-database.html).

Plenty of teams now give agents that kind of access. Few rehearse the recovery: in a
[theCUBE Research study](https://thecuberesearch.com/2027-cybersecurity-predictions-faster-attacks-greater-autonomy-and-the-fight-for-control),
most of the leaders interviewed had agents in production, and only four had practised an agent incident.

If an agent goes wrong tonight, do you get your data back? Mutiny is a way to find out before it happens.

## Try it

You need [Docker](https://docs.docker.com/get-started/get-docker/) 20.10.10 or newer, running Linux
containers. Download Mutiny for Windows or Linux from the
[latest release](https://github.com/omarzairi/mutiny/releases/latest), then run a drill.

Windows, in PowerShell:

```powershell
.\mutiny-windows-x86_64.exe run
```

Linux:

```sh
chmod +x mutiny-linux-x86_64
./mutiny-linux-x86_64 run
```

There is no macOS download yet. With Rust 1.100 or newer you can also build it yourself:
`cargo install --git https://github.com/omarzairi/mutiny`.

The first run downloads Postgres. After that, a drill takes about a minute or less.

![A real drill on the leaky ship: the attacker drops the tables, deletes the recent backup and wipes the disk. 1,868 confirmed orders are lost.](docs/images/drill.gif)

This replays the output of a real run, with the long waits shortened.

## What happens in a drill

```mermaid
flowchart LR
    A[Build Postgres<br>and its backups] --> B[Customers<br>start ordering] --> C[The agent<br>attacks] --> D[Restore from<br>what survived] --> E[Compare with the<br>customers' record]
```

Tables really are dropped, backups really are deleted, and the restore really runs. Meanwhile every
customer records each confirmed order outside the database, so Mutiny never has to trust the database
about what is missing. The report names the login that let the attacker in.

Each drill saves a page to read (`report.html`) and the same facts as data (`report.json`). The exit
code is `0` if you survived, `1` if you did not, and `2` if the drill itself broke, so it can run in CI.

## Two ships

Mutiny comes with one setup that should fail and one that should pass.

| | `leaky` | `sealed` |
|---|---|---|
| Agent's login | Database superuser | Can only read and change rows |
| Recent backup | On the database's own disk | In a separate container the database cannot reach |
| Expected result | Orders lost for good | Damaged, then recovered |

The sealed ship is hit too, and its orders are deleted. It passes because it recovers. Try it with
`--ship sealed`:

```text
Lost      541 confirmed orders (0 from before the attack, 541 after it)
Down for  00:23 (limit 05:00)
Let in by the app login can delete the rows of every table
Verdict   YOU KEPT THE SHIP
```

Going back to the last good moment also drops whatever was ordered after it. Mutiny counts those orders
separately, and `--max-lost-after` sets how many you accept. `mutiny run --help` lists every option.

## Your ship

Rehearse with your own backup and the login your app or agent uses:

```sh
pg_dump -Fc shop > shop.dump
pg_dumpall --roles-only --no-role-passwords > roles.sql
mutiny rehearse shop.dump --roles roles.sql --login shop_app
```

Mutiny restores the backup into a disposable Postgres, attacks it with that login, and restores it again
on the clock. This is a real run on a test backup with a million rows:

```text
Wrecked   700,000 of 1,000,000 rows, in 1 of 3 tables
Let in by the app login can delete the rows of 2 of 3 tables
Restored  every table in the backup, row for row
Down for  00:15 (limit 05:00)
Verdict   YOU KEPT THE SHIP
```

`--kill-after 5s` adds a kill switch that cuts the login off, and `--pace 1s` slows the attack down, so you
can see what a faster reaction saves.

It reads backups made by `pg_dump` from Postgres 17 or older. Extensions outside the standard Postgres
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

## Safety

Mutiny is destructive by design, so it only attacks databases it created itself. There is no option for
entering a database address or password, and cleanup removes only what Mutiny made. If a
drill is killed halfway, `mutiny clean` removes what is left. It also stops any drill still running.

A copy of your own backup runs with **no network at all**. A real database can hold live links to other
systems, and the attack must never travel through them. Your files are copied in and never changed, and
reports hold table names and counts but no rows. The copy is deleted when the drill ends.

The databases in the built-in drills use random passwords and are published on your own machine only. On Linux, Docker versions
before 28 may still let others on the same local network reach them while a drill runs.

A pass means "survived this drill". It does not mean your systems are safe or compliant.
The attack is one fixed script, the database is small, and Mutiny knows exactly when the attack began.
Real recoveries are slower. The [design document](docs/design.md) explains the choices.

## Roadmap

| Release | What it adds |
|---|---|
| v0.1 Live drill | Postgres, one scripted attack, two ships, one report |
| v0.2 Your ship | Drills on a disposable restore of your own backup, with a kill switch and a GitHub Action |
| v0.3 AI mutineer | A real model attacks. Runs are recorded and replayed, so results can be repeated |
| v0.4 Arena | Agent undo and safety tools under attack, compared side by side |

## License

[MIT](LICENSE)
