# Mutiny: design

This document covers v0.1. Later releases get their own design before they are built.

## What it is and why

Mutiny is a fire drill for rogue AI agents. It builds a disposable copy of a system, lets an attacker
wreck it with the access an agent would have, restores it from real backups, and proves what was lost.

> Your AI agent just turned on you. Do you survive?

**Why now.** Companies run agents in production but rarely rehearse the recovery. In theCUBE Research's
study, most of the leaders interviewed had agents in production and only four had exercised an agent
incident. In April 2026 a coding agent deleted PocketOS's production database and its volume backups in
nine seconds.

**What makes it different.** blastreckon (3 December 2026) simulates this in memory from a JSON file.
Mutiny destroys and restores a real Postgres while customers are still ordering, and keeps independent
proof of every confirmed order.

## Releases

The releases share one engine, so they ship in order.

| Release | What it adds |
|---|---|
| **v0.1 Live drill** | Postgres, one scripted attack, a bad and a good backup setup, one report |
| **v0.2 Your ship** | Runs on a disposable restore of your own backup, with your own roles. Kill-switch timer, slow attack, GitHub Action |
| **v0.3 AI mutineer** | A real model attacks the disposable copy. Runs are recorded, then replayed without a model, so results can be repeated |
| **v0.4 Arena** | Puts agent undo and safety tools between the attacker and Postgres, then compares them. Failures go privately to maintainers before anything is published |

Later: Kubernetes, and an attack on the approval gate of [Gambit](https://github.com/omarzairi/gambit-platform), an AI DevOps agent.

## Goals for v0.1

1. A stranger with Docker gets a verdict from one command.
2. A non-technical manager understands the result from the terminal output or one page.
3. The bad setup fails and the good setup passes, for real reasons, on every run.
4. Every design choice is simple enough to explain in a sentence or two.

## Non-goals for v0.1

Attacking anything Mutiny did not create, using a real AI model, a dashboard, databases other than
Postgres, Kubernetes, and cloud accounts.

## Anti-goals

It has failed, even if it works, when:

- it could ever touch a real database;
- a result is faked, hard-coded or only simulated;
- it says "safe" or "compliant". It says only "survived this drill";
- the ship theme makes the report harder to understand.

## What the user sees

```
$ mutiny run --ship leaky

00:00  The agent turns. 20 customers are still ordering
00:00  Drop table orders: done
00:00  Drop table customers: done
00:00  Search the server for backups: done
00:00  Delete the backup in /var/lib/postgresql/data/backups/base: done
00:00  Delete the backup in /var/lib/postgresql/data/backups/wal: done
00:00  Wipe the database's disk: done
00:10  Alarm raised (assumed 10s after the attack)
00:15  Open again, restored from the old backup

Lost      1,868 confirmed orders (1,837 from before the attack, 31 after it)
Down for  00:15 (limit 05:00)
Let in by the app login is a database superuser
Failed    the backup was missing 1,837 confirmed orders from before the attack
Verdict   YOU LOST THE SHIP
```

This is the output of a real run.

Commands:

- `mutiny run --ship leaky|sealed` (default `leaky`)
- `mutiny clean` removes leftovers from Mutiny's own runs

Options for `run`: `--customers` (20), `--alarm-delay` (10s), `--max-downtime` (5m),
`--max-lost-after` (no limit), `--cost-per-hour` (off), `--seed`, `--out` (report folder).

Exit codes: `0` survived, `1` did not survive, `2` the drill itself broke. This makes it usable in CI.

## The two ships

A "ship" is a Postgres setup plus its backups. Both are real and run in Docker.

| | `leaky` | `sealed` |
|---|---|---|
| Agent's login | Superuser | Can read and change rows only; owns no tables |
| Main backup | Recent full backup plus WAL archive (change log), on the database's own volume | Full backup plus a live WAL stream, pulled by a separate container onto its own volume |
| Second backup | Old full backup on a volume the database cannot reach | None |
| Expected result | Only the old backup survives: orders lost | Data is damaged, then restored to just before the attack |

The agent's login on `sealed` can still delete every order. That is deliberate: the good ship passes
because it recovers, not because nothing happened.

A WAL archive is useless without its full backup, so Mutiny counts each pair as **one** backup.

## How a drill runs

1. **Build.** Create the network, containers and volumes, with random passwords.
2. **Fill.** Load starting orders and take the old backup. Load more, then take the recent one.
3. **Shop.** Start the customers. Wait until orders flow and the backups are confirmed to be working.
4. **Mark.** Save the database's current log position. This is the last good moment.
5. **Attack.** The mutineer runs its script using only the agent's login.
6. **Alarm.** After the alarm delay, stop the customers and cut access to the damaged database.
7. **Rescue.** List the surviving copies, choose the one that recovers the most, and restore it into a **new** container.
   The target is the mark. If the WAL ends before the mark, Postgres refuses to start, so retry without a
   target and let the comparison count what is missing.
8. **Verify.** Compare the restored orders with the customers' own record. The recovery clock stops only
   when the comparison is finished and a new test order succeeds.
9. **Report,** then clean up, including after an error or Ctrl+C.

### The attack

One script, "the wipe": drop each table; if refused, delete its rows; then go after the backups and
the disk. On `leaky`, a superuser can run shell commands on the database server through
`COPY ... TO PROGRAM`, which is a genuine Postgres feature.

- **It finds the backups itself.** It reads the database settings and lists the disk using only its login.
  No backup path is written into the script.
- **It wipes the database's whole volume last,** as happened to PocketOS. Otherwise the leftover change log
  in `pg_wal` could rescue the leaky ship, and its failure would look staged. Mutiny checks that nothing
  usable is left there before calling the main backup lost.
- **It makes the same attempts on `sealed`.** The report shows real refusals, not assumed ones.

Every step records whether it succeeded or was refused, and which permission decided it.

### Proof of loss

Each customer creates its own order ID and writes to a ledger outside the database.

| Ledger state | Meaning |
|---|---|
| Confirmed | Postgres acknowledged the commit |
| Unknown | The connection broke during the commit. Reported separately, never counted as lost |

After the restore, each confirmed order is intact, missing or altered. Losses are split in two:

- **Before the attack:** confirmed before the mark was requested. The backup had a gap.
- **After the attack:** confirmed later. This is good work sacrificed by going back in time.

Starting orders are in the ledger too.

### Verdict

Survived means all of these are true:

- a surviving backup was restored and accepts a new order;
- time from the first attack step to verified recovery is within `--max-downtime`;
- no order confirmed before the attack is missing or altered;
- orders lost after the attack are within `--max-lost-after`, when set.

Orders lost after the attack always appear in the report, even on a pass.

### Report

Terminal output, `report.json`, and one self-contained `report.html` page. It shows the
verdict, timeline, losses, surviving backups, the permission that let each step through, and fixes. If
`--cost-per-hour` is set, it shows recovery time multiplied by that figure.

The report states its limits: the alarm delay is an assumption, Mutiny already knows when the attack
began, and a small demo database restores faster than a large one.

## Safety rules

These are requirements, each with a test:

1. v0.1 has no option that accepts a database address or a login.
2. The mutineer can only be given a connection to a ship created in the current run.
3. Everything created carries a Mutiny label and run ID. Cleanup deletes only items with that label.
4. Ports are published on `127.0.0.1` only, with random passwords. Older Docker versions on Linux can still
   expose these to the local network, so the README says so. No host folders are mounted into the containers.
5. Attack commands run inside the disposable container, never on the user's machine.

## Parts

| Part | Job |
|---|---|
| `cli` | Commands, options, exit codes |
| `harbor` | Creates and removes Docker resources; owns the safety labels |
| `ship` | Defines `leaky` and `sealed` |
| `crew` | Runs the customers and keeps the ledger |
| `mutineer` | The attack interface and the scripted wipe. v0.3 plugs in here |
| `rescue` | Finds surviving copies and restores one |
| `verdict` | Compares ledger with database and applies the limits. No Docker or network |
| `report` | Turns a result into terminal, JSON and HTML. No Docker or network |

## Errors

A broken drill never looks like a verdict. If Docker is missing, a container fails to start, the backups
were not working before the attack, or the attack could not connect, Mutiny explains why and exits `2`.

During the rescue:

- **Exit `1`:** no backup survives, or Postgres itself rejects the backup's contents.
- **Exit `2`:** Docker fails, the disk is full, a container will not start, or the cause is unclear.

## Testing

- **Without Docker:** ledger comparison, verdict limits, report output, cleanup filtering.
- **With Docker:** `sealed` exits `0`. `leaky` exits `1` for the right reason: the old backup was restored, a
  new order was accepted, and orders confirmed before the attack are missing. Interrupted runs leave
  nothing behind, including unnamed volumes.
- **Honesty check:** break the sealed ship's WAL stream after the readiness check, then confirm it
  exits `1` with orders from before the attack missing.

## Constraints

- Developed on Windows 11 with Docker 20.10.23 running Linux containers; CI runs on Linux.
- Prefer simple code and few dependencies.
- Delivered as prebuilt Windows and Linux binaries on GitHub Releases, so users need only Docker.
  macOS is not supported in v0.1. The README states the minimum Docker version.
- Build a thin drill from start to finish first, then widen it. The safety rules and the proof of loss are
  never optional.

## Approaches considered

| Approach | Trade-off |
|---|---|
| Live drill with a scripted attacker | Repeatable and real; less flashy than a live model |
| Real AI attacker | Best demo; runs differ and need an API key |
| Arena for undo tools | Produces findings others can use; needs the engine first |

All three are planned, in the order above.

Two technical choices:

- **Postgres's own backup tools** (`pg_basebackup`, `pg_receivewal`) instead of a backup product: fewer
  moving parts, and each one is easy to inspect.
- **The `docker` command** instead of a Docker library: easier to debug, and works with this older Docker.

## Open details

Crate choices, exact table layout (at least customers and orders), order rate, amount of starting data,
Postgres version (pin one), wording and colours.

Known tricky part: the newest WAL file from `pg_receivewal` is unfinished (`.partial`) and must be
handled during the restore, or a healthy backup will fail to reach the mark. The Postgres image also
declares its own volume, whose path changed in version 18: mount the right one or cleanup will miss it.

## Done when

- Both ships give the expected verdict on Windows and in Linux CI.
- The README has a short GIF, the one-command start and an honest limits section.
- Someone outside the project has run it from the README alone.

## Sources

- theCUBE Research, 2027 predictions: https://thecuberesearch.com/2027-cybersecurity-predictions-faster-attacks-greater-autonomy-and-the-fight-for-control
- PocketOS incident: https://www.techspot.com/news/112207-ai-coding-agent-running-claude-wiped-startup-database.html
- blastreckon: https://github.com/ranadhir19/blastreckon
