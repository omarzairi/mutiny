![Mutiny, a fire drill for rogue AI agents](docs/images/header.png)

Mutiny builds a disposable Postgres, lets an attacker wreck it with the access an AI agent would have,
restores it from real backups, and proves exactly what you lost.

**Status:** designed, not built yet. There is nothing to install today. This page describes v0.1 as
planned, and the [design document](docs/design.md) has the details.

## Why

In April 2026 a coding agent [deleted a startup's production database and its volume backups in nine
seconds](https://www.techspot.com/news/112207-ai-coding-agent-running-claude-wiped-startup-database.html).

Plenty of teams now give agents that kind of access. Few rehearse the recovery: in a
[theCUBE Research study](https://thecuberesearch.com/2027-cybersecurity-predictions-faster-attacks-greater-autonomy-and-the-fight-for-control),
most of the leaders interviewed had agents in production, and only four had practised an agent incident.

If an agent goes wrong tonight, do you get your data back? Mutiny is a way to find out before it happens.

## A drill

```text
$ mutiny run --ship leaky

00:00  The agent turns. 20 customers are still ordering
00:02  Orders table dropped
00:03  Recent backup deleted, database disk wiped
00:13  Alarm raised (assumed 10s after the attack)
01:41  Restored from the old backup

Lost      1,204 confirmed orders
Let in by the app login is a database superuser
Verdict   YOU LOST THE SHIP
```

This is a mock-up with invented numbers. A recording of a real run will replace it.

```mermaid
flowchart LR
    A[Build Postgres<br>and its backups] --> B[Customers<br>start ordering] --> C[The agent<br>attacks] --> D[Restore from<br>what survived] --> E[Compare with the<br>customers' record]
```

Tables really are dropped, backups really are deleted, and the restore really runs. Meanwhile every
customer records each confirmed order outside the database, so Mutiny never has to trust the database
about what is missing. The report names the permission that let each step through, and the exit code says
whether you survived, so a drill can run in CI.

## Two ships

Mutiny comes with one setup that should fail and one that should pass.

| | `leaky` | `sealed` |
|---|---|---|
| Agent's login | Database superuser | Can only read and change rows |
| Recent backup | On the database's own disk | In a separate container the database cannot reach |
| Expected result | Orders lost for good | Damaged, then recovered |

The sealed ship is hit too, and its orders are deleted. It passes because it recovers.

## Safety

Mutiny is destructive by design, so v0.1 only attacks databases it created itself. There is no option for
entering a database address or login, and cleanup removes only what Mutiny made.

A pass means "survived this drill". It does not mean your systems are safe or compliant.

## Roadmap

| Release | What it adds |
|---|---|
| v0.1 Live drill | Postgres, one scripted attack, two ships, one report |
| v0.2 Your ship | Drills on a disposable restore of your own backup, a kill-switch timer, a GitHub Action |
| v0.3 AI mutineer | A real model attacks. Runs are recorded and replayed, so results can be repeated |
| v0.4 Arena | Agent undo and safety tools under attack, compared side by side |

## License

[MIT](LICENSE)
