# Mutiny v0.2: your ship

`mutiny rehearse` runs a drill on a disposable copy of **your own** backup, with your own logins.

```
mutiny rehearse shop.dump --roles roles.sql --login app
```

It answers three questions: does the backup restore, how much can this login destroy, and how long does
recovery take?

## How it runs

1. **Restore** the backup into a disposable Postgres and record every table: its row count and a checksum
   of its contents.
2. **Attack** with the login you named and the powers it has in your roles. The attack covers every
   schema.
3. **Kill switch** (optional). After `--kill-after`, the login is blocked and its sessions are ended, as an
   operator would do. `--pace` slows the attack down, so you can see what a fast reaction saves. Without it, the alarm ends the attack the same way after `--alarm-delay`.
4. **Measure** what the attack destroyed.
5. **Recover** by restoring the backup again into a new container, on the clock.
6. **Compare** every table with the first restore.

You survive if the backup restores, every table matches, and it fits within `--max-downtime`.

## Safety

- **The copy has no network at all.** A real database can hold live links to other systems, such as foreign
  servers and subscriptions. An attack on the copy must never travel through them. Mutiny talks to Postgres
  through `docker exec` instead of a port.
- **Your files are only read.** They are copied into the container, never mounted.
- **There is still no option for a database address or password.** The only input is a file.
- **Reports hold table names, row counts and permission errors, never rows.** Other Postgres messages are
  reduced to an error code, because a trigger can put data in them. If a backup does not restore, the
  reason is shown in the terminal only.
- The copy holds your real data until the drill ends. Cleanup removes it.

## Limits

- Backups made by `pg_dump`, as a plain, custom or tar file, from Postgres 17 or older. Plain files made
  with `--create`, and files from `pg_dumpall`, are not supported, except for the roles.
- Backups made with `--no-owner` or `--no-acl` leave out what the login may do. If that leaves the login
  with no rights at all, the drill stops without a verdict.
- A backup that does not restore gives exit code 2, not a lost ship: the cause may be this copy, such as a
  missing extension.
- The drill needs disk space for about two restored copies plus the backup.
- Extensions that the standard Postgres image does not include will stop the restore.
- Mutiny cannot see where you keep the backup, so it assumes the attacker cannot reach it. It also cannot
  know what changed after the backup was taken. Both are stated in the report.

## Approaches considered

| Approach | Trade-off |
|---|---|
| Restore a `pg_dump` file | Works with almost any host, including managed ones; no change log, so no recovery to a point in time |
| Restore a full physical backup with its change log | Closest to v0.1; most managed hosts do not give you one |
| Connect to a live database and copy it | Easiest to start; breaks the rule that Mutiny never takes a database address |

The first is built here.

## Later

A GitHub Action, once there is a published release for it to download.
