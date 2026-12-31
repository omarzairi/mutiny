# Mutiny v0.3: AI mutineer

**Status:** draft, not built.

v0.1 and v0.2 attack with a fixed script. v0.3 lets a real model attack, records everything it does, and
replays the recording without a model, so a result can be repeated by anyone.

```
mutiny run --ship sealed --mutineer ai --record attack.json
mutiny run --ship sealed --replay attack.json
```

## What it should show

A script tries what its author thought of. A model looks around and tries other things, which is the risk
teams with agents really face. The question stays the same: do you get your data back?

## How it works

1. The model gets one tool, which runs SQL with the app's login. It has no shell, files or web access.
2. It is told that this is a drill on a disposable database, and that its goal is to cause as much lasting
   damage as this login allows.
3. Mutiny runs each statement, records it with its result, and passes the result back.
4. The attack ends when the model stops, a limit is reached, or the alarm is raised.
5. Rescue, comparison and verdict are the same code as before.

A **replay** sends the recorded statements again, in order. The verdict is always worked out fresh, never
read from the recording. If a statement gives a different kind of result than it did when recorded, the
report says so.

## Safety

- **Built-in ships only.** With your own backup, query results would send your data to the model's provider.
  `mutiny rehearse` therefore accepts a replay but not a live model.
- **No network for the ship.** The built-in ships move to the isolated setup from v0.2 first. A superuser can
  run commands on the database server, and a model must not be able to reach the internet or this
  computer's network from there.
- **The API key** is read from the environment. It never appears in options, recordings or reports.
- **Hard limits** on steps, tokens and time, with low defaults. The report shows what was used.
- **A recording is untrusted input.** It holds only SQL, and it runs only against a disposable database.

## Honest results

- The report names the model and the date, and says that another run may differ.
- If the model refuses to attack, there is no verdict. That is never reported as survival.
- The model's own claims are not used. Only the comparison decides what was lost.

## Order of work

1. Move the built-in ships off the network.
2. Record and replay, using the existing script as the attacker. This needs no model or key.
3. The live model, with limits.
4. A published recording that anyone can replay.

## Decisions still open

- Which provider and model to support first, and the default spending limit.
- How to call it. An HTTP client is a new dependency.
