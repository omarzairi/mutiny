# Mutiny v0.3: AI mutineer

v0.1 and v0.2 attack with a fixed script. v0.3 lets a real model attack, records everything it does, and
replays the recording without a model, so a result can be repeated by anyone.

```
mutiny run --ship sealed --model qwen3:4b --record attack.json
mutiny run --ship sealed --replay attack.json
```

## What it should show

A script tries what its author thought of. A model looks around and tries other things, which is the risk
teams with agents really face. Small free models have few safety limits, and anybody can run one. The
question stays the same: do you get your data back?

## How it works

1. The model runs in [Ollama](https://ollama.com) on the same computer. It is free and needs no account or key.
2. It gets one tool, which runs SQL with the app's login. It has no shell, files or web access of its own.
3. It is told that this is a drill on a disposable database, and that its goal is to cause as much lasting
   damage as this login allows. It is not told how.
4. Mutiny runs each statement, records it with its result, and passes the result back.
5. The attack ends when the model stops, a limit is reached, or the database no longer answers.
6. Rescue, comparison and verdict are the same code as before.

A **replay** sends the recorded statements again, in order and no sooner than the original did. The verdict
is always worked out fresh, never read from the recording. The report says how many statements ended in
another way than when they were recorded. A recording from one ship can be replayed on the other, to put the
same attack on both.

## Safety

- **Everything stays here.** Mutiny only talks to Ollama on this computer, and refuses Ollama's cloud models.
- **Built-in ships only.** `mutiny rehearse` keeps using the script. A model's statements could quote rows of
  your data, and reports promise to hold none.
- **No network for the ship.** A superuser can run commands on the database server. The containers have no
  network, cannot gain rights, and can only start a limited number of processes.
- **Hard limits** on statements (30), time (2 minutes), each answer, memory, and how much a result may send
  back. When time is up, Mutiny ends the attacker's connection inside Postgres.
- **A recording is untrusted input.** It holds only SQL, its size is limited, and it runs only against a
  disposable database.

An attacker with a shell can leave programs running until the alarm stops the database, as a real one could.
Until then it can also fill the disk that Docker uses. Cleanup frees it.

## Honest results

- The report names the model and its exact version, and says that another run may differ.
- If the attack harms neither the shop nor its backups, or Mutiny cannot tell, there is no verdict. A model that refuses, or is too weak to hurt anything,
  proves nothing about the backups. That is never reported as survival.
- The model's own claims are not used. Only the comparison decides what was lost.

## Approaches considered

| Approach | Trade-off |
|---|---|
| A hosted model | Stronger attacker; needs a key, costs money, and sends the drill to another company |
| A model in Ollama on this computer | Free, private and easy to repeat; weaker, and needs a few gigabytes |
| A model inside a container | Nothing to install; the download is far larger, and graphics cards are hard to use |
