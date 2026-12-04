# Catch-up benchmark

The yardstick for how fast a device catches up (issue #148). It runs
rocky-sdk's deterministic simulation (`crates/rocky-sdk/src/simulation/catch_up.rs`)
in a release build: in-process transport, one thread, paused Tokio time and
seeded entropy. Counts repeat exactly for a seed and shape, so a change that
saves round trips shows up as a smaller number, not as noise.

## Run

```sh
./run.py                                   # both arrivals at the production shape, about 2 h on a busy host
./run.py --arrival invited --scopes 17     # one arrival, a smaller shape
./run.py --out results/mine.jsonl --seed 2
```

Each run appends an `environment` line and the simulation's lines to
`--out` (default `results/<rev>.jsonl`), and prints one table per stage.
The budgeted regression tests run the same scenario at 33 scopes, the most
main completes (see the baseline), about 11 min for both:

```sh
cargo test --release -p rocky-sdk --lib simulation::catch_up::tests::a_ -- --ignored --nocapture
```

Their budgets cap passes, exchanges, failed exchanges, round trips, pages
requested and refused, import restarts, cursor resets, drain waits and bytes
at about 20% over the highest of main's runs (see the baseline). Lower a
budget when a change saves work.

## Scenario

Three admin servers build a history, then a newcomer catches up:

- `--scopes` data scopes (default 49): `items` plus one `parts` partition per list.
- `--eras` sealed eras (default 12). In each, every server writes `--rows`
  rows into every list, `--spread` lists per transaction; then the owner
  seals (or the servers race) and every server compacts.
- `--races` of those eras (default 10) end in a nested seal race: the servers
  are cut apart, and each seals, writes, seals again and writes. Every loser of
  a nested race mints a new line signer, so later eras add a signer log per
  scope for it. The default gives 23 signers and up to 23 logs per scope.
- The newcomer either joins with a fresh invitation (`invited`) or is a member
  that synced once and stayed closed through the whole history (`returning`).
- Each catch-up pass runs the newcomer's `sync_now` beside `--churn` writes on
  random servers, compactions and an owner seal, so checkpoints change while
  pages are exported. Between passes the servers sync among themselves
  without the newcomer (uncounted). After `--rounds` passes it counts as stuck.

It has caught up once it has no seal-rebootstrap or staged-import blocker and
reads every row the servers held when it arrived. Then, with churn stopped, it
must converge to the owner's rows.

## Output

`arrival` counts the join or reopen, `catch-up` the passes. Per phase:

| column | counts |
| --- | --- |
| `exch`, `failed` | exchanges that touched the phase; those that ended in an error while in it |
| `trips` | native requests begun by either side, answered or failed (link admission and ready count under admission) |
| `served`, `refused` | requests the servers answered, and refused |
| `pages req`, `served`, `refused` | checkpoint pages the servers were asked to export, exported, refused |
| `staged` | pages the newcomer staged |
| `imports`, `restarts`, `resets` | checkpoint imports begun or resumed; those that replaced another staged checkpoint; of those, the ones that had a cursor |
| `KiB` | native message bytes sent both ways (handshake hellos excluded) |
| `sim s`, `wall ms` | simulated and wall time inside requests of the phase |

Phases group message families: admission (revocations, holdings, chains, link
state, contacts), tip graph (tips, placements), checkpoint pages, row
reconciliation (rows, frontiers), held changes, publication, and replies
(acknowledgments and refusals). Below each table, errors are listed by kind,
with numbers and identifiers masked. The stage line adds links, refused
links and link drains, with how many waited and failed.

Only the counts and simulated time are deterministic, and only while the host
keeps up: storage still enforces SQLite busy waits and cursor and lease
lifetimes in real time, so a starved host can shift a few counts, and message
bytes can drift by a fraction of a percent even on an idle host. Wall time is
printed for orientation and depends on the host.

## Gaps

- No real network or proxy: the in-process transport has no latency, so
  simulated time stays near zero unless a timeout fires.
- One thread: no contention between the servers' work and their serving,
  and no phone or desktop hardware.
- Servers sync only between passes, and compaction prunes nothing while
  finalization waits (#138, #146), so history only grows.

Results: [results/](results/).
