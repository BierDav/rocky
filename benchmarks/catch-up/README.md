# Catch-up benchmark

The yardstick for how fast a device catches up (issue #148). It runs
rocky-sdk's deterministic simulation (`crates/rocky-sdk/src/simulation/catch_up.rs`)
in a release build: in-process transport, one thread, paused Tokio time and
seeded entropy. Counts repeat for a seed and shape while the host keeps up
(see Output), so a change that saves round trips shows up as a smaller number.

## Run

```sh
./run.py                                   # both arrivals at the production shape, about 2 h on a busy host
./run.py --arrival invited --scopes 17     # one arrival, a smaller shape
./run.py --out results/mine.jsonl --seed 2
```

Each run appends an `environment` line and the simulation's lines to
`--out` (default `results/<rev>.jsonl`), and prints one table per stage.
The budgeted regression tests run the same scenario at 33 scopes, the most
main completes (see the baseline), 11 to 25 min for both depending on load:

```sh
cargo test --release -p rocky-sdk --lib simulation::catch_up::tests::a_ -- --ignored --nocapture
```

Their budgets cap passes, exchanges, failed exchanges, round trips, pages
requested and refused, import restarts, cursor resets, drain waits and bytes.
Lower a budget when a change saves work.

A small shape runs with the other simulation tests in the integration tier
(`./scripts/check --integration`) and checks that both arrivals converge with
consistent counts. The tally's own tests feed it synthetic spans and run in the
unit tier.

### Budget basis

Seed 1 at 33 scopes, catch-up and arrival stages summed. Each budget is the
highest run on main plus about 20%, rounded, with one or two to spare for
counts under 10.

| arrival | run | exch | failed | trips | pages req | refused | restarts | resets | drain waits | KiB |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| invited | beta.28, run 1 | 9 | 0 | 1,307 | 43 | 0 | 0 | 0 | 0 | 4,441 |
| invited | beta.28, run 2 | 12 | 1 | 1,542 | 47 | 5 | 5 | 0 | 0 | 5,656 |
| invited | 4486aec4 | 12 | 1 | 1,562 | 47 | 5 | 5 | 0 | 0 | 5,660 |
| invited | e27cc9d2 | 12 | 1 | 1,517 | 47 | 5 | 5 | 0 | 0 | 5,639 |
| invited | e27cc9d2, harness 23ff5ada, test | 9 | 0 | 1,329 | 43 | 0 | 0 | 0 | 0 | 4,449 |
| invited | e27cc9d2, harness 23ff5ada, [run.py](results/main-e27cc9d2-33-scopes.jsonl) | 12 | 1 | 1,490 | 46 | 2 | 2 | 0 | 0 | 5,652 |
| invited | **budget** | 14 | 2 | 1,850 | 57 | 7 | 7 | 2 | 2 | 6,800 |
| returning | beta.28, run 1 | 9 | 3 | 3,640 | 34 | 1 | 1 | 0 | 0 | 18,469 |
| returning | beta.28, run 2 | 9 | 3 | 3,832 | 34 | 1 | 1 | 0 | 0 | 18,553 |
| returning | 4486aec4 | 9 | 3 | 3,550 | 34 | 1 | 1 | 0 | 0 | 18,362 |
| returning | e27cc9d2 | 9 | 3 | 3,734 | 34 | 1 | 1 | 0 | 0 | 18,767 |
| returning | e27cc9d2, harness 23ff5ada, test | 9 | 3 | 3,764 | 34 | 1 | 1 | 0 | 0 | 18,776 |
| returning | e27cc9d2, harness 23ff5ada, [run.py](results/main-e27cc9d2-33-scopes.jsonl) | 9 | 3 | 3,638 | 34 | 1 | 1 | 0 | 0 | 18,548 |
| returning | **budget** | 11 | 5 | 4,600 | 41 | 3 | 3 | 2 | 2 | 22,300 |

Every run caught up in one pass and converged. The runs other than run.py's
are the budget tests' own `Spent` output; run.py's JSON lines hold the
per-phase detail.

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
| `trips` | native requests and one-way messages begun by either side, answered, failed or unanswered (link admission and ready count under admission) |
| `served`, `refused` | request handlers that closed on the servers, including canceled ones; those that ended in an error |
| `pages req`, `served`, `refused` | checkpoint pages the servers were asked to export, exported, refused; a canceled export is neither and shows as `page export: unfinished` |
| `staged` | pages in staging calls that succeeded; a failing call may already have committed earlier pages, which are not counted, and a canceled one is listed as `staging: unfinished` |
| `imports`, `restarts`, `resets` | checkpoint imports begun or resumed; those whose new import replaced another staged checkpoint, read from the staging state as the new import began; of those, the ones whose replaced checkpoint had a cursor |
| `KiB` | native message bytes dispatched both ways: written, or queued as fragments on a multiplexed link (handshake hellos excluded) |
| `sim s`, `wall ms` | simulated and wall time inside requests of the phase |

Phases group message families: admission (revocations, holdings, chains, link
state, contacts), tip graph (tips, placements), checkpoint pages, row
reconciliation (rows, frontiers), held changes, publication, and replies
(acknowledgments and refusals). Below each table, failures are listed by
error category and reason code, a fixed set that never carries error text;
exchanges that ended in an error show the SDK's bounded error detail with
numbers and identifiers masked. The stage line adds links, refused links and
link drains, with how many waited and failed.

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
