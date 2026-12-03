# SDK performance harness

An independent Cargo workspace that drives Rocky only through `rocky-sdk`'s
public API, with `rocky-tcp` on loopback between nodes, in a release build.
Optimisation PRs prove a speedup with it: run base and branch on the same
host and compare. Baselines and hotspots are in [results/](results/).

## Run

```sh
./run.py run --out results/mine.jsonl              # whole matrix, warm-up + 3 runs, about 35 min
./run.py run --scenarios read,sync --repeats 5     # a subset
./run.py run --quick --no-drop-caches              # smoke test, small fixtures, about 2 min
./run.py rev origin/main --out results/base.jsonl  # any revision, same harness
./run.py screen origin/main --scenarios read       # exploratory A/B, ABBA, 4 runs
./run.py compare origin/main --scenarios read      # A/B against this checkout, ABBA, 6 runs
./run.py compare origin/main --require commit_small/latency
./summarize.py table results/mine.jsonl
./summarize.py compare results/base.jsonl results/mine.jsonl
```

`./run.py -h` explains how sides are built, cached, seeded, warmed up, locked
during measurement, and ordered, and the rules behind `compare` and `screen`
verdicts. Built binaries from clean commits are cached under
`~/.cache/rocky-sdk-perf/bin/` (`--rebuild` bypasses the cache, newest 20
entries kept). Builds take a shared lock and measurement takes an exclusive
lock on `~/.cache/rocky-sdk-perf/bench.lock` (continuous concurrent builds can
delay a waiting measurement).

Output is JSON lines: one `environment` line per invocation (CPU, cores,
memory, OS, rustc, load, lockfile state) and one `result` line per
distribution with `n`, `p50`, `p95`, `p99`, `max` and `mean` in µs, plus
`ops_per_s` where it applies. `table` prints the median over runs and the p50
spread; it leaves p95 out below 20 samples and p99 below 100. A failed process
leaves only a `failure` line.

## Scenarios

Paced loops schedule each operation at a fixed interval on a dedicated thread
and measure from the scheduled instant, so a stall counts against every
operation it delays (no coordinated omission). Every loop discards warmup.

| Scenario | What one sample is |
| --- | --- |
| `commit_small` | `write` of one row, paced every 20 ms: `update` sets a new amount by id, `insert` adds a row, `update_flush` adds `flush`, back to back after a 20 ms pause |
| `commit_to_event` | start of a `write` to: `commit` its return, `event` the `observe` change with `Local` cause, `event_reread` a read of the row once both have happened |
| `commit_rebootstrap` | one update while seal rebootstrap is pending, after commits to alternating tables fragment the held ranges |
| `rebootstrap_steady` | that device with the owner sealing every 100 spread commits, a path of about 40 seals, then Live with every peer closed: `idle` the process's CPU time per second with no writes (µs/s, 10 000 is 1% of a core), `status` one `status()` read, back to back |
| `read_point`, `read_list_50` | a read by id, or 50 rows of one account through an index, paced every 20 ms: `idle`; `idle_closed` back to back for ops/s; `writer_fresh` beside a task committing updates back to back; `writer_paced_fresh` with that writer paced at 40 commits/s; `import` on a joined device while `sync_now` pulls 10k rows |
| `sync_import` | `sync_now` plus replay of 10k rows on the joined device, until they are readable, with the `import` reads running |
| `writes_sustained` | one committed update with 1 or 4 writers back to back; ops/s is commits that finish in the 10 s window |
| `reopen`, `open_cold` | `open` of the 200k replica, `readable` adds the first point read, `close`; cold drops the page cache first |
| `sync_converge` | two Live devices over TCP, 3 measured rounds of 1000 inserts committed back to back on A; `total` until B's observer first reads all, `per_change` commit start to that read |
| `sync_latency` | inserts on A paced at 20/s; commit schedule to B's first read of the row |
| `bootstrap` | `join` to the 200k replica with the invitation already issued, `readable` until B counts all rows |
| `bootstrap_tables` | `join` to a new replica of 50 empty tables, dialing it through an in-process proxy that delays each chunk 10 ms each way; ignores its fixture |
| `open_rebootstrap` | `open` of a copy of a 40k-row replica with a `Peers` `SealRebootstrap`: 32 earlier authors, a seal, then 8000 single-row commits alternating two tables; `readable` adds a point read, `status` the first `status()`, `settled` until process CPU stays under 15% for 10 s; `cpu` and `rchar` (KiB) cover open to settled; `first` opens the fresh copy, `again` reopens it. The fixture is seeded once per row count and seed under `~/.cache/rocky-sdk-perf/fixtures` and shared by both sides |

Run `commit_rebootstrap` and `rebootstrap_steady` on their own, as in
`--scenarios commit_rebootstrap,rebootstrap_steady`.
They enable the SDK's test probes, so the default matrix excludes them.

Each read phase with a writer opens a fresh fixture before timing begins.
The `_fresh` suffix distinguishes these results from earlier read
benchmarks that reused the writer's retained history across phases. If a
write is refused as busy during the phase, including warmup, the variant
gains a `_refused` suffix. `writer_busy` counts refusals and
`writer_commits_per_s` reports successful writes per second.

`service` metrics measure from the actual start of a read or write.
B finds synced rows with a query of the rows still missing after each
`observe` event and after 20 ms without one; a separate task timestamps each
event as it becomes ready. Of the measured rows only that recheck found
(`found_by_timeout`), `recheck_to_event` is how long after the query returned
the next event came, `event_during_query` counts rows whose event came while
the query ran (`unconfirmed` if none followed), and `never_notified` those
with no event within 5 s. `retried_queries` counts the process's watcher
queries refused as `Blocked` or `Busy`. A stalled round's error names the
range the watcher has not seen, the watcher's state and a direct count on B
before and after one `sync_now`; stderr holds both statuses.
Variants of one scenario run in order in one process. The read phases with
a writer reset the replica; the other variants inherit its state.

## Gaps

- No browser numbers: `scripts/wasm-runner` suits `wasm-bindgen-test`
  correctness tests, not a release-built two-node harness with timers.
- In-process `open`: process start and Rocky's statics are not in `open_cold`.
- One host per result file; compare only files measured on the same host.
