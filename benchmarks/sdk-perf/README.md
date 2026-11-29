# SDK performance harness

An independent Cargo workspace that drives Rocky only through `rocky-sdk`'s
public API, with `rocky-tcp` on loopback between nodes, in a release build.
Optimisation PRs prove a speedup with it: run base and branch on the same
host and compare. Baselines and hotspots are in [results/](results/).

## Run

```sh
./run.py run --out results/mine.jsonl              # whole matrix, 3 runs, about 25 min
./run.py run --scenarios read,sync --repeats 5     # a subset
./run.py run --quick --no-drop-caches              # smoke test, small fixtures, about 2 min
./run.py rev origin/main --out results/base.jsonl  # any revision, same harness
./run.py compare origin/main --scenarios read      # A/B: origin/main against this checkout
./summarize.py table results/mine.jsonl
./summarize.py compare results/base.jsonl results/mine.jsonl
```

`run.py` builds with `cargo build --release --locked`, runs the executable
Cargo reports, writes a new timestamped file unless `--append`, seeds a 10k and a 200k
row fixture with seed 1, then runs every scenario in its own process on a copy
of its fixture, repeating the matrix `--repeats` times interleaved. `open_cold`
drops the page cache with `sudo -n`; pass `--no-drop-caches` where that is not
allowed, which skips it. `rev` checks the revision out in a worktree under
`~/.cache/rocky-sdk-perf/worktrees/`, copies this harness into it and builds it
against that revision's crates; sccache shares compiled dependencies. It
refuses a cached worktree that is not a clean checkout of the revision, and
records `cargo_lock: re-resolved` when the copied lockfile does not fit. `compare BASE [HEAD]` builds both
sides (HEAD defaults to this checkout), alternates them scenario by scenario
with at least 3 repeats, writes `results/compare/` and prints the comparison.

Output is JSON lines: one `environment` line per invocation (CPU, cores,
memory, OS, rustc, load) and one `result` line per distribution with `n`,
`p50`, `p95`, `p99`, `max` and `mean` in µs, plus `ops_per_s` where it applies.
`table` prints the median over runs and the p50 spread, `(max − min) / median`
of the per-run p50s; it leaves p95 out below 20 samples and p99 below 100,
where they are just the maximum. A process that fails leaves only a
`failure` line, and a run counted twice is an error. `compare` takes each side's run
medians and the paired per-run deltas, from one invocation per side with
the same seed and settings. It calls a delta within noise when it
is no larger than the bigger spread, the per-run ranges overlap or the pairs
disagree in sign. Verdicts from fewer than 5 pairs are marked exploratory:
an A/A comparison of one revision with itself at 3 runs flagged 1 of 48 stats.

## Scenarios

Paced loops schedule each operation at a fixed interval on a dedicated thread
and measure from the scheduled instant, so a stall counts against every
operation it delays (no coordinated omission). Every loop discards warmup.

| Scenario | What one sample is |
| --- | --- |
| `commit_small` | `write` of one row, paced every 20 ms: `update` sets a new amount by id, `insert` adds a row, `update_flush` adds `flush`, back to back after a 20 ms pause |
| `commit_to_event` | start of a `write` to: `commit` its return, `event` the `observe` change with `Local` cause, `event_reread` a read of the row once both have happened |
| `read_point`, `read_list_50` | a read by id, or 50 rows of one account through an index, paced every 20 ms: `idle`; `idle_closed` back to back for ops/s; `writer` beside a task committing updates back to back; `import` on a joined device while `sync_now` pulls 10k rows |
| `sync_import` | `sync_now` plus replay of 10k rows on the joined device, until they are readable, with the `import` reads running |
| `writes_sustained` | one committed update with 1 or 4 writers back to back; ops/s is commits that finish in the 10 s window |
| `reopen`, `open_cold` | `open` of the 200k replica, `readable` adds the first point read, `close`; cold drops the page cache first |
| `sync_converge` | two Live devices over TCP, 3 measured rounds of 1000 inserts committed back to back on A; `total` until B's observer first reads all, `per_change` commit start to that read |
| `sync_latency` | inserts on A paced at 20/s; commit schedule to B's first read of the row |
| `bootstrap` | `join` to the 200k replica with the invitation already issued, `readable` until B counts all rows |

`service` metrics measure from the actual start of a read instead of its
scheduled instant. `import` reads count every slot scheduled before the import
finished, including a backlog after a stall. A device sees another's rows
through `observe` and a query of the rows still missing, as an app does; a
20 ms recheck backs up a missed event, and `found_by_timeout` counts measured
rows first found by a query that the recheck, not an event, triggered. Variants of one scenario run in order in one process
and inherit its state: `update_flush` follows `update` and `insert`, list
reads follow point reads, `sync_latency` follows the convergence rounds, and
import rounds grow one replica.

## Gaps

- No browser numbers: `scripts/wasm-runner` runs `wasm-bindgen-test` tests in
  a headless browser, which suits correctness, not a release-built harness
  with timers and two nodes.
- In-process `open`: process start and Rocky's statics are not in `open_cold`.
- One host per result file; compare only files measured on the same host.
