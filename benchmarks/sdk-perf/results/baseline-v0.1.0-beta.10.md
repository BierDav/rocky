# Baseline at v0.1.0-beta.10

Raw lines: [baseline-v0.1.0-beta.10.jsonl](baseline-v0.1.0-beta.10.jsonl), from
`./run.py run --repeats 3`. The Rocky crates are those of 69a15cb62. The
file is labelled 716ad8cc5e85, the harness commit, which changes no crate.

Host: 12th Gen Intel Core i5-1235U, 12 vCPUs under KVM, 11.7 GiB RAM, NixOS
26.11, kernel 7.3.5, ext4, rustc 1.99.0. The host is shared with other agents.
The 1-minute load average was 1.4 when the run started. Load was not
recorded per run.

## Results

Each cell is the median over 3 runs. `p50 spread` is `(max − min) / median` of
the per-run p50s, one of the noise figures `summarize.py compare` tests
against. `–` marks a p95 or p99 with too few samples to differ from the max.

| scenario | variant | rows | metric | runs | n | p50 | p95 | p99 | max | ops/s | p50 spread |
| --- | --- | ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| bootstrap | default | 200,000 | close | 3 | 3 | 93.59 ms | – | – | 205.34 ms |  | 117% |
| bootstrap | default | 200,000 | join | 3 | 3 | 31.76 s | – | – | 37.15 s |  | 2% |
| bootstrap | default | 200,000 | readable | 3 | 3 | 31.77 s | – | – | 37.16 s |  | 2% |
| commit_small | insert | 10,000 | latency | 3 | 500 | 5.63 ms | 11.65 ms | 21.47 ms | 44.52 ms |  | 10% |
| commit_small | insert | 200,000 | latency | 3 | 500 | 6.11 ms | 12.66 ms | 35.42 ms | 83.38 ms |  | 3% |
| commit_small | update | 10,000 | latency | 3 | 500 | 4.38 ms | 10.07 ms | 24.22 ms | 76.49 ms |  | 4% |
| commit_small | update | 200,000 | latency | 3 | 500 | 5.00 ms | 11.67 ms | 19.92 ms | 71.39 ms |  | 8% |
| commit_small | update_flush | 10,000 | latency | 3 | 40 | 18.85 ms | 30.44 ms | – | 69.40 ms |  | 2% |
| commit_small | update_flush | 200,000 | latency | 3 | 40 | 21.06 ms | 40.20 ms | – | 84.24 ms |  | 47% |
| commit_to_event | update | 10,000 | commit | 3 | 500 | 4.36 ms | 9.26 ms | 15.96 ms | 45.70 ms |  | 2% |
| commit_to_event | update | 10,000 | event | 3 | 500 | 3.69 ms | 7.64 ms | 13.68 ms | 45.25 ms |  | 1% |
| commit_to_event | update | 10,000 | event_reread | 3 | 500 | 4.85 ms | 10.32 ms | 17.45 ms | 46.12 ms |  | 4% |
| open_cold | default | 200,000 | close | 3 | 5 | 19.23 ms | – | – | 94.29 ms |  | 34% |
| open_cold | default | 200,000 | open | 3 | 5 | 187.20 ms | – | – | 429.71 ms |  | 16% |
| open_cold | default | 200,000 | readable | 3 | 5 | 190.52 ms | – | – | 433.57 ms |  | 16% |
| read_list_50 | idle | 10,000 | latency | 3 | 750 | 763 µs | 1.88 ms | 2.74 ms | 18.51 ms |  | 15% |
| read_list_50 | idle | 200,000 | latency | 3 | 750 | 877 µs | 1.95 ms | 2.66 ms | 10.18 ms |  | 27% |
| read_list_50 | idle_closed | 10,000 | latency | 3 | 2,000 | 234 µs | 511 µs | 946 µs | 1.98 ms | 3,699 | 88% |
| read_list_50 | idle_closed | 200,000 | latency | 3 | 2,000 | 215 µs | 393 µs | 610 µs | 1.20 ms | 4,204 | 2% |
| read_list_50 | import | 10,000 | latency | 3 | 508 | 12.76 ms | 52.56 ms | 71.34 ms | 87.42 ms |  | 241% |
| read_list_50 | import | 10,000 | service | 3 | 508 | 683 µs | 49.35 ms | 71.34 ms | 87.42 ms |  | 94% |
| read_list_50 | writer | 10,000 | latency | 3 | 750 | 11.85 ms | 21.41 ms | 31.03 ms | 60.39 ms |  | 22% |
| read_list_50 | writer | 10,000 | service | 3 | 750 | 11.75 ms | 20.85 ms | 26.04 ms | 57.06 ms |  | 19% |
| read_list_50 | writer | 200,000 | latency | 3 | 750 | 14.16 ms | 22.93 ms | 33.87 ms | 59.75 ms |  | 5% |
| read_list_50 | writer | 200,000 | service | 3 | 750 | 13.69 ms | 22.11 ms | 28.76 ms | 51.79 ms |  | 5% |
| read_point | idle | 10,000 | latency | 3 | 750 | 691 µs | 1.57 ms | 2.58 ms | 23.74 ms |  | 22% |
| read_point | idle | 200,000 | latency | 3 | 750 | 666 µs | 1.58 ms | 2.06 ms | 9.06 ms |  | 6% |
| read_point | idle_closed | 10,000 | latency | 3 | 2,000 | 150 µs | 385 µs | 739 µs | 1.23 ms | 5,393 | 54% |
| read_point | idle_closed | 200,000 | latency | 3 | 2,000 | 161 µs | 347 µs | 824 µs | 1.93 ms | 5,473 | 10% |
| read_point | import | 10,000 | latency | 3 | 481 | 12.51 ms | 49.22 ms | 77.03 ms | 106.30 ms |  | 261% |
| read_point | import | 10,000 | service | 3 | 481 | 546 µs | 48.34 ms | 68.43 ms | 106.30 ms |  | 95% |
| read_point | writer | 10,000 | latency | 3 | 750 | 7.52 ms | 14.60 ms | 22.51 ms | 65.69 ms |  | 8% |
| read_point | writer | 10,000 | service | 3 | 750 | 7.49 ms | 13.89 ms | 17.57 ms | 52.58 ms |  | 8% |
| read_point | writer | 200,000 | latency | 3 | 750 | 8.74 ms | 16.73 ms | 27.55 ms | 58.43 ms |  | 3% |
| read_point | writer | 200,000 | service | 3 | 750 | 8.69 ms | 15.69 ms | 22.22 ms | 45.72 ms |  | 3% |
| reopen | default | 200,000 | close | 3 | 10 | 20.29 ms | – | – | 27.25 ms |  | 13% |
| reopen | default | 200,000 | open | 3 | 10 | 139.06 ms | – | – | 157.18 ms |  | 7% |
| reopen | default | 200,000 | readable | 3 | 10 | 143.59 ms | – | – | 162.24 ms |  | 8% |
| sync_converge | changes_1000 | 10,000 | issuer_commits | 3 | 3 | 11.22 s | – | – | 12.55 s |  | 16% |
| sync_converge | changes_1000 | 10,000 | per_change | 3 | 3,000 | 9.15 s | 12.44 s | 13.01 s | 13.13 s |  | 13% |
| sync_converge | changes_1000 | 10,000 | total | 3 | 3 | 19.19 s | – | – | 21.01 s | 52 | 14% |
| sync_import | rows_10000 | 10,000 | duration | 3 | 12 | 1.55 s | – | – | 2.28 s | 6,440 | 87% |
| sync_latency | paced_20_per_s | 10,000 | latency | 3 | 200 | 725.90 ms | 3.06 s | 3.46 s | 3.56 s |  | 190% |
| writes_sustained | writers_1 | 10,000 | latency | 3 | 2,098 | 4.45 ms | 7.48 ms | 11.69 ms | 45.28 ms | 210 | 78% |
| writes_sustained | writers_4 | 10,000 | latency | 3 | 1,557 | 24.13 ms | 37.47 ms | 49.24 ms | 68.90 ms | 156 | 27% |

## Noise

- Run 1 is slower for some scenarios, here and in an earlier rerun of the
  same code. Here: import reads 42 vs 9–13 ms p50 (3.3–4.6×), `sync_import`
  2.7 vs 1.4–1.6 s, `writes_sustained` 126 vs 210–228 commits/s, and
  `sync_latency` 1.6 vs 0.24–0.73 s. The earlier rerun hit `open_cold` and
  `idle_closed` list reads instead. The cause is not known: other load on
  the host, or writeback after seeding the fixtures. The medians absorb one
  slow run, but the spreads overstate the noise of runs 2 and 3. For an A/B
  gate, use 5 or more repeats with `compare`, which pairs runs by number.
- Noisy in every run: `sync_latency` (p50 0.24–1.62 s), reads during
  `import` on `latency`, `update_flush` (15–25 ms), `open_cold`, and
  `close` everywhere.
- Stable across all three runs (≤ 10 % spread): `commit_small` update and
  insert, `commit_to_event`, point reads beside a writer, list reads beside
  a writer at 200k, `reopen/open` and `bootstrap/join`.
- Tails: in an earlier run at load 3.5, `commit_small/update` stalled for up
  to 0.58 s in 3 of 6 runs. Neither rerun had a stall above 0.1 s, so the
  stalls look like host interference, but that is not confirmed.

## Hotspots

Profiles came from `perf record --call-graph fp` on a frame-pointer build of
the same binary. The commit, read and sync scenarios ran at 999 Hz, and open
and bootstrap at 499 Hz. Percentages are of samples on the named thread
unless stated. Off-CPU reasons came from `sched:sched_switch` with stacks.

### Commit (`commit_small`, `commit_to_event`, `writes_sustained`)

A one-row commit takes 4.2–5.0 ms at p50, or 210 commits/s back to back. Each
commit runs on the single `rocky-sdk` database thread. That thread takes 93 %
of process samples and is busy all the time in a closed loop.

| Where | % | Why |
| --- | ---: | --- |
| `SecureSql::finish` → `seal` → `author_bundle_resolving` → `author_intent_frame` | 66 → 44 → 42 → 37 | Rocky's bookkeeping for one intent: frame, positions, heads, operation row |
| SQLite statement execution (`sqlite3_step` + prepare) | 49.6 | 19.3 directly in `author_intent_frame`, 4.1 `has_pruned_prefix`, 3.6 `pending_leaves_incomplete`, 1.9 `positions::insert`, 1.9 `pending_heads`. The app's own UPDATE is about 0.5 |
| `verified_chain` → `Extension::read` → `decode_bounded<Body>` | 8.1 / 8.0 / 6.3 | The credential chain is decoded from CBOR again on every commit |
| `CompressedEdwardsY::decompress` | 6.8 | Public keys decompressed while deserialising that chain, 4.5 under `extension::Body` |
| `VerifyingKey::verify_strict` | 6.2 | The commit verifies its own receipts again: header 2.2, `AdmissionContext` 2.1, `AdmissionHead` 1.8 |
| `readiness` + `blockers` | 8.1 + 7.3 | Readiness and blockers recomputed for each commit |
| `sqlite3Prepare` | 6.9 | Statements are prepared again instead of coming from a cache |
| `sqlite3BtreeCommitPhaseOne` | 6.2 | WAL write of the commit |

With 4 writers, throughput falls to 156 commits/s and p50 rises to 24 ms with
no `Busy` errors, so writers queue on the one database thread. A commit with
`flush` takes 19–21 ms, against 4.4–5.0 ms without. That comparison is only
indicative: `update_flush` is closed loop and follows two other variants.
`observe` delivers the `Local` change at 3.7 ms, before `write` returns at
4.4 ms, so local notification is not the bottleneck; the commit is.

### Reads (`read_point`, `read_list_50`)

A closed-loop point read costs 150–161 µs (5.4–5.5k reads/s). Paced every
20 ms, it costs 0.67–0.69 ms. Not isolated, but the likely cause is waking
three parked threads per read: the caller, the database thread and
`rocky-reader`.

- On `rocky-reader`: `cursor::page` 25.7 %, `sqlite3Prepare` 20.9 % (no
  statement cache across queries) and `cursor::start_snapshot` 17.6 %.
- On the database thread, for each read: `Inner::readiness` 10.6 %,
  `read_state` 6.4 % and `admit_sql`.
- Beside a writer, a point read takes 7.5 ms and a list read 11.9 ms, with
  `service` ≈ `latency`, so the pacing does not cause it. `Database::query`
  is a `Command::Query` that runs as a task on the database thread
  (`database.rs` `Command::Query`, `connection.rs` `query_once` →
  `State::execute`). It waits for the commit in flight (about 4.3 ms) before
  it can start.
- During a 10k-row import, a read's median service time is 0.55–0.68 ms,
  but its p95 is 48–49 ms. Measured from the scheduled instant, the median
  is 12.5–12.8 ms, because reads queue behind replay batches on the same
  thread.

### Sync (`sync_converge`, `sync_latency`, `sync_import`)

1000 changes converge in a median 19.2 s (52 changes/s; per-run medians
16.7–19.3 s over 3 measured rounds each). Of that, 11.2 s is A committing the
inserts, about 11 ms each, against 5.6 ms for `commit_small/insert` without a
peer. This is suggestive, not attributed: `commit_small` paces its inserts and
this loop does not. At 20 changes/s paced, B first reads a change after a
median 0.73 s (0.24–1.62 s per run).

- **Many synced rows are found without an event.** The watcher queries
  after each `observe` event and after every 20 ms without one. 26–36 % of
  measured converge rows (768–1073 of 3000 per run) and 36–64 % of measured
  paced rows (71–128 of 200) were first found by a query the 20 ms timeout
  triggered. An event can arrive while such a query runs, so this is an
  upper bound on missed events. **Verdict, from the final watcher: a
  harness artefact.** In all 68 sync records of
  [harness-ea289a098f50.md](harness-ea289a098f50.md), every row the recheck
  found had its `observe` signal arrive while the recheck query ran, and no
  row went unnotified.
- **Mostly CPU, not timers, but serialised.** Over the converge window, the
  two database threads used 0.53 and 0.47 cores, 0.996 cores together. Each
  was about 80 % busy while the other was about 10 %, and they swap. Only 2
  of 41 seconds had less than half a core busy.
- On-CPU (both database threads, % of process samples): SQLite
  (`Connection::run`) 45 %, `reconciliation_pass`/`run_sync_pass` 30 %,
  `receive_migration_all`/`receive_with` 23 %, `catch_up_with_state` 19.5 %,
  `seal` 16 %, `sqlite3Prepare` 11.6 %, `Extension::read` 10.4 % with
  `decompress` 9.8 % (`FieldElement51::pow2k` 9.3 % is the top self symbol)
  and `verify_strict` 4.9 %.
- Off-CPU: of 28k switch-outs of the database threads in the first 40 s,
  34.5 % blocked on SQLite's process-global malloc mutex
  (`mallocWithAlarm`, memory statistics on) and 10 % on the page-cache
  mutex (`pcache1Fetch`, `pcache1Unpin`). The other 45 % were idle parks.
  Two nodes share one process here, which inflates this. In an app the
  writer and `rocky-reader` threads contend on the same mutexes.
- **Stall.** In the off-CPU run, 124 of 1000 changes had not arrived after
  120 s. From about 40 s until the timeout, neither database thread was
  scheduled once, so nothing retried. The first baseline attempt failed the
  same way. That is 2 failures in about 8 full sync runs. Those two came from
  the old watcher, which died on `Blocked`; the final watcher saw 1 real stall
  in 35 runs, root-caused in [harness-ea289a098f50.md](harness-ea289a098f50.md).
- A 10k-row `sync_now` import takes 1.55 s (6.4k rows/s), with paced reads
  running beside it.

### Open (`reopen`, `open_cold`)

Opening the 200k-row replica takes 139 ms warm and 187 ms with a dropped
page cache. Most of it is verification, not row data. Of the database
thread's samples:

- `EncryptedReplica::open_configured` 71.5 % → `verify_open` 65.3 % →
  `recomputed_ledger_after` 62.6 %.
- `decode::<Vec<IdentityMark>>` takes 41.1 %, almost all of it in
  `CompressedEdwardsY::decompress` (40.8 %). Every open decodes the
  checkpoint's identity marks and decompresses each public key again.
- `row_payload`/`decode_source` 15.4 %, `sqlite3Prepare` 14.0 %,
  `check_replica_format` 7.8 %.

### Bootstrap (`bootstrap`)

`join` of the 200k-row replica takes 31.8 s, about 6.3k rows/s. The joiner's
database thread was only 31–54 % busy during a join, using about 37 CPU-s
under the profiler, and the issuer's was 22 % busy. So about half of
bootstrap is off-CPU on both sides; round trips are the likely cause but were
not traced. The profiled joins took 66–131 s because of profiler overhead and
host load, so use the percentages, not the times.

- Joiner: `import_within` 50 %, of which `stage_checkpoint_page` →
  `stage_replayed_page` 33 %, `finish_rebootstrap` → `switch_to_staged`
  15.9 % (`replace_replayed_with_staged` 11 %) and `finalize_seals` 9.8 %.
- Issuer: `answer` → `checkpoint_page` 17–18 %.
- SQLite (`Connection::run`) is 43 % overall and `sqlite3Prepare` 7.3 %.

## Gaps

- No browser or wasm numbers (see the README).
- The slow first run is not explained. The runner now discards one warm-up
  pass per side, but this baseline predates it.
- `sync_latency` paced at 20/s is too noisy to gate on with 3 runs.
- Hotspots come from one profile each, of runs 1.5–4× slower under the
  profiler. Treat the percentages as rankings, not exact shares.
- Profiles were taken before the review fixes to the harness. Those fixes
  change how arrivals and windows are timed, not the Rocky code paths.
