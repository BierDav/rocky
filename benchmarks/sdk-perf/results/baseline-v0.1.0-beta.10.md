# Baseline at v0.1.0-beta.10

Raw lines: [baseline-v0.1.0-beta.10.jsonl](baseline-v0.1.0-beta.10.jsonl), from
`./run.py run --repeats 3`. The Rocky crates are those of 69a15cb62. The
file is labelled 848d06fe64c1, the harness commit, which changes no crate.

Host: 12th Gen Intel Core i5-1235U, 12 vCPUs under KVM, 11.7 GiB RAM, NixOS
26.11, kernel 7.3.5, ext4, rustc 1.99.0. The host is shared with other agents.
The 1-minute load average was 1.7 when the run started.

## Results

Each cell is the median over 3 runs. `p50 spread` is `(max − min) / median` of
the per-run p50s, one of the noise figures `summarize.py compare` tests
against. `–` marks a p95 or p99 with too few samples to differ from the max.

| scenario | variant | rows | metric | runs | n | p50 | p95 | p99 | max | ops/s | p50 spread |
| --- | --- | ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| bootstrap | default | 200,000 | close | 3 | 3 | 78.20 ms | – | – | 234.96 ms |  | 17% |
| bootstrap | default | 200,000 | join | 3 | 3 | 31.70 s | – | – | 34.73 s |  | 2% |
| bootstrap | default | 200,000 | readable | 3 | 3 | 31.70 s | – | – | 34.74 s |  | 2% |
| commit_small | insert | 10,000 | latency | 3 | 500 | 5.13 ms | 10.47 ms | 26.91 ms | 81.75 ms |  | 8% |
| commit_small | insert | 200,000 | latency | 3 | 500 | 5.95 ms | 10.88 ms | 19.99 ms | 50.43 ms |  | 2% |
| commit_small | update | 10,000 | latency | 3 | 500 | 4.25 ms | 9.54 ms | 23.08 ms | 62.71 ms |  | 6% |
| commit_small | update | 200,000 | latency | 3 | 500 | 4.78 ms | 10.27 ms | 16.51 ms | 44.57 ms |  | 4% |
| commit_small | update_flush | 10,000 | latency | 3 | 40 | 16.13 ms | 20.65 ms | – | 29.32 ms |  | 46% |
| commit_small | update_flush | 200,000 | latency | 3 | 40 | 17.54 ms | 24.29 ms | – | 31.24 ms |  | 19% |
| commit_to_event | update | 10,000 | commit | 3 | 500 | 4.17 ms | 9.68 ms | 15.86 ms | 43.50 ms |  | 2% |
| commit_to_event | update | 10,000 | event | 3 | 500 | 3.55 ms | 8.32 ms | 13.44 ms | 42.99 ms |  | 3% |
| commit_to_event | update | 10,000 | event_reread | 3 | 500 | 4.74 ms | 11.27 ms | 18.85 ms | 43.88 ms |  | 2% |
| open_cold | default | 200,000 | close | 3 | 5 | 18.14 ms | – | – | 24.67 ms |  | 19% |
| open_cold | default | 200,000 | open | 3 | 5 | 192.43 ms | – | – | 275.46 ms |  | 80% |
| open_cold | default | 200,000 | readable | 3 | 5 | 195.95 ms | – | – | 282.54 ms |  | 80% |
| read_list_50 | idle | 10,000 | latency | 3 | 750 | 874 µs | 1.98 ms | 2.79 ms | 20.97 ms |  | 37% |
| read_list_50 | idle | 200,000 | latency | 3 | 750 | 833 µs | 2.12 ms | 3.72 ms | 33.78 ms |  | 11% |
| read_list_50 | idle_closed | 10,000 | latency | 3 | 2,000 | 218 µs | 386 µs | 597 µs | 1.16 ms | 4,126 | 11% |
| read_list_50 | idle_closed | 200,000 | latency | 3 | 2,000 | 220 µs | 423 µs | 873 µs | 1.50 ms | 3,987 | 181% |
| read_list_50 | import | 10,000 | latency | 3 | 526 | 13.07 ms | 60.29 ms | 110.60 ms | 169.83 ms |  | 181% |
| read_list_50 | import | 10,000 | service | 3 | 526 | 704 µs | 58.31 ms | 69.20 ms | 147.00 ms |  | 79% |
| read_list_50 | writer | 10,000 | latency | 3 | 750 | 11.87 ms | 20.72 ms | 41.52 ms | 78.75 ms |  | 4% |
| read_list_50 | writer | 10,000 | service | 3 | 750 | 11.64 ms | 19.43 ms | 26.60 ms | 72.59 ms |  | 5% |
| read_list_50 | writer | 200,000 | latency | 3 | 750 | 13.98 ms | 23.76 ms | 46.70 ms | 69.71 ms |  | 60% |
| read_list_50 | writer | 200,000 | service | 3 | 750 | 13.48 ms | 22.53 ms | 29.90 ms | 61.52 ms |  | 28% |
| read_point | idle | 10,000 | latency | 3 | 750 | 598 µs | 1.53 ms | 2.74 ms | 8.99 ms |  | 11% |
| read_point | idle | 200,000 | latency | 3 | 750 | 632 µs | 1.55 ms | 2.32 ms | 7.76 ms |  | 27% |
| read_point | idle_closed | 10,000 | latency | 3 | 2,000 | 146 µs | 282 µs | 420 µs | 802 µs | 5,916 | 15% |
| read_point | idle_closed | 200,000 | latency | 3 | 2,000 | 164 µs | 316 µs | 753 µs | 2.12 ms | 5,232 | 14% |
| read_point | import | 10,000 | latency | 3 | 505 | 13.89 ms | 51.38 ms | 68.70 ms | 78.90 ms |  | 190% |
| read_point | import | 10,000 | service | 3 | 505 | 536 µs | 49.37 ms | 68.66 ms | 78.90 ms |  | 82% |
| read_point | writer | 10,000 | latency | 3 | 750 | 7.39 ms | 14.83 ms | 41.81 ms | 83.44 ms |  | 0% |
| read_point | writer | 10,000 | service | 3 | 750 | 7.33 ms | 14.25 ms | 21.93 ms | 52.93 ms |  | 1% |
| read_point | writer | 200,000 | latency | 3 | 750 | 8.71 ms | 15.91 ms | 25.15 ms | 40.12 ms |  | 5% |
| read_point | writer | 200,000 | service | 3 | 750 | 8.65 ms | 15.51 ms | 21.63 ms | 40.12 ms |  | 5% |
| reopen | default | 200,000 | close | 3 | 10 | 17.21 ms | – | – | 132.55 ms |  | 41% |
| reopen | default | 200,000 | open | 3 | 10 | 146.38 ms | – | – | 424.09 ms |  | 34% |
| reopen | default | 200,000 | readable | 3 | 10 | 150.28 ms | – | – | 444.44 ms |  | 36% |
| sync_converge | changes_1000 | 10,000 | issuer_commits | 3 | 3 | 10.61 s | – | – | 11.42 s | 53 | 12% |
| sync_converge | changes_1000 | 10,000 | per_change | 3 | 3,000 | 9.92 s | 11.92 s | 12.25 s | 12.43 s | 53 | 22% |
| sync_converge | changes_1000 | 10,000 | total | 3 | 3 | 18.98 s | – | – | 20.93 s | 53 | 14% |
| sync_import | rows_10000 | 10,000 | duration | 3 | 12 | 1.59 s | – | – | 2.29 s | 6,271 | 63% |
| sync_latency | paced_20_per_s | 10,000 | latency | 3 | 200 | 1.07 s | 3.15 s | 3.55 s | 3.65 s |  | 81% |
| writes_sustained | writers_1 | 10,000 | latency | 3 | 1,952 | 4.79 ms | 7.92 ms | 11.03 ms | 68.90 ms | 195 | 25% |
| writes_sustained | writers_4 | 10,000 | latency | 3 | 1,602 | 23.69 ms | 36.73 ms | 47.99 ms | 66.59 ms | 160 | 22% |

## Noise

- Run 1 was disturbed by other load on the shared host. In it, several rows ran
  1.3–3× slower than in runs 2 and 3: `open_cold` 323 vs 170–192 ms, import
  reads 34–36 vs 8–14 ms, `sync_import` 2.5 vs 1.5–1.6 s, `idle_closed` list
  reads at 200k 607 vs 209–220 µs. Outside sync, runs 2 and 3 agree to within
  about 10 % with an earlier 3-run baseline of the same code, taken with the
  harness before review and not committed. The medians absorb one
  disturbed run, but the spreads above overstate the harness's own noise.
- Noisy even without that run: `sync_latency` (0.29–1.16 s p50), reads during
  `import` on `latency`, `update_flush` (15–23 ms), `reopen` and `open_cold`.
  Run 5 or more repeats for these, and gate on the paired compare.
- Stable across all runs (≤ 8 % spread): `commit_small` update and insert,
  `commit_to_event`, point reads beside a writer, list reads beside a writer
  at 10k, and `bootstrap/join`.
- Tails: an earlier run had `commit_small/update` stalls of up to 0.58 s in 3
  of 6 runs, with load 3.5. This run had none above 0.1 s, so they look like
  host interference, but that is not confirmed.

## Hotspots

Profiles came from `perf record --call-graph fp` on a frame-pointer build of
the same binary. The commit, read and sync scenarios ran at 999 Hz, and open
and bootstrap at 499 Hz. Percentages are of samples on the named thread
unless stated. Off-CPU reasons came from `sched:sched_switch` with stacks.

### Commit (`commit_small`, `commit_to_event`, `writes_sustained`)

A one-row commit takes 4.2–4.8 ms at p50, or 195 commits/s back to back. Each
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

With 4 writers, throughput falls to 160 commits/s and p50 rises to 24 ms with
no `Busy` errors, so writers queue on the one database thread. A commit with
`flush` takes 16–18 ms, against 4.3–4.8 ms without. That comparison is only
indicative: `update_flush` is closed loop and follows two other variants.
`observe` delivers the `Local` change at 3.6 ms, before `write` returns at
4.2 ms, so local notification is not the bottleneck; the commit is.

### Reads (`read_point`, `read_list_50`)

A closed-loop point read costs 146–164 µs (5.2–5.9k reads/s). Paced every
20 ms, it costs 0.60–0.63 ms. Not isolated, but the likely cause is waking
three parked threads per read: the caller, the database thread and
`rocky-reader`.

- On `rocky-reader`: `cursor::page` 25.7 %, `sqlite3Prepare` 20.9 % (no
  statement cache across queries) and `cursor::start_snapshot` 17.6 %.
- On the database thread, for each read: `Inner::readiness` 10.6 %,
  `read_state` 6.4 % and `admit_sql`.
- Beside a writer, a point read takes 7.4 ms and a list read 11.9 ms, with
  `service` ≈ `latency`, so the pacing does not cause it. `Database::query`
  is a `Command::Query` that runs as a task on the database thread
  (`database.rs` `Command::Query`, `connection.rs` `query_once` →
  `State::execute`). It waits for the commit in flight (about 4.3 ms) before
  it can start.
- During a 10k-row import, the median read is still 0.5–0.7 ms, but p95 is
  49–58 ms. Reads wait for replay batches on the same thread.

### Sync (`sync_converge`, `sync_latency`, `sync_import`)

1000 changes converge in a median 19.0 s (53 changes/s; per-run medians
17.9–20.5 s over 3 measured rounds each). Of that, 10.6 s is A committing:
while A syncs, a commit takes about 10 ms instead of 4.3 ms. At 20 changes/s
paced, B first reads a change after 0.29–1.16 s at p50.

- **`observe` misses remote changes.** The watcher queries after each event
  and after every 20 ms without one. 30–37 % of converge arrivals (911–1102
  of 3000 per run) and 35–71 % of paced arrivals were found only by the
  20 ms recheck. So `observe` events for synced changes are missing or arrive
  before the rows are readable. An app that relies on `observe` alone would
  see those changes late or not at all.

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
  same way. That is 2 failures in about 8 full sync runs.
- A 10k-row `sync_now` import takes 1.59 s (6.3k rows/s), with paced reads
  running beside it.

### Open (`reopen`, `open_cold`)

Opening the 200k-row replica takes 146 ms warm and 192 ms with a dropped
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

`join` of the 200k-row replica takes 31.7 s, about 6.3k rows/s. The joiner's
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
- `sync_latency` paced at 20/s is too noisy to gate on with 3 runs.
- Hotspots come from one profile each, of runs 1.5–4× slower under the
  profiler. Treat the percentages as rankings, not exact shares.
- Profiles were taken before the review fixes to the harness. Those fixes
  change how arrivals and windows are timed, not the Rocky code paths.
