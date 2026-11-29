# Baseline at v0.1.0-beta.10

Raw lines: [baseline-v0.1.0-beta.10.jsonl](baseline-v0.1.0-beta.10.jsonl), from
`./run.py run --repeats 3` at 69a15cb62.

Host: 12th Gen Intel Core i5-1235U, 12 vCPUs under KVM, 11.7 GiB RAM, NixOS
26.11, kernel 7.3.5, ext4, rustc 1.99.0. The host is shared with other agents.
The 1-minute load average was 3.5 when the run started.

## Results

Each cell is the median over 3 runs. `p50 spread` is `(max − min) / median` of
the per-run p50s, which is the noise figure `summarize.py compare` tests
against.

| scenario | variant | rows | metric | runs | n | p50 | p95 | p99 | max | ops/s | p50 spread |
| --- | --- | ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| bootstrap | default | 200,000 | close | 3 | 3 | 85.12 ms | 85.34 ms | 85.34 ms | 85.34 ms |  | 8% |
| bootstrap | default | 200,000 | join | 3 | 3 | 31.46 s | 32.10 s | 32.10 s | 32.10 s |  | 9% |
| bootstrap | default | 200,000 | readable | 3 | 3 | 31.46 s | 32.11 s | 32.11 s | 32.11 s |  | 9% |
| commit_small | insert | 10,000 | latency | 3 | 500 | 5.14 ms | 11.95 ms | 24.91 ms | 50.79 ms |  | 14% |
| commit_small | insert | 200,000 | latency | 3 | 500 | 6.21 ms | 13.13 ms | 32.96 ms | 56.20 ms |  | 3% |
| commit_small | update | 10,000 | latency | 3 | 500 | 4.84 ms | 12.46 ms | 29.39 ms | 55.40 ms |  | 14% |
| commit_small | update | 200,000 | latency | 3 | 500 | 4.90 ms | 40.73 ms | 352.24 ms | 424.30 ms |  | 9% |
| commit_small | update_flush | 10,000 | latency | 3 | 40 | 21.59 ms | 30.66 ms | 36.06 ms | 36.06 ms |  | 24% |
| commit_small | update_flush | 200,000 | latency | 3 | 40 | 20.33 ms | 25.21 ms | 38.02 ms | 38.02 ms |  | 22% |
| commit_to_event | update | 10,000 | commit | 3 | 500 | 4.24 ms | 8.82 ms | 15.61 ms | 43.02 ms |  | 6% |
| commit_to_event | update | 10,000 | event | 3 | 500 | 3.60 ms | 7.58 ms | 14.99 ms | 42.62 ms |  | 6% |
| commit_to_event | update | 10,000 | event_reread | 3 | 500 | 4.80 ms | 10.01 ms | 17.37 ms | 43.47 ms |  | 7% |
| open_cold | default | 200,000 | close | 3 | 5 | 20.99 ms | 36.58 ms | 36.58 ms | 36.58 ms |  | 15% |
| open_cold | default | 200,000 | open | 3 | 5 | 174.40 ms | 204.54 ms | 204.54 ms | 204.54 ms |  | 22% |
| open_cold | default | 200,000 | readable | 3 | 5 | 177.66 ms | 208.70 ms | 208.70 ms | 208.70 ms |  | 20% |
| read_list_50 | idle | 10,000 | latency | 3 | 750 | 802 µs | 1.77 ms | 2.45 ms | 11.55 ms |  | 4% |
| read_list_50 | idle | 200,000 | latency | 3 | 750 | 852 µs | 1.97 ms | 3.08 ms | 22.07 ms |  | 9% |
| read_list_50 | idle_closed | 10,000 | latency | 3 | 2,000 | 202 µs | 362 µs | 549 µs | 1.08 ms | 4,467 | 4% |
| read_list_50 | idle_closed | 200,000 | latency | 3 | 2,000 | 215 µs | 376 µs | 573 µs | 1.15 ms | 4,306 | 4% |
| read_list_50 | import | 10,000 | latency | 3 | 485 | 14.06 ms | 57.71 ms | 74.12 ms | 89.05 ms |  | 34% |
| read_list_50 | import | 10,000 | service | 3 | 485 | 671 µs | 53.06 ms | 74.10 ms | 89.05 ms |  | 9% |
| read_list_50 | writer | 10,000 | latency | 3 | 750 | 11.86 ms | 20.31 ms | 34.30 ms | 41.82 ms |  | 7% |
| read_list_50 | writer | 10,000 | service | 3 | 750 | 11.63 ms | 19.41 ms | 24.56 ms | 41.22 ms |  | 8% |
| read_list_50 | writer | 200,000 | latency | 3 | 750 | 13.23 ms | 22.17 ms | 34.07 ms | 49.76 ms |  | 3% |
| read_list_50 | writer | 200,000 | service | 3 | 750 | 12.96 ms | 20.42 ms | 29.59 ms | 40.83 ms |  | 3% |
| read_point | idle | 10,000 | latency | 3 | 750 | 690 µs | 1.70 ms | 2.40 ms | 10.78 ms |  | 15% |
| read_point | idle | 200,000 | latency | 3 | 750 | 768 µs | 1.77 ms | 2.88 ms | 11.36 ms |  | 14% |
| read_point | idle_closed | 10,000 | latency | 3 | 2,000 | 164 µs | 329 µs | 526 µs | 965 µs | 5,364 | 33% |
| read_point | idle_closed | 200,000 | latency | 3 | 2,000 | 150 µs | 286 µs | 435 µs | 1.04 ms | 6,042 | 8% |
| read_point | import | 10,000 | latency | 3 | 442 | 12.47 ms | 49.31 ms | 67.92 ms | 81.73 ms |  | 37% |
| read_point | import | 10,000 | service | 3 | 442 | 533 µs | 48.27 ms | 67.92 ms | 77.97 ms |  | 5% |
| read_point | writer | 10,000 | latency | 3 | 750 | 7.24 ms | 13.99 ms | 29.05 ms | 71.50 ms |  | 2% |
| read_point | writer | 10,000 | service | 3 | 750 | 7.20 ms | 13.49 ms | 18.14 ms | 39.56 ms |  | 2% |
| read_point | writer | 200,000 | latency | 3 | 750 | 8.55 ms | 16.16 ms | 30.30 ms | 61.93 ms |  | 5% |
| read_point | writer | 200,000 | service | 3 | 750 | 8.40 ms | 15.17 ms | 21.69 ms | 61.93 ms |  | 7% |
| reopen | default | 200,000 | close | 3 | 10 | 21.40 ms | 71.05 ms | 71.05 ms | 71.05 ms |  | 27% |
| reopen | default | 200,000 | open | 3 | 10 | 140.79 ms | 325.91 ms | 325.91 ms | 325.91 ms |  | 4% |
| reopen | default | 200,000 | readable | 3 | 10 | 144.04 ms | 334.49 ms | 334.49 ms | 334.49 ms |  | 4% |
| sync_converge | changes_1000 | 10,000 | issuer_commits | 3 | 2 | 8.96 s | 10.42 s | 10.42 s | 10.42 s | 60 | 40% |
| sync_converge | changes_1000 | 10,000 | per_change | 3 | 2,000 | 9.76 s | 11.84 s | 11.96 s | 12.05 s | 60 | 83% |
| sync_converge | changes_1000 | 10,000 | total | 3 | 2 | 16.66 s | 20.76 s | 20.76 s | 20.76 s | 60 | 58% |
| sync_import | rows_10000 | 10,000 | duration | 3 | 12 | 1.45 s | 1.92 s | 1.92 s | 1.92 s | 6,908 | 4% |
| sync_latency | paced_20_per_s | 10,000 | latency | 3 | 200 | 560.82 ms | 2.30 s | 2.70 s | 2.80 s |  | 297% |
| writes_sustained | writers_1 | 10,000 | latency | 3 | 2,163 | 4.33 ms | 7.27 ms | 9.14 ms | 29.77 ms | 216 | 10% |
| writes_sustained | writers_4 | 10,000 | latency | 3 | 1,660 | 23.05 ms | 35.72 ms | 45.28 ms | 61.27 ms | 166 | 8% |

## Noise

- Noisy: `sync_converge` (40–83 % p50 spread), `sync_latency` (297 %), reads
  during `import` (34–37 % on `latency`, 5–9 % on `service`), `update_flush`
  (22–24 %), `open_cold` (15–22 %) and `reopen/close` (27 %). Run 5 or more
  repeats for these, or only claim a gain larger than the spread.
- `commit_small/update` has p50 within 9–14 %, but its p95 and p99 are
  bimodal. `update` is the first variant after open. In 3 of its 6 runs (10k
  and 200k rows), commits stalled for up to 0.58 s (p95 41–241 ms). In the
  other runs p95 was 9–14 ms. Compare its p50, and treat its tail as a
  finding, not a baseline.
- Stable (≤ 10 %): point and list reads idle and beside a writer,
  `commit_to_event`, `writes_sustained`, `sync_import` and `bootstrap`.

## Hotspots

Profiles came from `perf record --call-graph fp` on a frame-pointer build of
the same binary. The commit, read and sync scenarios ran at 999 Hz, and open
and bootstrap at 499 Hz. Percentages are of samples on the named thread
unless stated. Off-CPU reasons came from `sched:sched_switch` with stacks.

### Commit (`commit_small`, `commit_to_event`, `writes_sustained`)

A one-row commit takes 4.2–4.9 ms at p50, or 216 commits/s back to back. Each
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

With 4 writers, throughput falls to 166 commits/s and p50 rises to 23 ms with
no `Busy` errors. Writers queue on the one database thread, and the extra
coordination costs throughput. `flush` adds about 16 ms per commit
(`update_flush`). `observe` delivers the `Local` change at 3.6 ms, before
`write` returns at 4.2 ms, so notification is not the bottleneck; the commit
is.

### Reads (`read_point`, `read_list_50`)

A point read closed loop costs 150–165 µs (5.4–6.0k reads/s). Paced every
20 ms, it costs 0.69–0.77 ms. The difference is the wakeup of three threads
per read: the caller, the database thread and `rocky-reader`.

- On `rocky-reader`: `cursor::page` 25.7 %, `sqlite3Prepare` 20.9 % (no
  statement cache across queries) and `cursor::start_snapshot` 17.6 %.
- On the database thread, for each read: `Inner::readiness` 10.6 %,
  `read_state` 6.4 % and `admit_sql`.
- Beside a writer, a point read takes 7.2 ms and a list read 11.9 ms, with
  `service` ≈ `latency`, so the pacing does not cause it. `Database::query`
  is a `Command::Query` that runs as a task on the database thread
  (`database.rs` `Command::Query`, `connection.rs` `query_once` →
  `State::execute`). It waits for the commit in flight (about 4.3 ms) before
  it can start.
- During a 10k-row import, the median read is still 0.5 ms, but p95 is
  48–53 ms because reads wait for replay batches on the same thread.

### Sync (`sync_converge`, `sync_latency`, `sync_import`)

1000 changes converge in a median 16.7 s (60 changes/s). Of that, 9.0 s is A
committing: while A syncs, a commit takes about 9 ms instead of 4.3 ms.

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
- A 10k-row `sync_now` import takes 1.45 s (6.9k rows/s).

### Open (`reopen`, `open_cold`)

Opening the 200k-row replica takes 141 ms warm and 174 ms with a dropped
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

`join` of the 200k-row replica takes 31.5 s, about 6.3k rows/s. The joiner's
database thread was only 31–54 % busy during a join, using about 37 CPU-s
under the profiler, and the issuer's was 22 % busy. So bootstrap spends about
half its time waiting on round trips. The profiled joins took 66–131 s
because of profiler overhead and host load, so use the percentages, not the
times.

- Joiner: `import_within` 50 %, of which `stage_checkpoint_page` →
  `stage_replayed_page` 33 %, `finish_rebootstrap` → `switch_to_staged`
  15.9 % (`replace_replayed_with_staged` 11 %) and `finalize_seals` 9.8 %.
- Issuer: `answer` → `checkpoint_page` 17–18 %.
- SQLite (`Connection::run`) is 43 % overall and `sqlite3Prepare` 7.3 %.

## Gaps

- No browser or wasm numbers (see the README).
- `sync_latency` paced at 20/s is too noisy to gate on with 3 runs.
- Hotspots are from single profiles, so the percentages are ±2 points.
