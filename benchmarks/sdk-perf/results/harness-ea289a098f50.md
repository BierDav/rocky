# Final harness (ea289a098f50): sync verdicts and A/A

Same host as [baseline-v0.1.0-beta.10.md](baseline-v0.1.0-beta.10.md),
shared with other agents. The 1-minute load average when each invocation
started is given with it; it was not controlled.

| file | crates | command | load |
| --- | --- | --- | ---: |
| [sync-v0.1.0-beta.11-x20.jsonl](sync-v0.1.0-beta.11-x20.jsonl) | 04723fc6 (v0.1.0-beta.11 + 2) | `./run.py rev origin/main --scenarios sync --repeats 20` | 3.0 |
| [sync-v0.1.0-beta.10-rerun.jsonl](sync-v0.1.0-beta.10-rerun.jsonl) | 69a15cb62 (v0.1.0-beta.10) | `./run.py run --scenarios sync --repeats 3` | 2.6 |
| [aa-ea289a098f50-base.jsonl](aa-ea289a098f50-base.jsonl), [-head](aa-ea289a098f50-head.jsonl) | 69a15cb62 | `./run.py compare ea289a098f50 ea289a098f50` (6 repeats, ABBA) | 8.7, 5.3 |

## Sync rerun at v0.1.0-beta.10

| scenario | variant | rows | metric | runs | n | p50 | p95 | p99 | max | ops/s | p50 spread |
| --- | --- | ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| sync_converge | changes_1000 | 10,000 | issuer_commits | 3 | 3 | 14.41 s | – | – | 18.93 s |  | 11% |
| sync_converge | changes_1000 | 10,000 | per_change | 3 | 3,000 | 15.11 s | 18.17 s | 18.81 s | 19.03 s |  | 30% |
| sync_converge | changes_1000 | 10,000 | total | 3 | 3 | 29.34 s | – | – | 34.87 s | 34 | 24% |
| sync_latency | paced_20_per_s | 10,000 | latency | 3 | 200 | 3.97 s | 6.23 s | 6.63 s | 6.73 s |  | 105% |

`total` is 29.3 s against 19.2 s in the baseline. Load was higher (2.6
against 1.4), and in the A/A the same crates took 28.8 and 30.0 s, so the
final watcher's separate drain task, the warm-up pass and host load are
all candidates; they were not separated. Gate sync changes with `compare`
on one host and invocation, not against the baseline table.

## `observe` misses no synced row

Over 34 `sync_converge` and 34 `sync_latency` records from all three files,
the 20 ms recheck found 37,530 and 3,471 rows first. Every one of them had
its `observe` signal arrive while the recheck query was running
(`event_during_query` = `found_by_timeout` in every record), and
`never_notified` is 0 throughout, with no watcher query refused
(`retried_queries` = 0). The recheck finds are a harness artefact: the
query raced a signal Rocky had already sent. They say nothing about
`observe` lagging.

## The sync stall is real

35 sync runs on this harness converged 34 times. In A/A run 2, B held 0 of
618 changes after 120 s, and one `sync_now` on B pulled 79 frames and all
618. B's status showed a sync request A refused; A saw B as
`peer_importing` and had no work queued for it.

Cause: while serving B, the issuer refused transient conditions as
`NotPermitted`. `RequestRefusal::of` maps any rejection without a known
keyword to `NotPermitted`, B records the scope as refused, and
`owes_retry` leaves refused scopes out, so nothing retried. A local-only
build that logged every refusal sent ran `sync` 20 times on unfixed
04723fc6: 20 converged, but 4 runs sent B `NotPermitted` for
"checkpoint source changed; restart the page" (2) and "missing stored
operation" (2). The stall needs such a refusal to land after the round's
last commit, when no later write wakes another pass. The fix and its
before/after runs are in [#72](https://github.com/BierDav/rocky/pull/72).

## A/A at 6 repeats

`compare` of ea289a098f50 against itself gave no false positive: 72 of
84 stats are `within noise`, and the other 12 have no verdict because a run
failed (`commit_small` at 200k run 1, a write past `TRANSACTION_TIMEOUT` at
load 8.7, and the sync stall above). The noise figures are wide because of
the host load, so a real 2× change can still read as noise here.

| scenario | variant | rows | metric | stat | base | head | delta | paired | noise | verdict |
| --- | --- | ---: | --- | --- | ---: | ---: | ---: | ---: | ---: | --- |
| bootstrap | default | 200,000 | close | p50 | 124.94 ms | 119.88 ms | -4.1% | -43…+42% | 114% | within noise |
| bootstrap | default | 200,000 | join | p50 | 40.09 s | 39.98 s | -0.3% | -29…+30% | 62% | within noise |
| bootstrap | default | 200,000 | readable | p50 | 40.11 s | 39.99 s | -0.3% | -29…+30% | 62% | within noise |
| commit_small | insert | 10,000 | latency | p50 | 6.93 ms | 6.11 ms | -11.9% | -80…+23% | 358% | within noise |
| commit_small | insert | 10,000 | latency | p99 | 42.19 ms | 31.37 ms | -25.6% | -90…+154% | 640% | within noise |
| commit_small | insert | 200,000 | latency | p50 | 8.37 ms | 10.26 ms | +22.7% | -63…+1332% | 1066% | a run failed |
| commit_small | insert | 200,000 | latency | p99 | 65.25 ms | 70.05 ms | +7.4% | -46…+523% | 609% | a run failed |
| commit_small | update | 10,000 | latency | p50 | 4.66 ms | 4.66 ms | -0.0% | -51…+18% | 115% | within noise |
| commit_small | update | 10,000 | latency | p99 | 24.69 ms | 16.79 ms | -32.0% | -89…+66% | 412% | within noise |
| commit_small | update | 200,000 | latency | p50 | 5.66 ms | 6.71 ms | +18.5% | -3…+366% | 408% | a run failed |
| commit_small | update | 200,000 | latency | p99 | 31.70 ms | 29.79 ms | -6.0% | -76…+621% | 750% | a run failed |
| commit_small | update_flush | 10,000 | latency | p50 | 17.26 ms | 21.36 ms | +23.8% | -61…+245% | 333% | within noise |
| commit_small | update_flush | 200,000 | latency | p50 | 19.85 ms | 35.92 ms | +80.9% | -64…+157% | 169% | a run failed |
| commit_to_event | update | 10,000 | commit | p50 | 6.22 ms | 5.51 ms | -11.4% | -25…+7728% | 10693% | within noise |
| commit_to_event | update | 10,000 | commit | p99 | 63.24 ms | 49.92 ms | -21.1% | -54…+221% | 1876% | within noise |
| commit_to_event | update | 10,000 | event | p50 | 5.16 ms | 4.62 ms | -10.5% | -26…+9156% | 12686% | within noise |
| commit_to_event | update | 10,000 | event | p99 | 62.47 ms | 48.84 ms | -21.8% | -55…+244% | 1920% | within noise |
| commit_to_event | update | 10,000 | event_reread | p50 | 7.23 ms | 6.39 ms | -11.6% | -29…+6481% | 9279% | within noise |
| commit_to_event | update | 10,000 | event_reread | p99 | 69.07 ms | 50.84 ms | -26.4% | -56…+214% | 1841% | within noise |
| open_cold | default | 200,000 | close | p50 | 27.23 ms | 23.39 ms | -14.1% | -69…+13% | 506% | within noise |
| open_cold | default | 200,000 | open | p50 | 386.35 ms | 304.58 ms | -21.2% | -32…+21% | 139% | within noise |
| open_cold | default | 200,000 | readable | p50 | 393.55 ms | 311.20 ms | -20.9% | -31…+21% | 142% | within noise |
| read_list_50 | idle | 10,000 | latency | p50 | 879 µs | 1.15 ms | +30.6% | -23…+2051291% | 1382141% | within noise |
| read_list_50 | idle | 10,000 | latency | p99 | 9.47 ms | 9.84 ms | +3.9% | -90…+162816% | 231854% | within noise |
| read_list_50 | idle | 200,000 | latency | p50 | 809 µs | 787 µs | -2.8% | -29…+155% | 403% | within noise |
| read_list_50 | idle | 200,000 | latency | p99 | 6.69 ms | 5.40 ms | -19.2% | -84…+6223% | 4187% | within noise |
| read_list_50 | idle_closed | 10,000 | latency | p50 | 465 µs | 675 µs | +45.2% | -46…+348% | 146% | within noise |
| read_list_50 | idle_closed | 10,000 | latency | p99 | 1.57 ms | 2.86 ms | +82.2% | -93…+460% | 1148% | within noise |
| read_list_50 | idle_closed | 10,000 | latency | ops_per_s | 2,020 | 1,274 | -36.9% | -80…+279% | 145% | within noise |
| read_list_50 | idle_closed | 200,000 | latency | p50 | 455 µs | 422 µs | -7.3% | -33…+48% | 139% | within noise |
| read_list_50 | idle_closed | 200,000 | latency | p99 | 1.51 ms | 1.20 ms | -20.2% | -60…+278% | 512% | within noise |
| read_list_50 | idle_closed | 200,000 | latency | ops_per_s | 1,931 | 2,075 | +7.4% | -60…+68% | 145% | within noise |
| read_list_50 | import | 10,000 | latency | p50 | 18.63 ms | 25.45 ms | +36.6% | -16…+110% | 175% | within noise |
| read_list_50 | import | 10,000 | latency | p99 | 84.45 ms | 124.53 ms | +47.5% | +1…+1031% | 1046% | within noise |
| read_list_50 | import | 10,000 | service | p50 | 736 µs | 851 µs | +15.7% | -1…+36% | 82% | within noise |
| read_list_50 | import | 10,000 | service | p99 | 82.49 ms | 113.07 ms | +37.1% | -0…+107% | 142% | within noise |
| read_list_50 | writer | 10,000 | latency | p50 | 13.45 ms | 17.56 ms | +30.5% | -9…+3030% | 2753% | within noise |
| read_list_50 | writer | 10,000 | latency | p99 | 51.91 ms | 163.46 ms | +214.9% | -93…+3957% | 1362% | within noise |
| read_list_50 | writer | 10,000 | service | p50 | 12.82 ms | 14.44 ms | +12.6% | +2…+62% | 39% | within noise |
| read_list_50 | writer | 10,000 | service | p99 | 30.02 ms | 41.54 ms | +38.4% | -59…+247% | 202% | within noise |
| read_list_50 | writer | 200,000 | latency | p50 | 15.72 ms | 16.86 ms | +7.2% | -91…+588% | 1152% | within noise |
| read_list_50 | writer | 200,000 | latency | p99 | 76.30 ms | 57.59 ms | -24.5% | -73…+1324% | 2104% | within noise |
| read_list_50 | writer | 200,000 | service | p50 | 14.52 ms | 14.69 ms | +1.2% | -16…+15% | 32% | within noise |
| read_list_50 | writer | 200,000 | service | p99 | 30.09 ms | 32.84 ms | +9.1% | -12…+161% | 147% | within noise |
| read_point | idle | 10,000 | latency | p50 | 967 µs | 719 µs | -25.6% | -54…+48% | 241% | within noise |
| read_point | idle | 10,000 | latency | p99 | 14.59 ms | 3.94 ms | -73.0% | -90…-9% | 1261% | within noise |
| read_point | idle | 200,000 | latency | p50 | 738 µs | 629 µs | -14.8% | -65…+28% | 267% | within noise |
| read_point | idle | 200,000 | latency | p99 | 4.24 ms | 2.71 ms | -36.1% | -85…+723% | 1957% | within noise |
| read_point | idle_closed | 10,000 | latency | p50 | 417 µs | 340 µs | -18.3% | -78…+16% | 184% | within noise |
| read_point | idle_closed | 10,000 | latency | p99 | 2.84 ms | 948 µs | -66.7% | -91…+32% | 380% | within noise |
| read_point | idle_closed | 10,000 | latency | ops_per_s | 1,414 | 2,669 | +88.8% | -12…+398% | 206% | within noise |
| read_point | idle_closed | 200,000 | latency | p50 | 325 µs | 259 µs | -20.4% | -52…+43% | 83% | within noise |
| read_point | idle_closed | 200,000 | latency | p99 | 1.11 ms | 958 µs | -13.7% | -65…+41% | 1624% | within noise |
| read_point | idle_closed | 200,000 | latency | ops_per_s | 2,350 | 2,919 | +24.2% | -31…+241% | 119% | within noise |
| read_point | import | 10,000 | latency | p50 | 24.70 ms | 20.00 ms | -19.0% | -48…+110% | 252% | within noise |
| read_point | import | 10,000 | latency | p99 | 107.84 ms | 100.30 ms | -7.0% | -28…+129% | 429% | within noise |
| read_point | import | 10,000 | service | p50 | 747 µs | 680 µs | -9.0% | -24…+27% | 92% | within noise |
| read_point | import | 10,000 | service | p99 | 102.20 ms | 94.75 ms | -7.3% | -30…+88% | 185% | within noise |
| read_point | writer | 10,000 | latency | p50 | 12.16 ms | 10.35 ms | -14.9% | -100…+3% | 134913% | within noise |
| read_point | writer | 10,000 | latency | p99 | 145.00 ms | 131.45 ms | -9.3% | -97…+73% | 13519% | within noise |
| read_point | writer | 10,000 | service | p50 | 10.29 ms | 9.22 ms | -10.4% | -28…+11% | 42% | within noise |
| read_point | writer | 10,000 | service | p99 | 48.93 ms | 33.03 ms | -32.5% | -74…-9% | 216% | within noise |
| read_point | writer | 200,000 | latency | p50 | 11.64 ms | 10.05 ms | -13.7% | -46…+109% | 191% | within noise |
| read_point | writer | 200,000 | latency | p99 | 97.04 ms | 53.79 ms | -44.6% | -89…+746% | 1006% | within noise |
| read_point | writer | 200,000 | service | p50 | 10.91 ms | 9.88 ms | -9.5% | -25…+16% | 26% | within noise |
| read_point | writer | 200,000 | service | p99 | 39.33 ms | 37.80 ms | -3.9% | -32…+51% | 169% | within noise |
| reopen | default | 200,000 | close | p50 | 21.52 ms | 22.40 ms | +4.1% | -49…+49% | 151% | within noise |
| reopen | default | 200,000 | open | p50 | 210.52 ms | 187.82 ms | -10.8% | -35…+23% | 66% | within noise |
| reopen | default | 200,000 | readable | p50 | 217.38 ms | 195.50 ms | -10.1% | -35…+23% | 65% | within noise |
| sync_converge | changes_1000 | 10,000 | issuer_commits | p50 | 14.78 s | 22.06 s | +49.3% | -9…+61% | 257% | a run failed |
| sync_converge | changes_1000 | 10,000 | per_change | p50 | 14.72 s | 11.81 s | -19.8% | -31…+78% | 392% | a run failed |
| sync_converge | changes_1000 | 10,000 | per_change | p99 | 19.22 s | 19.41 s | +1.0% | -19…+83% | 403% | a run failed |
| sync_converge | changes_1000 | 10,000 | total | p50 | 28.82 s | 29.95 s | +3.9% | -23…+82% | 396% | a run failed |
| sync_converge | changes_1000 | 10,000 | total | ops_per_s | 35 | 33 | -5.7% | -46…+31% | 133% | a run failed |
| sync_import | rows_10000 | 10,000 | duration | p50 | 1.94 s | 2.15 s | +10.7% | +4…+30% | 65% | within noise |
| sync_import | rows_10000 | 10,000 | duration | ops_per_s | 5,148 | 4,651 | -9.6% | -23…-4% | 59% | within noise |
| sync_latency | paced_20_per_s | 10,000 | latency | p50 | 2.72 s | 2.15 s | -21.1% | -62…+135% | 817% | a run failed |
| sync_latency | paced_20_per_s | 10,000 | latency | p99 | 6.92 s | 6.43 s | -7.1% | -52…+29% | 278% | a run failed |
| writes_sustained | writers_1 | 10,000 | latency | p50 | 6.61 ms | 6.30 ms | -4.8% | -40…+26% | 56% | within noise |
| writes_sustained | writers_1 | 10,000 | latency | p99 | 15.24 ms | 15.91 ms | +4.4% | -53…+19% | 168% | within noise |
| writes_sustained | writers_1 | 10,000 | latency | ops_per_s | 146 | 154 | +5.7% | -21…+92% | 67% | within noise |
| writes_sustained | writers_4 | 10,000 | latency | p50 | 32.38 ms | 33.94 ms | +4.8% | -11…+13% | 51% | within noise |
| writes_sustained | writers_4 | 10,000 | latency | p99 | 55.88 ms | 64.06 ms | +14.7% | -67…+39% | 385% | within noise |
| writes_sustained | writers_4 | 10,000 | latency | ops_per_s | 117 | 115 | -1.1% | -6…+25% | 59% | within noise |

Failed: commit_small run 1: the write held the database past its transaction timeout (TRANSACTION_TIMEOUT, 5 s) and was rolled back; keep slow work outside Database::write
Failed: sync run 2: the watcher had not seen 618 changes in 1012382..=1012999 after 120s; the watcher still runs and no query was retried; a direct query on B holds 0 of them; sync_now on B reported complete: reconciled 1 of 1 peers, pulled 79, pushed 0; afterwards B holds 618 of them
