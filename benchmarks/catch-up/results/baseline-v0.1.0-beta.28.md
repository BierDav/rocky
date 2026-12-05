# Baseline at v0.1.0-beta.28

Raw lines: [baseline-v0.1.0-beta.28.jsonl](baseline-v0.1.0-beta.28.jsonl), the
production shape (seed 1, both arrivals), measured with this harness on
2bfa1f82. The harness adds only tracing spans and fields to Rocky's crates.

Host: Apple M4, 10 cores, 16 GiB, macOS 27.2.1, rustc 1.99.0. The host was
shared with other agents, with a load average of 20 to 25 throughout.

## Production shape: 49 scopes, neither arrival catches up

History: 51 scopes, 23 signers, up to 23 signer logs per scope, 2064 rows,
62 seals, about 3200 checkpoints, 0 pruned (finalization waits).

| arrival | passes | exchanges (failed) | tip graph trips | tip graph KiB | checkpoint requests refused | readable rows |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| invited | 30 | 141 (0) | 53,754 | 61,716 | 141 of 141 | 0 |
| returning | 30 | 141 (3) | 57,432 | 82,296 | 138 of 138 | 0 |

Every pass ends with the newcomer blocked on `Importing`, `SyncRequest`,
`BootstrapMarker` and `FinalizationWaiting` (`AwaitingInviter` too after a
join). The bootstrap asks for checkpoint offers for up to 64 scopes in one
`CheckpointOffers` request. At 41 and 49 scopes the reply exceeds the
256 KiB native frame (`native checkpoints frame quota`), the server refuses
it, and planning fails for every scope; 33 scopes still fit. 49 scopes fail
the same way with 5 signers and 2 eras, so the scope count drives it, not
the history length.

The tip graph phase is the costliest part of each pass: about 400 round trips
and 440 to 580 KiB per exchange, with no row or checkpoint transfer behind it.

Main at 4486aec4 (after v0.1.0-beta.29, with #138, #149 and #151) stalls the
same way ([main-4486aec4.jsonl](main-4486aec4.jsonl)): 141 of 141 offer
requests refused for each arrival, 0 readable rows, and 57,992 tip graph round
trips (81 MiB) over 144 exchanges for the returning member.

## Largest shape main completes: 33 scopes, full history

Same history at 33 scopes (35 with system scopes, 23 signers, 1416 rows). Both
arrivals catch up in one pass and converge, on beta.28 and on 4486aec4, where
the fresh join spent 12 exchanges, 1,562 round trips and 5 refused pages, and
the returning member 3,550 round trips. Catch-up stage on beta.28, seed 1:

| phase | invited trips | invited KiB | returning trips | returning KiB |
| --- | ---: | ---: | ---: | ---: |
| admission | 126 | 767 | 163 | 1,115 |
| tip graph | 441 | 226 | 3,152 | 15,188 |
| checkpoint pages | 339 | 1,142 | 70 | 747 |
| row reconciliation | 303 | 1,883 | 201 | 1,318 |
| held changes | 9 | 116 | 6 | 81 |

- Invited: 9 exchanges, none failed; 43 pages exported and staged. A second
  run of the same shape exported 46, with 5 refused (`checkpoint source changed;
  restart the page`, sent as `request unavailable`) and 5 imports restarted on a
  replaced checkpoint.
- Returning: 9 exchanges, 3 failed in admission (`link authority changed
  during handshake`, then `the peer sent revocation statements; renewing
  before sync`); 1 page refused and 1 import restarted. The tip graph
  dominates at 3,152 round trips and 15 MiB.
- Rows: 2 to 3 range requests refused with `peer follows another tip`.

No link drain waited or failed, and simulated time stayed at zero: the
in-process transport never idles long enough to hit a timeout.

## Determinism

Counts repeat exactly for a seed and shape while the host keeps up: two runs
of a 9-scope shape in parallel processes matched in every counted column.
A third, slowed by load to 2.3 times the wall time, built 291 checkpoints
instead of 280 and differed by a few percent. At 33 scopes three fresh joins
spent 9, 9 and 12 exchanges, 1,307 to 1,542 round trips, 4,441 to 5,656 KiB,
and 0, 5 and 5 refused pages and import restarts; two returning members spent
3,640 and 3,832 round trips and otherwise matched. So whether a page export
hits the checkpoint fence depends on the host.

Storage still turns some limits into real time. SQL leases measure their
remaining time on the paused clock but hand SQLite a deadline on the real
clock, and reader cursors expire on the real clock, so a starved host can
change outcomes. Moving those deadlines onto the platform clock would make
the counts exact. The regression budgets sit about 20% over the highest run
seen on main.
