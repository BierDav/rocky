# Rocky

Rocky is an embedded SQLite database with encrypted sync. Read
[the README](README.md) and applicable nested instructions first. Find the
owning crate and feature set with `cargo metadata --no-deps --format-version 1`.
Skip generated output and benchmark evidence when searching.

Keep the SDK typed and Rust-native. Networking is optional and shutdown
leaves application infrastructure running. Keep protocol types independent
of storage, transport and UI. Apps own reducers and business rules. Keep
the coordinator generic and transactions in rocky-secure. Commit projection,
operation, outbox and revision atomically. Notify only after commit and
keep external calls outside transactions. Use stable IDs and safe retries.

- Keep modules private and traits for real replacement boundaries. Simplify
  misplaced or unnecessary code and call out ownership mistakes. Return
  typed errors. No production panics, casual unwraps or false success.
  Keep one persisted and wire format without migrations or legacy readers.
- Follow `scripts/lint-rust`. No Rust comments except the required short
  public API docs in published app-facing crates. Explain purpose and one
  non-obvious constraint there. Use types, guards, named tests and clear
  names elsewhere. No doctests. Use reasoned `#[expect]`, never `allow`.
- Limit documentation to AGENTS files, the root README and current feature
  roadmaps. Preserve unrelated edits. Use Conventional Commits and only
  push or rewrite shared history when asked.

## Verification

- Use `#[expect(lint, reason = "...")]`; `allow` attributes are forbidden.
- Develop with `./scripts/check --unit` and `cargo test -p <package>`; finish
  with `./scripts/lint` and `./scripts/check`. `./scripts/lint --fix` formats.
- Build in this worktree and let the scripts and `cargo` choose the target
  directory. Don't set `CARGO_TARGET_DIR` or `CARGO_BUILD_BUILD_DIR`, and don't
  copy the repository to `/tmp` to build: a target directory of your own
  compiles every dependency again and loses the incremental state.
- Test behavior, invariants and regressions deterministically, separate from
  benchmarks: fault injection instead of sleeps, no timing assertions.
- Check supported feature combinations, not blindly `--all-features`.
- Report what passed and what checks cannot prove, such as a working storage
  adapter, desktop app or distributed protocol.
- For benchmarks, follow [their instructions](benchmarks/engine-comparison/AGENTS.md).
