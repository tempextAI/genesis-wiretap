# Contributing to Genesis Wiretap

Keep pull requests small, reproducible, and verified locally before submission.

## Engineering invariants

Every change to the codebase must preserve these rules:

- **Error handling:** Return typed `Result` errors. Production code must contain zero `unwrap()`, `expect()`, `panic!()`, `todo!()`, `unimplemented!()`, or `unsafe`.
- **Bounded I/O and memory:** Give every read, buffer, queue, cache, loop, and wait a named constant limit. Test the first value past each limit.
- **Zero copyleft dependencies:** Dependencies must carry an approved permissive license (`Apache-2.0`, `MIT`, `BSD-2-Clause`, `BSD-3-Clause`, `ISC`, `Zlib`, `Unicode-3.0`, `CC0-1.0`, `BSL-1.0`, `CDLA-Permissive-2.0`, or `Apache-2.0 WITH LLVM-exception`) and pass `cargo deny check licenses`.
- **Offline tests:** Every unit and integration test must run offline with deterministic fixtures. Avoid blind `sleep()` synchronization; use channels, barriers, or explicit wakeups.
- **Fail-before-pass tests:** Every bug fix or security guard requires a test that fails before the change and passes after it.
- **Plain language:** Keep comments, help text, and error messages direct and concrete. Say why, not what.

## Local verification

Run these checks locally before opening a pull request and paste the commands and results in the pull request description:

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo test -p genesis-wiretap --no-default-features
RUSTDOCFLAGS='-D warnings' cargo doc --workspace --no-deps
cargo deny check advisories bans licenses sources
```

## AI-assisted edit disclosure

Disclose any AI tool use in the pull request description. A human contributor must read, understand, and test every changed line locally before opening the pull request. Do not add AI `Co-Authored-By`, `Generated-By`, or `Assisted-By` commit trailers.

## Pull request review policy

Maintainers review scoped bug fixes and focused features that include a reproducer and passing local verification output. Submissions matching any of these patterns are closed without review:

- Unverified bulk refactors or wide formatting sweeps outside the scoped change.
- Typo-farming edits or trivial rewrites with no functional impact.
- Filler descriptions that omit reproduction steps or local verification output.
- Hallucinated APIs, failing tests, or undocumented third-party code.

## Security reports

Do not open a public issue or pull request for a security flaw. Follow [SECURITY.md](SECURITY.md) for private disclosure.
