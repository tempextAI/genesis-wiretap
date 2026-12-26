## Summary

State what behavior changed in plain English. Keep this pull request focused on one bug or one scoped feature.

## Linked issue or reproducer

- Issue: `#` (or paste a minimal reproduction command and input)

## Local verification

Paste the exact local test and lint commands run and their pass or fail results:

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo test -p genesis-wiretap --no-default-features
```

## AI tool disclosure

State whether AI tools helped draft code, tests, or prose in this pull request. A human contributor must inspect and verify every changed line locally.

- AI tools used: Yes / No (if Yes, state the scope)

## Checklist

- [ ] I reviewed every diff hunk myself and verified the change locally.
- [ ] New guards and bug fixes include offline tests that fail without the fix.
- [ ] Production code contains zero `unwrap()`, `expect()`, `panic!()`, `todo!()`, `unimplemented!()`, or `unsafe`.
- [ ] Every new read, queue, cache, loop, and wait uses a named limit.
- [ ] This pull request adds zero disallowed licenses, unattributed third-party code, or unrequested refactors.
- [ ] Commit messages contain no AI co-author or generator trailers.
