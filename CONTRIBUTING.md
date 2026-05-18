# Contributing

Caliper is a precision replay gate. Changes should preserve two invariants:

- historical fixture replay must prove the harness can reproduce the locked
  transaction before candidate replay starts;
- candidate replay must compare behavior and compute units against the intended
  baseline, not against incidental harness state.

Before opening a PR, run:

```bash
cargo fmt --check
cargo test --locked
cargo clippy --all-targets --all-features --locked -- -D warnings
```

Tests that need Delorean/Penrose access should stay opt-in. Unit tests and CLI
validation checks should not require private RPC credentials.

Do not commit `.caliper/` contents, private RPC URLs, fetched fixtures, or local
program artifacts.
