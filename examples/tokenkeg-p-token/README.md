# Tokenkeg vs P-Token

This example models the Tokenkeg upgrade gate as an explicit A/B replay:

1. lock historical transactions where Tokenkeg is a top-level instruction;
2. prove the historical fixture still replays exactly;
3. replay the same transaction with the old SPL Token ELF as the explicit
   baseline;
4. replay it again with p-token as the candidate;
5. require p-token to preserve state and consume at most 10% of baseline CUs.

The SPL Token discriminator list lives only in this example. The core harness
does not know anything Tokenkeg-specific.

## Artifacts

Use built artifacts from the upstream repositories, or the LiteSVM-bundled ELFs
for local smoke testing:

- `https://github.com/solana-program/token/tree/main/program`
- `https://github.com/solana-program/token/tree/main/pinocchio/program`

Local smoke artifact setup:

```bash
export CALIPER_DELOREAN_RPC_URL='<org-delorean-rpc-url>'
mkdir -p .caliper/programs
cp ~/.cargo/registry/src/index.crates.io-*/litesvm-0.12.0/src/programs/elf/spl_token-3.5.0.so \
  .caliper/programs/tokenkeg.spl-token-3.5.0.so
cp ~/.cargo/registry/src/index.crates.io-*/litesvm-0.12.0/src/programs/elf/pinocchio_token_program.so \
  .caliper/programs/tokenkeg.p-token.so
```

If the Delorean credential is split, set
`CALIPER_DELOREAN_RPC_BASE_URL` and `CALIPER_DELOREAN_RPC_KEY` instead.

## Smoke

`discovery-smoke.toml` locks one `TransferChecked` transaction from a bounded
current-history scan. This validates the A/B machinery quickly:

```bash
cargo run -- check examples/tokenkeg-p-token/discovery-smoke.toml
cargo run -- lock examples/tokenkeg-p-token/discovery-smoke.toml \
  --output .caliper/examples/tokenkeg-p-token.discovery-smoke.lock.json
cargo run -- check examples/tokenkeg-p-token/discovery-smoke.toml \
  --lock .caliper/examples/tokenkeg-p-token.discovery-smoke.lock.json
cargo run -- run examples/tokenkeg-p-token/discovery-smoke.toml \
  --lock .caliper/examples/tokenkeg-p-token.discovery-smoke.lock.json \
  --output .caliper/examples/tokenkeg-p-token.discovery-smoke.run.json
```

With the LiteSVM-bundled artifacts, the smoke currently shows old SPL Token at
thousands of target-program CUs and p-token at hundreds to low thousands of
target-program CUs for the same locked fixtures. The transaction total is still
reported, but the `1/10` policy is enforced against Tokenkeg's own log-reported
CU so unrelated instructions do not dilute the performance signal.

## Full Corpus

`discovery.toml` requests 100 transactions for each SPL Token discriminator. It
also requires the p-token feature to be inactive in locked fixtures:

```toml
required_inactive_features = ["ptokFjwyJtrwCa9Kgo9xoDS59V4QccBGEaRFnRPnSdP"]
```

The p-token feature activated at slot `419472000`, so set `before` to a Tokenkeg
signature before that rollout before running the full corpus:

```toml
[corpus]
before = "<Tokenkeg signature before slot 419472000>"
```

Then run:

```bash
cargo run -- check examples/tokenkeg-p-token/discovery.toml
cargo run -- lock examples/tokenkeg-p-token/discovery.toml \
  --output .caliper/examples/tokenkeg-p-token.discovery.lock.json
cargo run -- check examples/tokenkeg-p-token/discovery.toml \
  --lock .caliper/examples/tokenkeg-p-token.discovery.lock.json
cargo run -- run examples/tokenkeg-p-token/discovery.toml \
  --lock .caliper/examples/tokenkeg-p-token.discovery.lock.json \
  --output .caliper/examples/tokenkeg-p-token.discovery.run.json
```

The full example intentionally fails validation until `before` is provided. That
prevents a post-rollout current-history scan from being mistaken for an old
Tokenkeg baseline.

## Other Fixtures

`current.toml`, `p-token.toml`, and `p-token-max-increase.toml` are small
explicit-signature fixtures useful for debugging replay and oracle behavior.
The serious performance comparison is `discovery.toml` or `discovery-smoke.toml`
because those specs use `baseline_elf + candidate_elf`.
