# Contributing to Flashscribe

## The three rules

1. **Clean room.** Flashscribe contains no code derived from MinIO or any
   other AGPL/GPL-licensed storage system. Don't read their source while
   working on Flashscribe, and never put it in an AI assistant's context.
   Details are in [docs/clean-room.md](docs/clean-room.md).
2. **Sign off every commit** (`git commit -s`), certifying the
   [Developer Certificate of Origin](https://developercertificate.org/). CI
   rejects pull requests that contain unsigned commits.
3. **Storage code goes through the seams.** No `std::fs`, real clocks, sleeps
   or OS randomness outside `fs-core-io/src/real.rs`. Use the `Disk`, `Clock`
   and `Entropy` traits so the code runs under the simulator.
   `scripts/check-io-seams.sh` enforces this.

## AI-assisted contributions

These are welcome, and expected. They come with the following rules:

- You are the author. You must understand and be able to defend every line,
  and the sign-off is yours.
- In the PR description, say which parts were AI-generated and what context
  the assistant was given. The PR template asks for this.
- Code on the **durability path** (`fs-core-io`, `fs-sim`'s disk model,
  `fs-ec`, `fs-meta` and `fs-store`) needs review by a human who did
  not write the prompt for it. Treat it as untrusted until it passes the
  simulator, including a new invariant or canary if it adds a failure mode.

## Testing expectations

- Every bug fix in a durability path comes with a simulation seed or a test
  that reproduces it.
- A new fault the simulator can inject comes with a **canary**: a known-buggy
  subject the simulator must catch (see `crates/fs-sim/tests/kv_workload.rs`).
  A checker that never fails tests nothing.
- s3-tests and parity pass rates must not regress. CI publishes both.

## Running checks locally

```bash
cargo fmt --all
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
scripts/check-io-seams.sh
cargo run -p fs-sim --release -- kv --seeds 20000
```
