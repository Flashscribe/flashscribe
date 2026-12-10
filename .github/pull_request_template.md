## What and why

## Testing
- [ ] `cargo test --workspace` and `cargo clippy --workspace --all-targets -- -D warnings`
- [ ] Simulator seeds run (if a storage path changed): `fs-sim kv --seeds …`
- [ ] New fault or failure mode → new invariant or canary

## Provenance
- [ ] No MinIO or other AGPL/GPL source was read or given to an AI assistant for this change ([clean-room policy](../docs/clean-room.md))
- AI-assisted parts (which, and what context the assistant had):

## Durability path
- [ ] This PR touches `fs-core-io`, the simulator disk model, `fs-ec`, `fs-meta` or `fs-store`, and has a human reviewer who did not write it
