# Clean-room implementation policy

Flashscribe is Apache-2.0 and aims for behavioural compatibility with MinIO,
which is licensed under the AGPLv3. Copying, translating or closely
paraphrasing MinIO code would make Flashscribe a derivative work, so we
build from specifications and observed behaviour only.

## Allowed sources

- The AWS S3 API reference and other AWS public documentation.
- Ceph's s3-tests (MIT licensed) as an executable specification.
- MinIO's public **user documentation**: what a feature does, its CLI
  flags, configuration names and environment variables.
- **Black-box observation** of a running MinIO binary: requests, responses,
  status codes, headers, timing (`tests/parity/` does this).
- Published papers and books (erasure coding, Raft, LSM trees, and so on) and
  permissively licensed libraries (Apache-2.0, MIT, BSD) that are declared as
  dependencies.

## Not allowed

- Reading MinIO's source code (server, `mc`, console, operator, `madmin`)
  while working on Flashscribe, whether directly, through search results
  that show code, or through blog posts that walk through its internals.
- Giving any of that source to an AI assistant, whether by pasting it,
  sharing a repository or adding it as retrieval context. If an assistant
  produces code that looks recognisably like it came from MinIO, discard it
  and report it in the PR.
- Reading or writing MinIO's on-disk format (`xl.meta` and friends).
  Migration happens online, over the S3 API (`fsc migrate`).
- Implementing MinIO's admin wire protocol. Flashscribe has its own admin
  API and its own CLI, `fsc`, which uses the same command names as `mc`.

## Names

Reusing command names, flags and `MINIO_*` environment-variable names for
compatibility is fine; these are interface facts, not code. Use our own
identifiers internally.

## If you have read MinIO source

Say so in your PR. You can still contribute, but not to the component whose
MinIO counterpart you studied, for 12 months.
