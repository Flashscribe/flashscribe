# Flashscribe

**Everything MinIO removed, Apache-2.0, migrate in one command.** Flashscribe is an S3-compatible object store aiming for full MinIO feature parity, with the full console, replication and KMS free, an install that takes one command, and an AI data layer built in: search, vectors and SQL over your objects that are always permission-checked.

> **Status: R0 Preview is being prepared; no release is tagged yet.** Every
> planned milestone is built and tested in CI. Single node is the supported
> mode; distributed mode ships in the same binary and stays labelled
> **preview** until the hardening milestone (M9: Jepsen engagement, 30-day
> multi-node soak, third-party security audit) is done.
>
> - **Durability:** Reed-Solomon erasure coding with per-block BLAKE3
>   hashes, metadata replicated across drives, healing of missing or
>   corrupt shards, drive replacement. Checked by deterministic simulation
>   (fault-injecting disks, power loss, fsync EIO, bit rot) on every change.
> - **S3 API:** versioning, object lock, tagging, lifecycle (expiry and
>   transition to S3, Azure and GCS tiers), multipart, POST uploads,
>   SSE-S3/SSE-C/SSE-KMS, conditional writes, checksums, S3 Select,
>   compression, quotas, notifications to ten kinds of targets.
>   [s3-tests](https://github.com/ceph/s3-tests): 96.6% of applicable tests
>   pass (652/675), gated in CI.
> - **Identity:** users, groups, policies, service accounts, bucket
>   policies and ACLs; STS with OpenID Connect, LDAP/AD and client
>   certificates; OPA. KMS: built-in, KES, Vault transit, AWS KMS.
> - **Distributed (preview):** Raft-replicated metadata, erasure sets across
>   nodes, server pools with decommission and rebalance, rolling upgrades,
>   bucket and site replication, batch jobs, a Helm chart and an operator.
> - **Operations:** `flashscribe up`, ACME certificates, the full web
>   console, Prometheus (MinIO metric names), audit log, trace, speedtest,
>   profiling, OpenTelemetry, SFTP/FTP, Object Lambda.
> - **Migration:** `fsc migrate` copies every version, delete marker, tag,
>   retention and configuration from MinIO or any S3 server,
>   checksum-verified and resumable (`--dry-run` reports first);
>   `fsc admin cutover` serves not-yet-copied objects meanwhile;
>   `fsc admin iam import` takes MinIO's IAM export. MinIO compose files
>   work with the image line changed ([recipe](docs/minio-compose.md)).
> - **AI data layer (opt-in per bucket):** Iceberg metadata tables with a
>   REST catalog (DuckDB, Spark, PyIceberg); hybrid full-text and vector
>   search that re-checks permissions and deletes on every hit; the AWS S3
>   Vectors API; a graph over objects; an MCP server for agents;
>   promptObject, agent memory and an LLM-built knowledge graph behind a
>   per-bucket token budget ([docs/ai.md](docs/ai.md), [docs/mcp.md](docs/mcp.md)).
>
> The [architecture and MVP plan](docs/architecture-and-mvp.md) has the
> details, the evidence and the known deviations.

## Quickstart

```bash
# 1. A server (data in a Docker volume; console on :9001)
docker run -d --name flashscribe -p 9000:9000 -p 9001:9001 -v fsdata:/data \
  -e FLASHSCRIBE_ROOT_USER=admin -e FLASHSCRIBE_ROOT_PASSWORD=change-me-please \
  ghcr.io/flashscribe/flashscribe server /data --console-address :9001

# 2. The CLI (mc's command names)
fsc alias set local http://localhost:9000 admin change-me-please
fsc mb local/docs
fsc cp README.md docs/*.md local/docs/

# 3. Search the bucket (local embeddings: no model, no network)
fsc search enable local/docs
fsc search query local/docs "erasure coding"     # results appear within seconds
```

Then open http://localhost:9001/ for the console. `fsc` comes with the
install script below, or `cargo install --git https://github.com/flashscribe/flashscribe fs-cli`.

## Migrate from MinIO

One command copies every bucket: all versions and delete markers, tags,
retention and legal holds, metadata and bucket configuration. Every object
is checksum-verified, and an interrupted run resumes where it stopped.

```bash
fsc migrate http://OLD_KEY:OLD_SECRET@minio:9000 http://NEW_KEY:NEW_SECRET@flashscribe:9000
```

Add `--dry-run` to see what would be copied, and `--bucket NAME` to copy
only some buckets. Saved aliases work too: `fsc migrate old new`. A
migration can run while MinIO stays live; to serve objects not copied yet
from the old server meanwhile, run
`fsc admin cutover set NEW/BUCKET OLD`.

Users, groups, policies and service accounts move in two more steps,
since Flashscribe does not implement MinIO's private admin protocol:

```bash
mc admin cluster iam export minio          # writes minio-iam-info.zip
fsc admin iam import flashscribe minio-iam-info.zip
```

## Install

```bash
curl -fsSL https://raw.githubusercontent.com/flashscribe/flashscribe/master/scripts/install.sh | sh
```

The script downloads the static binary for your OS and CPU, checks its
SHA-256, installs `flashscribe` and `fsc`, and runs `flashscribe up`: it
finds empty drives (asking first), generates credentials and a TLS
certificate, installs a systemd or launchd service and prints the console
URL and an `fsc alias` line. Give drives explicitly with
`flashscribe up '/mnt/disk{1...4}'`.

Other ways:

```bash
docker run -p 9000:9000 -v data:/data \
  -e FLASHSCRIBE_ROOT_USER=admin -e FLASHSCRIBE_ROOT_PASSWORD=change-me-please \
  ghcr.io/flashscribe/flashscribe
```

The same image is on Docker Hub as `flashscribe/flashscribe`.

Docker Compose: a single server, or a four-node cluster on one host
([deploy/compose](deploy/compose/), both tested in CI):

```bash
curl -fsSLO https://raw.githubusercontent.com/flashscribe/flashscribe/master/deploy/compose/docker-compose.yml
FLASHSCRIBE_ROOT_PASSWORD='a long secret' docker compose up -d
```

Debian and Ubuntu, Fedora, RHEL and Rocky (amd64 and arm64): the package installs `flashscribe`
and `fsc`, a systemd unit running as a `flashscribe` user, and `/etc/flashscribe/flashscribe.env`
with a generated root password. Data goes to `/var/lib/flashscribe` unless you change it there.

```bash
curl -fsSLO https://github.com/flashscribe/flashscribe/releases/latest/download/flashscribe-linux-amd64.deb
sudo apt install ./flashscribe-linux-amd64.deb && sudo systemctl enable --now flashscribe
```

```bash
sudo dnf install https://github.com/flashscribe/flashscribe/releases/latest/download/flashscribe-linux-x86_64.rpm
sudo systemctl enable --now flashscribe
```

```bash
cargo install --git https://github.com/flashscribe/flashscribe fs-server fs-cli
```

In GitHub Actions, for tests that need S3
([details](actions/setup/README.md)):

```yaml
- uses: flashscribe/flashscribe/actions/setup@master
  with:
    buckets: uploads, logs
    export-aws-env: true
```

> **No release has been tagged yet.** Until then the install script, the
> `ghcr.io` image, the packages, the Helm chart on `ghcr.io` and the Homebrew
> formula (`packaging/homebrew/`, published with each release) have nothing
> to fetch: build from source with `cargo install` or `docker build .`
> (and `FLASHSCRIBE_IMAGE`/`FLASHSCRIBE_VERSION` for the compose files). Releases come from `.github/workflows/release.yml`
> when a `v*` tag is pushed.

A hand-written systemd unit is in `packaging/systemd/`.

The console is at `/flashscribe/console/` on the S3 port (a browser opening
`/` is redirected there). With `--console-address :9001` (or
`FLASHSCRIBE_CONSOLE_ADDRESS` / `MINIO_CONSOLE_ADDRESS`) it is also served on
its own port, as MinIO's is: `http://localhost:9001/` opens it. `MINIO_*`
variables and MinIO's server flags are accepted (`--quiet`, `--json`,
`--anonymous`; flags with no equivalent are ignored with a warning), so a
MinIO compose file running `server /data --console-address ":9001"` works
with only its image line changed. For a compose file with an `mc` init
container, `scripts/minio-compose-swap.py` makes the whole swap
([recipe](docs/minio-compose.md), tested in CI).

### A cluster (preview)

Nodes form a cluster with join tokens. With `FLASHSCRIBE_CLUSTER_METADATA=on`,
object metadata lives on the cluster's Raft ranges and erasure sets span
the nodes' drives; a node can fail under load with no failed reads.
Distributed mode is a preview until M9 (see the roadmap below).

```bash
flashscribe server --address 10.0.0.1:9000 --advertise http://10.0.0.1:9000 --rack r1 --cluster-init /data
fsc admin cluster token node1                 # a token valid for 24 h
flashscribe server --address 10.0.0.2:9000 --advertise http://10.0.0.2:9000 --rack r2 \
  --join TOKEN --join-peer http://10.0.0.1:9000 /data
fsc admin cluster status node1
```

Without tokens (as on Kubernetes): give every node the same
`FLASHSCRIBE_CLUSTER_SECRET` and `FLASHSCRIBE_CLUSTER_JOIN_PEER`; the node
advertising the join peer's URL creates the cluster.

### Kubernetes

```bash
helm install store oci://ghcr.io/flashscribe/charts/flashscribe --set replicas=4 --set drivesPerNode=4
```

(Each release publishes the chart there, signed like the image; from a
checkout, `deploy/helm/flashscribe` works the same.)

or the operator, which runs `FlashscribeCluster` resources:

```bash
kubectl apply -f deploy/operator/crd.yaml -f deploy/operator/operator.yaml
kubectl apply -f deploy/operator/example.yaml      # four pods, two drives each
kubectl get flashscribeclusters
```

### SFTP and FTP

```bash
flashscribe server --sftp address=:8022 --ftp address=:8021 --ftp passive-port-range=30000-30100 /data
sftp -P 8022 ACCESS_KEY@host          # password: the secret key (or an LDAP password)
```

Buckets are top-level directories. Every operation is an S3 request made
as the logged-in user, so policies, encryption, quotas and events apply.
FTP offers `AUTH TLS` when the server has a certificate.

### Object Lambda

```bash
MINIO_LAMBDA_WEBHOOK_ENABLE_swap=on MINIO_LAMBDA_WEBHOOK_ENDPOINT_swap=http://localhost:5000 flashscribe server /data
curl --aws-sigv4 aws:amz:us-east-1:s3 --user KEY:SECRET \
  "http://localhost:9000/bucket/doc?lambdaArn=arn%3Aminio%3As3-object-lambda%3A%3Aswap%3Awebhook"
```

The webhook gets S3 Object Lambda's event, reads the object from
`getObjectContext.inputS3Url` and answers with the transformed content and
the `x-amz-request-route` and `x-amz-request-token` it was given.

### Moving from MinIO

```bash
fsc alias set old https://minio.example.com:9000 ACCESS SECRET
fsc alias set new https://localhost:9000 admin SECRET --ca /etc/flashscribe/certs/CAs/flashscribe-ca.crt
fsc admin cutover set new/photos old      # optional: serve not-yet-copied objects from MinIO
fsc migrate --parallel 16 old new         # every version, marker, tag, retention; resumable
fsc admin cutover clear new/photos
```

Run the server by hand:

```bash
FLASHSCRIBE_ROOT_USER=admin FLASHSCRIBE_ROOT_PASSWORD=change-me-please \
  flashscribe server '/mnt/disk{1...4}/flashscribe'   # 2 data + 2 parity, on 127.0.0.1:9000
```

SSE-S3 needs a master key: `FLASHSCRIBE_KMS_SECRET_KEY=name:$(openssl rand -base64 32)` (MinIO's `MINIO_KMS_SECRET_KEY` is accepted too). SSE-C (customer-provided keys) is refused unless the server answers over HTTPS, as on AWS and MinIO. Behind a proxy that terminates TLS, set `FLASHSCRIBE_SSE_C_OVER_HTTP=on`.

### Verifying a release

Every release file is signed with [cosign](https://github.com/sigstore/cosign)
keyless signing: next to each file is a Sigstore bundle bound to this
repository's release workflow. SBOMs of the dependencies (SPDX and
CycloneDX) are published with each release and signed the same way.

```bash
f=flashscribe-x86_64-unknown-linux-musl.tar.gz
cosign verify-blob --bundle "$f.sigstore.json" \
  --certificate-identity-regexp '^https://github.com/Flashscribe/flashscribe/.github/workflows/release.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com "$f"
```

The container image is signed by digest and carries SBOM and provenance
attestations:

```bash
cosign verify ghcr.io/flashscribe/flashscribe:latest \
  --certificate-identity-regexp '^https://github.com/Flashscribe/flashscribe/.github/workflows/release.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
docker buildx imagetools inspect ghcr.io/flashscribe/flashscribe:latest --format '{{ json .SBOM }}'
```

### Telemetry: off by default

Flashscribe sends nothing anywhere unless you opt in. `fsc admin telemetry
show ALIAS` prints the exact report, whether or not sending is on:

```json
{"schema": 1, "instance": "c2771b7f525d7a1d4d6a191f3e1fb5d2", "version": "0.1.0",
 "os": "linux", "arch": "x86_64", "nodes": 1, "drives": 4, "capacity": "1-10TiB",
 "features": ["search", "tls"], "migrations": 1}
```

That is all of it: a random id for the deployment, the version, OS and CPU,
node and drive counts, capacity rounded to a range, the names of features in
use, and how many `fsc migrate` runs completed into it. No bucket or object
names, no addresses, no credentials, no user names. To opt in, set
`FLASHSCRIBE_TELEMETRY=on` and `FLASHSCRIBE_TELEMETRY_URL` (the collector);
`FLASHSCRIBE_TELEMETRY_INTERVAL` sets the seconds between reports (one a
day by default). In a cluster only one node reports. `tests/telemetry/run.sh`
checks in CI that nothing is sent by default and that no names leak.

## Trust Charter

Commitments, not marketing. They are why Flashscribe exists.

1. **The core stays Apache-2.0, forever.** Contributions come in under the
   [DCO](CONTRIBUTING.md) (enforced in CI), not a CLA, so the project cannot
   be relicensed.
2. **A feature, once free, never moves behind a paywall.** That covers the
   console, OIDC/LDAP/STS, replication, versioning, object lock, lifecycle,
   KMS, the S3 Vectors API and the MCP server. Paid offerings (support,
   long-term-support builds, compliance packs) are for organisations, and
   the split is published up front: if a solo developer or a startup needs
   it, it is free.
3. **Official binaries, images and the Helm chart ship for every release**,
   signed, with SBOMs.
4. **Security fixes on a public SLA** ([SECURITY.md](SECURITY.md)): for the
   latest release until R1 GA, then for the latest two minor versions.
5. **A move to a neutral foundation** once adoption is meaningful (proposed
   trigger: R1 GA and a second maintaining organisation).

## How it compares

An honest snapshot from each project's public documentation as of
December 2026; corrections are welcome. For measured S3 compatibility, see
the **[nightly scoreboard](https://flashscribe.dev/scoreboard/)**.
It runs Ceph's s3-tests in the same way against all five servers. Each
server's setup is in
[`tests/s3-compat/scoreboard`](tests/s3-compat/scoreboard/run.sh), and the
page lists the tests where Flashscribe is behind.

| | Flashscribe | MinIO (community) | RustFS | SeaweedFS | Garage |
|---|---|---|---|---|---|
| Licence | Apache-2.0 | AGPL-3.0 | Apache-2.0 | Apache-2.0 | AGPL-3.0 |
| Language | Rust | Go | Rust | Go | Rust |
| Data protection | Erasure coding | Erasure coding | Erasure coding | Replication; erasure coding for warm volumes | Replication |
| Full admin console free | Yes | Removed from the community edition in 2025 | Yes | Basic UI | See their docs |
| Official binaries and images | From the first tag (pending) | Source only since late 2025 | Yes | Yes | Yes |
| Migration from MinIO with versions and IAM | `fsc migrate`, `fsc admin iam import`, live cutover | — | See their docs | See their docs | See their docs |
| Published correctness evidence | Deterministic simulation, Jepsen-style tests and s3-tests (96.6%) in CI | Years in production | See their docs | Years in production | See their docs |
| Built-in search, vectors, SQL tables, MCP | Yes, permission-checked per hit | No (AIStor, commercial) | No | No | No |
| **Maturity** | **New: no tagged release, no production users yet; distributed mode is a preview** | Years in production | Young | Years in production | Years in production |

Where Flashscribe is behind is the last row, and only time, users and the
M9 hardening work (an external Jepsen engagement, a long soak, a security
audit) fix that.

## Roadmap

| Stage | What | State |
|---|---|---|
| Storage M0–M8 | Single node, durability, S3 API, IAM, console, migration, distributed metadata and data, pools, replication, tiering, KMS, enterprise identity, operator | Built and tested in CI |
| Intelligence I1–I4 | Metadata tables, search, S3 Vectors, graph, MCP, promptObject, agent memory, LLM graph, GNN reranking | Built and tested in CI |
| **R0 Preview** | First tagged release: signed binaries, images, Helm chart, Homebrew; single node supported, distributed as preview | **Next:** release gate (30-day soak, no open P0/P1 for two weeks) |
| Distribution | Public compatibility scoreboard, reproducible benchmarks, Testcontainers modules, a `setup-flashscribe` Action, integration guides | After R0 |
| M9 → R1 GA | External Jepsen engagement, 30-day multi-node soak, third-party security audit, s3-tests ≥ 95% (met) | Planned |
| R2 | The AI tier out of preview, RDMA | Planned |

The full plan, with exit criteria and what each milestone actually
measured, is [docs/architecture-and-mvp.md](docs/architecture-and-mvp.md).

## What's here

| Path | What |
|---|---|
| `crates/fs-core-io` | The seams: `Disk`, `Clock`, `Entropy` traits plus their OS-backed implementations. Storage code talks to the world only through these. |
| `crates/fs-sim` | Deterministic simulation testing: a seeded RNG and clock, and a fault-injecting disk (power loss, torn sector writes, fsync EIO with Linux "fsyncgate" semantics, bit rot). It also has a seed runner, a crash-recovery workload with a reference model, and the `fs-sim` CLI. |
| `crates/fs-ec` | Erasure coding: Reed-Solomon blocks and the self-verifying shard format. |
| `crates/fs-meta` | Metadata: redb 5 behind a fail-stop backend, checksummed records, replication across drives, and durable Raft storage. |
| `crates/fs-raft` | Raft as a deterministic state machine (pre-vote, check-quorum, ReadIndex, snapshots, learners, joint consensus). |
| `crates/fs-cluster` | Distributed metadata: Raft ranges, splits, the directory, rack-aware placement, locks, join tokens. |
| `crates/fs-store` | The object store over one erasure set: the durability protocol, per-drive health, reconstruction on read, healing, multipart, GC and orphan recovery. |
| `crates/fs-iam` | Identity and access: AWS-style policy evaluation, ACLs, users, groups, service accounts. |
| `crates/fs-index` | Metadata tables: Avro manifests, Parquet rows, Iceberg metadata. |
| `crates/fs-search` | Search: extraction, chunking, BM25, embeddings, the vector index, the graph and the GNN reranker. |
| `crates/fs-operator` | The Kubernetes operator for `FlashscribeCluster` resources. |
| `crates/fs-s3` | S3 front end: SigV4/SigV2, aws-chunked bodies, checksums, authorization, versioning, object lock, SSE, lifecycle, POST uploads, notifications, metrics, cutover read-through, the admin API and the embedded console (`console/`). |
| `crates/fs-client` | A small blocking S3 client (signing, listing, verified uploads), shared by `fsc` and cutover. |
| `crates/fs-cli` | `fsc`, the command-line client: mc's command names (`ls`, `cp`, `mirror`, `admin ...`) plus `migrate`. |
| `crates/fs-server` | The `flashscribe` binary (tokio + hyper): `server`, `up`, TLS, audit and event delivery. |
| `packaging/`, `Dockerfile` | Container images, .deb and .rpm packages (`packaging/linux`), systemd unit, Homebrew formula. `scripts/install.sh` is the installer. |
| `deploy/` | Docker Compose files (one server, a four-node cluster), the Helm chart and the Kubernetes operator's manifests. |
| `tests/s3-compat` | Harness for Ceph's [s3-tests](https://github.com/ceph/s3-tests), pinned to one commit. It reports the pass rate and enforces a gate per milestone. `scoreboard/` runs it against other servers for the public scoreboard. |
| `actions/setup` | The `setup-flashscribe` GitHub Action: a server inside a CI job, with buckets ready. |
| `testcontainers/` | Testcontainers modules for Python, Go, Java and Node: a server in a container for a test, with buckets ready. |
| `tests/migrate` | Migration from a real MinIO (versions, delete markers, tags, metadata, retention, legal holds) and IAM import from a real `mc admin cluster iam export`. |
| `tests/parity` | Behavioural parity harness: the same S3 scenarios run against MinIO (as a black box) and against Flashscribe, and the results are diffed. |
| `docs/` | Plan, clean-room policy, simulation guide, AI and MCP guides, MinIO compose recipe, security model. |

## Developing

```bash
cargo test --workspace                                  # unit + simulation tests
cargo run -p fs-sim --release -- kv --seeds 20000       # run the simulator
cargo run -p fs-sim --release -- kv --seed 1234         # replay one seed exactly
cargo run -p fs-sim --release -- store --seeds 20000    # the object store under faults and drive loss
cargo run -p fs-sim --release -- store --drives 6 --seed 42   # replay one seed on a 6-drive set
cargo run -p fs-sim --release -- raft --seeds 5000      # a Raft group under partitions, clock skew, crashes
cargo run -p fs-sim --release -- cluster --loss rack    # distributed metadata losing a whole rack
tests/s3-compat/run.sh                                  # s3-tests against a local server
tests/parity/run.sh                                     # parity vs MinIO (Docker, or Go to build it)
```

Read [CONTRIBUTING.md](CONTRIBUTING.md) before sending a change. It covers the clean-room rule, DCO sign-off and the review rules for storage-path code.

## License

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
