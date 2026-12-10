# Architecture and MVP plan

*Draft v0.4, 2026-12-03. Product name: **Flashscribe** (also the repo name). §10 tracks what stands between the code and the first public release.*

**Product thesis:** *a better MinIO, built for 2026.* It offers full feature parity with MinIO (community plus AIStor), installs with one command, ships under Apache-2.0, and has an AI data layer built in rather than bolted on.

Three conclusions drive every choice below:

1. **Trust first.** Users stranded by MinIO's community edition want an Apache-2.0, S3-compatible store that won't lose data and has a real console. That is what gets the product adopted.
2. **Consistency is the AI gap.** Vector indexes and permissions drift away from the objects they describe. Nobody sells a store where search results are *guaranteed* to match what is stored and what the caller may read.
3. **The graph comes last and cheap.** Build it first from structure, metadata and similarity, which cost little. Run LLM extraction lazily, only where it is asked for.

---

## 1. Design principles

| # | Principle | Consequence |
|---|---|---|
| P1 | **The object store is the source of truth; every index is derived.** | Any index can be dropped and rebuilt from the objects. Index bugs can't lose data. |
| P2 | **Search never returns what you can't `GET`.** | Every hit is re-checked against live metadata and IAM before it is returned (§4.4). |
| P3 | **Indexes are versioned and expose a watermark.** | Clients can ask "results as of my last write" (read-your-writes for search). |
| P4 | **The data path stays boring.** | AI features run in a separate process tier. A crashed indexer never blocks a PUT. |
| P5 | **Deterministic simulation from day one.** | All I/O, time and randomness sit behind traits, so the cluster can be run inside a simulator (§7). |
| P6 | **Clean-room implementation.** | No MinIO (AGPL) code, and no AI agent is given MinIO source. The spec is AWS S3 docs plus Ceph `s3-tests`. |
| P7 | **Open formats at rest for derived data.** | Tables are Iceberg, vectors are Lance or Parquet. Users can query them with DuckDB, Spark or Trino without us. |

## 2. System overview

```mermaid
flowchart TB
    subgraph Clients
        S3C[S3 SDKs / mc / rclone]
        SQLC[SQL clients / Iceberg engines]
        AG[Agents via MCP]
        UI[Web console]
    end

    subgraph Gateway["Gateway (stateless)"]
        S3API[S3 API + SigV4]
        ADM[Admin API]
        QAPI[Search / Graph API]
        ICE[Iceberg REST catalog]
        MCP[MCP server]
        IAM[IAM policy engine]
    end

    subgraph Core["Storage core"]
        META[(Metadata store<br/>ordered KV, transactional)]
        OUTBOX[(Change log / outbox)]
        DATA[Erasure-coded data plane<br/>Reed-Solomon + bitrot checksums]
    end

    subgraph Intel["Intelligence tier (separate processes)"]
        IDX[Indexer workers]
        ENR[Enrichers: extract text, EXIF,<br/>embeddings - local models]
        GRAPH[Graph builder]
        DF[Query engine - DataFusion]
    end

    subgraph Derived["Derived indexes (stored as objects in system buckets)"]
        MT[Metadata tables - Iceberg]
        FTS[Full-text index - Tantivy]
        VEC[Vector index - Lance/IVF-PQ]
        EDGE[Graph node/edge tables]
    end

    S3C --> S3API
    SQLC --> ICE
    SQLC --> DF
    AG --> MCP
    UI --> ADM
    UI --> QAPI
    S3API --> IAM --> META
    S3API --> DATA
    META -- same txn --> OUTBOX
    OUTBOX --> IDX
    IDX --> ENR
    IDX --> MT & FTS & VEC
    GRAPH --> EDGE
    QAPI --> DF
    MCP --> QAPI
    DF --> MT & FTS & VEC & EDGE
    QAPI -- liveness + authz recheck --> META
```

The key idea is in one arrow: **metadata commit and change-log append happen in the same transaction.** Indexers consume the log. Because indexes are only *candidate generators* and the metadata store has the final say at query time (§4.4), a lagging index can make results less complete, but it can never make them wrong or leak data.

## 3. Storage core

### 3.1 Language and runtime
**Rust**, using `tokio` and `hyper`/`axum`. The reasons are memory safety in the data path, predictable latency (no GC pauses on large PUTs), mature crates for erasure coding (`reed-solomon-simd`), Iceberg (`iceberg-rust`), SQL (`datafusion`), full-text search (`tantivy`), Lance, and simulation (`madsim` / `turmoil`). RustFS shows that a Rust S3 server is feasible. We aim to beat it on proven correctness, not on raw speed.

### 3.2 Data plane
- **Layout:** each node has N drives, and each object is split into K data and M parity shards (default 8+4 on 12 drives, MinIO-style "erasure sets"). Objects at or below 128 KiB are stored inline in metadata to avoid small-file amplification.
- **Shard format:** our own versioned format. Each shard has a header, data blocks of 1 MiB, and a BLAKE3 checksum per block for bitrot detection. Files are written with `O_DIRECT` where supported, then go through an fsync-before-ack discipline that is enforced by the simulator.
- **Write path:** stream → split into blocks → encode → write shards in parallel → fsync on a write quorum (K+1) → commit metadata → ack. Half-finished writes are cleaned up in the background by GC.
- **Read path:** read K shards, check their checksums, and reconstruct from parity if a checksum fails. Each repair is recorded as a heal task.
- **Healing:** a background scanner checks shards against their checksums, and recovery is prioritised by the remaining redundancy margin.
- **Multipart upload:** parts are stored as temporary erasure-coded objects. Complete-upload stitches them together in metadata, so no data is copied.

### 3.3 Metadata store
- **Local engine:** an embedded transactional KV store on every node. We lean towards `redb` (pure Rust, ACID, MVCC); `rocksdb` is the fallback.
- **Distributed:** the keyspace is split into ranges, each replicated with Raft (`openraft`) across the nodes of an erasure set, in a TiKV-style layout. The metadata engine is **embedded** and *not* a separate service: one binary, nothing extra to run, which keeps MinIO's operational simplicity. Unlike MinIO's design, which spreads metadata alongside each object, it gives strongly consistent LIST and transactional index outboxes. A FoundationDB backend can be offered behind the same KV trait for large installations, but it is not the default.
- **Expansion:** server pools as in MinIO. A new pool adds capacity without rebalancing existing data, and new writes are placed in proportion to free space. Decommissioning and rebalancing run as resumable background jobs.
- **Keyspace:** `bucket/key/version → ObjectMeta {size, etag, shards, checksums, user-meta, tags, retention, seq}`, plus `seq → ChangeRecord` for the outbox.
- Every mutation gets a monotonically increasing **commit sequence number**. This drives index watermarks, replication and audit.

### 3.4 MinIO feature parity matrix
The target is **every feature MinIO community edition had at its peak (pre-May 2025), plus AIStor's headline features.** "R" marks a release (see §9.2): R1 = Parity GA, R2 = AIStor+.

| Area | MinIO feature | Ours | Release |
|---|---|---|---|
| **S3 API** | Full object/bucket API, multipart, presigned, SigV4/streaming, CORS, tagging, conditional requests | Same; s3-tests published per release | R1 |
| | S3 Select (CSV/JSON/Parquet) | Same: the S3 Select SQL dialect on our own engine (not DataFusion); Parquet objects up to 256 MiB | R1 |
| **Durability** | Erasure coding, erasure sets, bitrot protection, inline small objects | Same (§3.2) + DST-verified | R1 |
| | Healing (auto + `mc admin heal`) | Background scanner + admin heal API | R1 |
| **Topology** | Single node single drive, single node multi-drive, distributed, server pools, decommission, rebalance | Same, plus `join`-token cluster formation (§6) | R1 |
| **Versioning & WORM** | Versioning, object lock (governance/compliance), retention, legal hold | Same; SEC 17a-4-style compliance mode | R1 |
| **Lifecycle / ILM** | Expiry, noncurrent expiry, transition/tiering to remote S3/Azure/GCS tiers | Same | R1 |
| **Replication** | Bucket replication (one-way, active-active, sync/async, delete-marker), site replication (IAM + buckets + config) | Same, driven by commit sequence numbers (§3.3) | R1 |
| **Encryption** | SSE-S3, SSE-KMS (via KES), SSE-C, auto-encryption, compression | Same; KMS via KES-compatible API, Vault transit, AWS/GCP/Azure KMS | R1 |
| **Identity** | Users, groups, policies, service accounts, STS (AssumeRole, WebIdentity, LDAP, client certs), OpenID Connect, LDAP/AD, policy plugins (OPA) | Same | R1 |
| **Events** | Notifications to webhook, Kafka, NATS, AMQP, MQTT, Redis, Postgres, MySQL, Elasticsearch, NSQ | Same; delivered from the outbox (exactly-once per sequence number, with replay) | R1 |
| **Ops** | Prometheus metrics, audit + logger webhooks, healthchecks, trace, profile, speedtest, quotas, batch jobs (replicate, key rotate, expire) | Same, plus OpenTelemetry traces | R1 |
| **Console** | Full admin console (removed from community edition in 2025) | Full console, Apache-2.0, never feature-stripped | R1 |
| **Kubernetes** | Operator, tenants, Helm | Operator + Helm | R1 |
| **Other protocols** | SFTP/FTP server mode | Same | R1 |
| **Object Lambda** | Transform on GET via webhook | Same, plus built-in transforms (thumbnail, redact PII, extract text) | R1 |
| **AIStor** | Iceberg tables + catalog | Iceberg REST catalog, user tables (§4.3) | R1 |
| | promptObject | `prompt` on any object/prefix, local or external model, permission-checked | R2 |
| | MCP server | MCP server (§4.6) | R1 |
| | AIStor Memory (agent memory) | Agent memory on top of objects + graph (§4.5) | R2 |
| | S3 over RDMA / GPU direct | RDMA data path for GPU clusters | R2 |
| **Beyond MinIO** | — | Permission-correct hybrid search, S3 Vectors API, metadata tables in seconds, structural graph, lineage | R1 |
| | — | Semantic (LLM) graph, GNN reranking, Cypher subset | R2 |

**Compatibility gates:** CI runs Ceph's `s3-tests` (≥ 95% of applicable tests for R1, published per release). It also runs a **parity suite**, which replays MinIO's documented behaviour for each row above against both MinIO (last community release) and Flashscribe and diffs the observable results. MinIO no longer publishes that release's image or binary, so CI compiles its release tag with Go (never reading the source) and caches the binary. All 9 scenarios match. The last difference was creating a bucket the caller already owns: MinIO answers 409 `BucketAlreadyOwnedByYou` in every region, and so does Flashscribe now (it used to follow AWS us-east-1, which answers 200). That costs one s3-test that MinIO fails too (`test_bucket_recreate_not_overriding`); `fsc mb --ignore-existing` accepts an existing bucket, as `mc mb --ignore-existing` does.

**CLI (decided):** Flashscribe ships its **own CLI, `fsc`**, with mc-compatible command names and flags (`fsc alias set`, `fsc ls`, `fsc cp`, `fsc mirror`, `fsc admin user add`, `fsc admin heal`…). Moving a script over means replacing `mc` with `fsc`. We do **not** implement MinIO's admin wire protocol. The real `mc` keeps working against Flashscribe for all S3 (non-admin) commands, because those are plain S3. The `fsc` admin API is our own versioned HTTP+JSON API, and it is documented.

**MinIO migration:** `fsc migrate minio://…` copies data online over the S3 API, preserving versions, tags, retention, legal holds and metadata. It also translates IAM users, groups, policies, service accounts, bucket configuration (lifecycle, replication, notifications, quotas) and tiers from a MinIO admin export. A **live-cutover mode** proxies reads to the old cluster for any object not yet copied, so the switch has no downtime. We do *not* read MinIO's on-disk format: that would mean studying AGPL internals, and an online copy is safer anyway.

## 4. Intelligence tier

### 4.1 Change pipeline
`outbox (seq-ordered) → indexer workers (at-least-once, idempotent by (key, version, seq)) → derived indexes`.

Each index records the highest `seq` it has fully applied, which is its **watermark**. Workers run as separate processes with their own resource limits; with `--intelligence=off` the store is a plain S3 server.

### 4.2 Index levels (opt-in per bucket)
| Level | What runs on write | Cost | Freshness |
|---|---|---|---|
| L0 **System metadata** | Key, size, content type, tags, user metadata, version → Iceberg metadata table | ~free | seconds (S3 Metadata lags about 1 hour) |
| L1 **Content extraction** | Text from PDF/Office/HTML/MD, EXIF, audio/video duration, MIME sniffing | CPU | seconds to minutes |
| L2 **Full-text** | Tantivy BM25 index over L1 text | CPU | seconds |
| L3 **Embeddings** | Chunking + local embedding model (ONNX via `ort`, e.g. a small multilingual text model, CLIP-class for images) or a configured external endpoint | CPU/GPU | minutes |
| L4 **Graph, structural** | Edges from prefix hierarchy, versions, shared tags/metadata, links/references found in content, kNN similarity | cheap | minutes |
| L5 **Graph, semantic (lazy)** | LLM entity/relation extraction, run only on prefixes or queries that ask for it, with a cost budget per bucket | expensive | on demand |

Per-bucket configuration is itself an object (`.flashscribe/index.yaml`), so it is versioned and auditable.

### 4.3 Derived data formats
All derived indexes live in an internal system bucket and are stored with the same erasure coding, so they inherit durability, versioning and backup.
- **Metadata tables:** Iceberg v2, served through the built-in **Iceberg REST catalog**. Users can also create their own Iceberg tables in buckets, which is our equivalent of S3 Tables and AIStor Tables.
- **Vectors:** Lance datasets (IVF-PQ or HNSW). We expose an **S3 Vectors-compatible API** so AWS code can be pointed at us unchanged. In that API the client supplies the vectors (`PutVectors`, `QueryVectors`), so it needs neither extraction nor an embedding model: it depends only on the vector index and the authority check (§4.4, applied to vector keys and their source objects). That is why it can ship first (§10.4), before L1–L3.
- **Full-text:** Tantivy segments.
- **Graph:** a property graph stored as two Iceberg tables, `nodes(id, kind, ref, props)` and `edges(src, dst, kind, weight, seq, provenance)`. Any engine can query them. Traversal runs in-process (see 4.5).

### 4.4 Query path and the permission guarantee
```
query(text | vector | sql | graph, caller, min_seq?)
  1. If min_seq: wait until the relevant index watermark ≥ min_seq (with timeout).
  2. Candidate generation: BM25 + vector ANN (hybrid, RRF fusion), filtered by bucket/prefix
     scopes the caller's policy could allow (cheap pre-filter).
  3. Authority check per candidate, against live metadata:
       - Does the object/version still exist and is it not delete-marked?
       - Does IAM allow s3:GetObject for this caller *now*?
     Drop anything that fails, then over-fetch to fill top-k.
  4. Return hits with (bucket, key, versionId, seq, score, snippet), plus the index watermark.
  5. Write an audit record: caller, query hash, the object versions returned.
```
This is the core differentiator. Deletes and permission revocations take effect in search **immediately**, at the moment they commit, not when the index next catches up. The cost is extra point lookups per query, which the metadata store must serve in microseconds.

### 4.5 Graph and "topology"
- **Node kinds:** `object`, `version`, `prefix`, `bucket`, `entity` (L5), `chunk`.
- **Edge kinds:** `contains`, `version_of`, `references` (URLs/paths/IDs parsed from content), `similar_to` (kNN above a threshold, kept sparse), `shares_tag`, `derived_from` (lineage, which pipelines declare through object metadata), `mentions` (L5).
- **APIs:** `neighbors`, `path`, `subgraph(seed, depth, kinds)`, and "graph-expanded retrieval" (take search hits, expand one or two hops, rerank).
- **Where graph neural networks fit:** *after the MVP*, as a learned reranker and link predictor trained on the edge tables (e.g. suggesting `related` edges or spotting duplicates). They are never on the write path.
- A Cypher subset is a later option. The MVP offers a JSON traversal API plus SQL over the edge tables.

### 4.6 Agent interface (MCP)
The MCP server exposes these tools: `search`, `get_object` (with byte-range/chunk), `list`, `sql`, `graph_neighbors`, `put_object` (behind a policy flag), and `explain_access`. The agent authenticates as an IAM principal, so it can see only what that principal can see. That is P2 extended to agents.

## 5. Security
- SigV4 everywhere. TLS is built in (rustls), with automatic certificate reload.
- The IAM engine follows AWS policy semantics (explicit deny, condition keys). It is shared by the S3, search, SQL, graph and MCP paths, so there is **one policy evaluator** and no second ACL cache.
- SSE-S3 with envelope encryption. In phase 2, SSE-KMS through a KES-compatible or Vault transit API.
- Audit log: an append-only, hash-chained log of admin actions and query results (4.4 step 5), queryable as an Iceberg table.
- Air-gapped mode: no outbound calls, models loaded from local paths, and an offline license file.

## 6. Install and operations: streamlined by design
MinIO's install is simple but manual: you pick drive paths, write the `{1...n}` expansion syntax, set up TLS, run the same command identically on every node and configure systemd yourself. Our goal is **a working cluster in under 5 minutes with no config file.**

**One binary, every channel.** A static binary (Linux/macOS/Windows, amd64/arm64), `curl -fsSL get.flashscribe.dev | sh`, Homebrew, apt/yum repos, Docker/OCI images, Helm chart, Kubernetes operator, Nix and an air-gapped tarball (binary plus models plus checksums). Every release ships on every channel; we never stop shipping binaries.

**Single node:**
```bash
flashscribe up
```
- It finds and checks unused, empty drives, and asks before formatting. You can also give paths explicitly.
- It picks the erasure layout for the drive count and explains the choice ("12 drives → 8+4, tolerates 4 failures, 66% usable").
- It generates root credentials into a 0600 file, starts the console, and installs a systemd unit (or launchd on macOS).
- TLS is automatic: a self-signed CA by default, ACME (Let's Encrypt) when you pass `--domain`, or your own certificate.
- It prints the URL, credentials and a ready-made `fsc alias` line.

**Cluster:**
```bash
flashscribe up --cluster          # on node 1, prints a join token
```
```bash
flashscribe join <token>          # on each other node
```
- The token carries the cluster CA, the address and a one-time secret (in the style of k3s or Tailscale).
- Nodes exchange drive inventories, and the leader proposes the erasure-set layout for operator approval in the CLI or console.
- Adding a pool is `flashscribe join <token> --new-pool`. Decommissioning is `fsc admin decommission <pool>`.
- Mixed node counts are accepted. The planner gives a warning when a layout would weaken fault tolerance, instead of refusing it outright.

**Day 2:**
- **Rolling upgrades.** `fsc admin update` upgrades nodes one at a time, with health gates and automatic rollback. The on-disk and metadata formats are versioned, and we guarantee N-1 compatibility.
- **`fsc doctor`.** Checks drives (SMART), clocks, MTU, open file limits, network throughput between nodes, certificate expiry and erasure margins, and suggests fixes.
- **Console.** Setup wizard, buckets, browser, IAM, replication and tiering, events, healing and drive health, metrics, index status and watermarks, and a search/SQL/graph playground.
- **Observability.** Prometheus metrics compatible with MinIO metric names, so existing dashboards keep working; OpenTelemetry traces (OTLP/HTTP, W3C trace context); and `/health/live`, `/health/ready` and `/health/cluster`.
- **Config.** Defaults need no config file. An optional single TOML file and environment variables, compatible with `MINIO_*` variable names through an alias layer, so existing deployments can switch with minimal changes. Runtime settings change through the admin API and replicate cluster-wide.

**Built for 2026 hardware:** io_uring on Linux, NVMe-aware direct I/O, SIMD erasure coding (AVX-512, NEON), BLAKE3 checksums, 100/400 GbE, optional RDMA (R2), ARM servers as a first-class target, and optional GPU acceleration for embeddings.

## 7. Correctness program (the real moat)
AI speeds up writing code; it does not speed up the evidence that the system doesn't lose data. This is where much of the time saved by AI goes.

1. **Deterministic simulation testing (DST).** Network, disk, clock and RNG all sit behind traits. The simulator injects torn writes, fsync loss, disk-full, bitrot, node crash and restart, partitions and clock skew. Every CI run executes thousands of seeded scenarios with invariant checkers ("an acked PUT is readable"; "no search hit for a deleted or unauthorised object"; "index rebuilt from scratch equals the incremental index"). The model to follow is TigerBeetle/FoundationDB.
2. **Model-based tests.** Every S3 operation sequence is checked against a simple in-memory reference model (`proptest`).
3. **Fuzzing** (`cargo-fuzz`) of the SigV4 parser, XML/JSON parsers, shard decoder and multipart assembly.
4. **Compatibility:** Ceph `s3-tests`, plus SDK smoke tests for boto3, aws-sdk-go, aws-sdk-js, rclone, `mc` and restic.
5. **Real-hardware soak:** a 30-day continuous workload with random drive pulls and power cuts on a 12-drive box before 1.0.
6. **External review:** commission a Jepsen analysis once the distributed mode exists (phase 2), and publish the results whatever they are.
7. **Human review policy:** any change under `core/data`, `core/meta` or `core/ec` needs a human reviewer who did not write the prompt for it. AI-generated code in those paths is treated as untrusted until it passes DST.

## 8. Repository layout (proposed)
```
crates/
  fs-core-io/        # IO/clock/rng traits + real & simulated impls
  fs-ec/             # erasure coding + shard format + checksums
  fs-meta/           # KV trait, redb impl, keyspace, outbox
  fs-data/           # write/read/heal paths
  fs-s3/             # S3 API, SigV4, XML
  fs-iam/            # policy engine
  fs-admin/          # admin API
  fs-index/          # change consumer, L0-L4 indexers
  fs-enrich/         # extractors, embedding runtime
  fs-query/          # DataFusion, hybrid search, authz recheck
  fs-graph/          # node/edge tables, traversal
  fs-iceberg/        # REST catalog
  fs-mcp/            # MCP server
  fs-server/         # binary, config, wiring
  fs-sim/            # deterministic simulator + invariants
console/             # React web console
tests/s3-compat/     # s3-tests harness
docs/
```

---

## 9. MVP and release plan

### 9.1 Release definitions
The goal is **full MinIO parity**. Because parity covers distributed mode, replication, WORM and KMS, it is too big to be the *first* thing users touch. So it is staged as three public releases, each usable on its own:

| Release | Promise | Who switches |
|---|---|---|
| **R0 — Preview** (single node) | "MinIO single-node/multi-drive, but better": full S3 + IAM + versioning + object lock + lifecycle expiry + SSE + events + full console + `flashscribe up` + migration, plus search and metadata tables. | Homelab, CI, edge, small teams: the bulk of stranded community users |
| **R1 — Parity GA** | Every row marked R1 in §3.4: distributed, pools, replication, tiering, KMS, LDAP/OIDC/STS, operator, Jepsen-reviewed. | Production clusters, MinIO enterprise refugees, OEMs |
| **R2 — AIStor+** | promptObject, agent memory, semantic graph, GNN reranking, RDMA. | AI platform teams, sovereign AI |

R0 ships single-node first deliberately. It lets the durability story mature in DST and in the field before distributed consensus multiplies the failure space, and it puts a real product in users' hands within months.

**Amended (v0.4): R0 no longer waits for Track B.** Track A has run ahead of the release plan: M5–M8 are done or in preview, so the code already covers most R1 rows, but nothing has been tagged and Track B has not started. Meanwhile MinIO's community users are choosing a replacement now. So:

- **R0 is cut from Track A alone**, as soon as its gate passes (30-day soak started, no open P0/P1 for 2 weeks) and the drop-in gaps in §10.3 are closed. Single-node is the supported mode; distributed mode ships in the same binary, labelled **preview** until M9.
- **R0 carries no AI claim.** "AI data layer built in" leaves the README and site until one AI feature works end to end (§10.4). The positioning at R0 is migration and trust: "everything MinIO removed, Apache-2.0, migrate in one command".
- **The first AI release is R0.x "AI preview"**, a minor release on top of R0 with the re-ordered Track B first slice (§10.4), not a gate on R0.
- The release gates matter more than the dates: launching publicly before migration and the compose-file swap work cleanly spends the one launch the project gets.

### 9.2 Milestones

**Progress (2026-11-25):**

- **M0 done.**
- **M1 done**, meeting its exit criteria: 20k+ simulation seeds with zero lost acked writes, and a boto3 end-to-end run. s3-tests at 34.5%, with the remainder mostly M2/M3 features. M2 raises it to about 38% (the rest is mostly M3: IAM/ACLs, versioning, encryption, object lock).
- **M2 done**, meeting its exit criteria.
  - **Simulation:** 50,000 seeds with no violation on a 4-drive set, including drive deaths and replacements, power loss during recovery, fsync EIO and racing clients. Plus clean sweeps at 1, 2, 3, 6 and 8 drives, and under bit rot.
  - **Real disks:** a 6-drive set (3+3) had three drives wiped (one of them a metadata drive). Every object verified, healing rebuilt all shards, and the set then survived a second, different triple-drive loss.
  - **Deviations:**
    - Metadata is replicated (three redb replicas: majority writes, Raft-style terms) rather than mirrored.
    - io_uring is deferred; I/O is blocking syscalls run under `tokio::task::block_in_place`, so they do not stall the runtime's other tasks.
      - **Decision (after M5):** no io_uring until a benchmark shows it pays. Today's I/O is large sequential shard reads and writes plus fsync-bound metadata commits (already batched by group commit); io_uring mainly helps many small concurrent operations, not fsync waits. It also needs `unsafe` (buffers must outlive kernel submissions), is Linux-only, and would add a second I/O path to test.
      - **Revisit in M6**, when cross-node erasure coding adds network and disk fan-out: benchmark with `warp` (throughput and p99, mixed object sizes, NVMe) against the blocking path.
      - **Measured (M6, `scripts/bench/io-uring.sh`, 4-core VM, virtio disk):** fio on Flashscribe's patterns: concurrent sequential shard writes ended by fsync 837 MiB/s blocking vs 904 MiB/s io_uring (+8%); 16 KiB writes each fsynced (metadata commits) 7,256 vs 6,990 IOPS (no gain); 4 KiB random reads at queue depth 32 64k vs 193k IOPS (not a Flashscribe pattern: shard reads are large and sequential). Flashscribe on the same disk: 4 MiB PUT 229 MiB/s (≈460 MiB/s written with 2+2) at 69% CPU, 14% I/O wait; 4 MiB GET 636 MiB/s at 92% CPU, 1% I/O wait; 16 KiB PUT 631/s at 50% CPU, 30% I/O wait (fsync-bound, where io_uring does not help).
      - **Outcome: not adopted.** Reads are CPU-bound, small writes are fsync-bound, large writes run at about half of what blocking I/O already gives with the CPU busy; the best case for io_uring is about +8% on raw shard writes. CPU work (hashing, erasure coding, copies) comes first. The script stays, to re-measure on NVMe servers with many drives.
      - **If it wins clearly** (roughly ≥ 20% throughput or a markedly lower p99): add it as one small crate, `fs-uring`, built on the `io-uring` crate. It is the only crate allowed `unsafe` (documented invariants, tested under Miri), behind a cargo feature and the existing `Disk` trait; the simulator keeps testing the blocking path, and the rest of the workspace keeps `unsafe_code = "forbid"`.
      - **Correction (M4):** the hook that does this was written in M2 but never installed by the server, so until M4 disk I/O ran directly on runtime workers. M4 installs it at startup.
  - **Limitations fixed after M2:**
    - **Startup integrity check:** metadata replicas are verified in parallel (one thread per replica). The cost is now one replica's size rather than the sum of all of them.
    - **Runtime metadata bit rot:** a deep heal (daily, and on demand) scrubs every in-sync replica. Each replica is reopened with a full page check and compared with the leader. A replica that fails is rebuilt.
      - This narrows the window but does not close it: rot that lands between scrubs is caught at the next scrub or restart, not at read time.
    - **Part checksums:** flexible checksums (CRC32/CRC32C/CRC64NVME/SHA1/SHA256) are stored per part and verified on CompleteMultipartUpload.
      - Composite and FULL_OBJECT object checksums are computed (CRC combine for FULL_OBJECT).
      - They are returned on GET/HEAD, per part with `partNumber`, and by GetObjectAttributes.
- **M3 done** for its s3-tests criterion: **96.7%** of applicable s3-tests (620 of 641) on a full run. CI gates at 90%.
  - **Versioning:** enabled and suspended buckets, null versions, delete markers, version removal, ListObjectVersions.
    - Metadata keeps the current version in the `objects` table, so plain listings are unchanged. Every other version and delete marker sits in a `versions` table, newest first.
    - Version ids derive from the commit sequence inside the transaction, so replicas agree.
    - The simulator rotates buckets through unversioned, enabled and suspended states. It checks every acknowledged version and marker after each crash.
  - **Object lock:** bucket configuration and default retention, retention (governance with bypass, compliance), legal hold. Deletion is refused inside the metadata transaction.
  - **IAM** (`fs-iam`):
    - AWS-style policy evaluation: explicit deny, NotAction/NotResource/NotPrincipal, conditions with ForAnyValue/ForAllValues/IfExists, and policy variables.
    - Users, groups, named and built-in policies, and service accounts with restricting policies and expiry. All stored in replicated metadata.
    - Bucket policies, ACLs (canned and grants), bucket and object owners, ownership controls, public access block, and anonymous access.
    - Admin API (`/flashscribe/admin/v1/`, SigV4-signed JSON) and the first `fsc` commands (`alias`, `admin user|svcacct|policy|group|info|heal`). The s3-tests harness provisions its users with `fsc`.
  - **SSE:** SSE-S3 and SSE-C (and SSE-KMS key ids, served by the internal key hierarchy). Each version has a random data key, content is AES-256-CTR, and the key is sealed with AES-GCM under a KEK bound to the object name. Bucket default encryption is supported.
  - **Other:** tagging, CORS (preflight and response headers), lifecycle (validated configs, `x-amz-expiration`, an hourly expiration pass), stored bucket configurations, browser POST uploads, conditional writes (all If-Match/If-None-Match forms).
  - **S3 Select** (added after M5, `crates/fs-s3/src/select/`): `SelectObjectContent` over the object's plaintext (so SSE and compressed objects work), streamed as the binary event stream (`Records`, `Progress`, `Stats`, `End`, error messages; both CRCs).
    - Input: CSV (header NONE/USE/IGNORE, custom field/record delimiters, quote and escape characters, comment lines) and JSON (DOCUMENT and LINES), uncompressed or GZIP. `ScanRange` for CSV and JSON LINES. Output: CSV (QuoteFields ALWAYS/ASNEEDED) or JSON.
    - SQL: the S3 Select dialect — projections with aliases, `FROM S3Object[*].path[*] alias`, WHERE, LIMIT, arithmetic, `||`, comparisons, AND/OR/NOT, IS [NOT] NULL/MISSING, [NOT] LIKE … ESCAPE, [NOT] IN, [NOT] BETWEEN, CASE (simple and searched), CAST, COALESCE, NULLIF, LOWER/UPPER, CHAR_LENGTH, SUBSTRING (both forms), TRIM, COUNT/SUM/AVG/MIN/MAX, and the date functions UTCNOW, TO_TIMESTAMP, TO_STRING, EXTRACT, DATE_ADD, DATE_DIFF. CSV fields are text; numeric text compares and computes as numbers.
    - Lenient where RGW is: `int()`/`float()` shorthand casts, SELECT-list aliases usable in later items and WHERE, double-quoted text that names no column reads as a string.
    - **Parquet input (after M9's parity work):** every Parquet type (integers, text, DECIMAL, DATE, TIMESTAMP, booleans, floats, lists, structs, maps, nulls) and every common codec (Snappy, gzip, ZSTD, LZ4, Brotli, none). Records are objects of their columns, so paths, WHERE, aggregates and LIMIT work as for JSON. The file's footer is at its end, so the object is collected first (up to 256 MiB, else `ObjectTooLarge`); GZIP/BZIP2 around Parquet and ScanRange with Parquet are refused, as AWS refuses them. Tests: fixtures from pyarrow (`crates/fs-s3/src/select/testdata/gen_parquet.py`) for every type and codec; 200,000 rows in 10 row groups through a server match pyarrow's counts and sums.
    - Not done: BZIP2 input, GROUP BY (not in the S3 dialect either). Ceph's `test_s3select.py`: 28 of 34 pass; the 6 failures expect RGW-specific behaviour (`FROM stdin`, RGW's error texts, bare values instead of JSON objects for JSON output, `null` printed for empty CSV fields).
  - **Compression** (after M5, `crates/fs-s3/src/handler/compress.rs`): LZ4 in independent 1 MiB blocks; the block index, plaintext size and plaintext MD5 (the ETag) are kept in the version's system metadata, so a ranged GET decompresses only the blocks it touches. Compress, then encrypt (only with `allow_encryption`, as in MinIO). MinIO's settings and defaults (`MINIO_COMPRESSION_ENABLE`, `_EXTENSIONS`, `_MIME_TYPES`, `_ALLOW_ENCRYPTION`). PUT, POST and copies are compressed; multipart uploads are stored as sent. Sizes everywhere (HEAD, listings, usage, events) are plaintext sizes.
  - **Quotas** (after M5): hard bucket quotas (`fsc quota set ALIAS/BUCKET --size 1GiB`, also the `admin bucket quota` form), checked on PUT, copy, multipart parts and POST against the last usage scan plus bytes written since, like MinIO's scanner-based quotas; refusals are `XMinioAdminBucketQuotaExceeded`.
  - **Workloads** (after M5): `tests/workloads/run.sh` (CI job) runs rclone (copy, MD5 and full-content check, multipart, ranged reads, sync with deletes, server-side move, purge) and restic (backups, `check --read-data`, restore + diff, `forget --prune`), plain and with compression on for every object. No Veeam-style run.
  - **Not done in M3** (moved, or still open):
    - External KMS: done in M8.
    - Lifecycle transitions (tiering): done in M7.
  - **Known gaps in s3-tests** (full run after M5: see `tests/s3-compat/results` in CI):
    - Eleven auth/header tests (`*_bad_authorization_*`, `*_bad_date_none_aws2`, `*_bad_contentlength_none`) cannot fail on any server: botocore signs after the test's hook, replacing `Authorization` and re-adding `Content-Length` and the date, so the server receives a valid request. Checked by capturing what botocore sends.
    - `test_object_set_get_unicode_metadata` wants non-ASCII metadata returned as Latin-1 bytes; we return the UTF-8 bytes sent, as MinIO does, since Go and Java clients read header bytes as UTF-8.
    - `test_bucket_policy_put_obj_request_obj_tag` registers its tag header on another client than the one it sends with.
    - RGW-specific tenant semantics, torrent (501, as MinIO), one RGW-only IfExists policy case, and a key with a C1 control character that RGW refuses to parse.
  - **Fixed after M5 from the full run:** ListObjects V1 now returns the top-level `Prefix` unencoded (clients decode only keys, markers and the delimiter); a part number listed twice in a row in CompleteMultipartUpload means its last upload; a test-only `FLASHSCRIBE_LIFECYCLE_DEBUG_DAY_SECS` shortens a lifecycle day like RGW's `rgw_lc_debug_interval`.
  - **Security notes:**
    - IAM secrets are stored in the replicated metadata in plaintext, on the server's own drives.
    - The SSE-S3 master key comes from the environment. Without it, SSE-S3 is refused rather than silently unencrypted.
- **M4 implemented; exit criteria partly met** (evidence below, gaps stated).
  - **Install:** `flashscribe up` finds empty drives (with confirmation), writes credentials to a 0600 env file, generates a local CA and server certificate, and installs a systemd unit (system or user) or launchd agent, falling back to the foreground. `scripts/install.sh` fetches a static release binary, checks its SHA-256 and runs `up`.
    - **Packaging:** a release workflow builds static musl binaries for Linux (x86_64, aarch64) and macOS binaries, publishes SHA-256 files, a filled-in Homebrew formula and a multi-arch image on ghcr.io. Also a source `Dockerfile` and a systemd unit for manual installs.
  - **TLS:** rustls, MinIO's certs layout (`public.crt`, `private.key`, `CAs/`), reloaded on change.
    - **ACME (after M5):** `--acme-domain NAME` obtains a certificate over ACME (RFC 8555, HTTP-01 on `--acme-http`, default `:80`; Let's Encrypt unless `--acme-directory`), writes it to the certs directory and renews it when under 30 days remain. A temporary self-signed certificate serves until the first one arrives. Tested against an in-process fake CA that verifies every JWS and fetches the challenge; not yet run against Let's Encrypt staging from this environment.
  - **Console:** a dependency-free single-page app embedded in the binary at `/flashscribe/console/`: overview (drives, health, usage, heal), buckets, an object browser (upload, download, share links, versions, folders), bucket settings (versioning, encryption, anonymous access, object lock, policy, lifecycle, notifications), identity (users, groups, policies, service accounts) and monitoring. The browser signs requests itself (SigV4); credentials stay in the tab's session storage.
  - **`fsc`:** mc's command names (`ls`, `mb`, `rb`, `cp`, `mv`, `cat`, `pipe`, `rm`, `stat`, `du`, `mirror`, `share`, `tag`, `version`, `anonymous`, `retention`, `legalhold`, `encrypt`, `ilm`, `event`, `watch`, `ping`, `admin ...`) and `--json` output.
  - **Migration:** `fsc migrate` copies buckets with their versioning, object-lock and other configurations, every version oldest first (with metadata, tags, retention, legal hold), replays delete markers in order, and keeps a resumable state file. `--parallel N` workers take whole keys, so each key's versions stay ordered. With `--iam`, IAM records move between Flashscribe servers.
    - **Verification:** every write carries `Content-MD5`. Each copy is also checked end to end against the source ETag: plain ETags by content MD5, multipart ETags by recomputing the MD5 of part MD5s from the source's part size (`HEAD ?partNumber=1`). Only encrypted sources (whose ETag is not a content hash) fall back to the per-request check.
    - **Live cutover:** `fsc admin cutover set` makes a bucket read through to the old server for objects not yet copied (GET, HEAD and ranges), optionally copying them in on first read. ListObjects (V1, V2) merges the old server's listing with the local one, the local copy winning (after M5). Deleting an object not yet copied does not reach the old server.
    - **MinIO IAM (after M5):** `fsc admin iam import ALIAS FILE.zip` reads `mc admin cluster iam export` archives: policies, users with their mapped policies and status, groups, and service accounts (session policy, name, description, expiry) are recreated through the admin API; STS/LDAP mappings are reported as skipped. Tested with an archive written by `mc admin cluster iam export` from a real MinIO (`tests/migrate/minio.sh`, below): 9 records applied, none failed; afterwards a user with a custom policy, a group member with `readwrite`, a disabled user and a service account each have exactly their MinIO permissions on Flashscribe.
  - **Events:** bucket notification configurations with MinIO ARNs; records in the AWS event format go through a replicated outbox and are delivered in order per target, at least once, with per-target backoff (a failing target does not hold up the others). Targets, configured with MinIO's `MINIO_NOTIFY_*` variables: webhook, Kafka (Produce v3 with RecordBatch v2, `acks=all`, SASL/PLAIN and SCRAM-SHA-256/512), AMQP 0-9-1 (publisher confirms), NATS, NSQ, MQTT 3.1.1 (QoS 0/1), Redis, PostgreSQL (MD5, SCRAM-SHA-256), MySQL/MariaDB (native password, caching_sha2 fast path and full authentication, over TLS or with the server's RSA key) and Elasticsearch, with MinIO's namespace and access formats. The protocol clients are our own. Every broker and database target speaks TLS (rustls; MinIO's field names where MinIO has them, plus a CA file, skip-verify and client certificates): from the first byte for Kafka, AMQP (`amqps://`), MQTT (`ssl://`) and Redis (`rediss://`), and by in-protocol upgrade for PostgreSQL (`sslmode`, SSLRequest), MySQL (`tls=` in the DSN, SSL request), NATS (after `INFO`) and NSQ (`IDENTIFY` with `tls_v1`). `tests/notify/run.sh` checks each against a real broker when one is installed, in plain TCP and with `NOTIFY_TLS=1` behind TLS (brokers refusing plain text where they can, Kafka with SASL_SSL and SCRAM-SHA-512); all but Elasticsearch are verified this way, and MySQL 8's RSA path only against a fake server (MariaDB has no `caching_sha2_password`); `ListenBucketNotification` (`fsc watch`) streams them.
  - **Observability:** Prometheus at `/minio/v2/metrics/cluster` (MinIO v2 metric names, bearer token from `fsc admin prometheus generate`), health endpoints, and an audit webhook in MinIO's audit JSON shape.
  - **Exit criterion 1 (fresh machine to console in under 5 minutes):** measured on a fresh container with no Flashscribe state: the install script (from a locally served release), `flashscribe up` with TLS, and the console answering took **0.4 s**, plus the download of the 5.5 MB archive. A console login was then checked in a browser. On a real cloud VM through systemd (after M6): `tests/install/fresh-vm.sh`, a CI job on a fresh GitHub-hosted VM (2 CPUs, 8 GB, Ubuntu 24.04) with the static release archive served as a local mirror: install script plus `flashscribe up` as root (4 drives, a local CA and certificate, an enabled systemd unit) to the console answering over HTTPS in **2.1 s**; then a bucket and an object through S3 with the generated credentials, and the object still there after `systemctl restart`. Download time is extra (the archive is about 5.5 MB).
  - **Exit criterion 2 (1 TB / 10M-object MinIO bucket):** met against a real MinIO and a real `mc` IAM export at small size; **not run at full size yet.**
    - Measured: a versioned 4-drive source with 22,007 versions, 1,000 delete markers, tags, metadata and multipart objects (199 MiB) migrated to a 4-drive target in 57 s with `--parallel 16`, about 400 versions/s; serial was about 20 versions/s. Every version was checked end to end (22,004 by MD5, 3 by multipart MD5), and an independent comparison of both version listings matched except one expected ETag shape (a 1-part multipart upload stored as a plain PUT).
    - At that rate 10M versions took about 7 hours on one node; the bottleneck was the target's per-object commit (two fsyncs on each of three replicas, one replica after another).
    - **Group commit (after M4):** concurrent metadata mutations now share one transaction per replica, committed durably once, with the replicas committing in parallel. Metadata writes went from ~660/s (any concurrency) to ~2,800/s with 16 writers and ~4,800/s with 64. The same 20,000-version migration now runs at ~1,220 versions/s with `--parallel 64` (about 2.3 hours for 10M), on a 4-core machine that also runs both servers; `fsc migrate` defaults to 32 workers. A mutation that fails logically inside a batch discards the batch (redb cannot roll back part of a transaction); the others run again and the failing one runs alone, so results are unchanged. A threaded crash test checks that acknowledged writes survive power loss and racing conditional writes have one winner.
    - **Against MinIO itself (after M6):** `tests/migrate/minio.sh`, a CI job that builds MinIO (the parity reference's release) and `mc` from their release tags: a bucket with small, 200 KB and multipart (70 MiB) objects, a versioned bucket (several versions per key, delete markers, a version above a delete marker, tags, metadata) and an object-lock bucket (governance retention, legal hold), written to MinIO through plain S3, migrate to Flashscribe with every version checked end to end (35 by MD5, 1 by multipart MD5). Every bucket's version listing then matches MinIO's in order, the latest contents are byte-identical, and metadata, content types, tags, retention and legal holds match. The first run found that `fsc` sent no `Content-MD5` on configuration calls (legal hold, retention), which MinIO requires; it does now.
    - Still not met: the full size (1 TB / 10M objects). At the measured ~1,220 versions/s that is about 2.3 hours on one 4-core node, longer than a CI job should run.
  - **Event targets and private CAs:** every target trusts the public roots plus the CA certificates in the server's `certs/CAs/` (MinIO's convention, where `flashscribe up` also puts its own CA). Webhook and Elasticsearch targets also take `CLIENT_CERT` and `CLIENT_KEY` (mutual TLS, as MinIO's webhooks), and a per-target `CA` file (a Flashscribe extension).
  - **Not done in M4:** preserving source `Last-Modified` dates (not possible over the S3 API).
- **M5: the distributed metadata layer is built, its exit criterion is met in simulation, and it runs in the server (cluster mode).**
  - **Raft (`fs-raft`):** a deterministic state machine with no I/O.
    - Elections: pre-vote, check-quorum, leader leases on votes.
    - Replication: log replication with conflict hints, snapshots and compaction.
    - Reads: ReadIndex.
    - Membership: learners, single-server changes, and **joint consensus** for several voters at once.
    - Storage: in redb (`fs_meta::raft_store`), created atomically.
  - **Ranges (`fs-cluster`):**
    - **Layout:** the key space is split into Raft ranges, and a node hosts many replicas. A split is a command in the parent's log. Key bounds are checked at apply time, so routing is only a hint.
    - **Directory:** range 0 holds range reports, placement targets, the node table and the join secret. It is replicated to every node (voters across racks, the rest learners).
    - **Placement:** a rack-aware planner.
      - It keeps voter counts odd, with at most `n - quorum` voters per rack.
      - Recently dead voters are kept rather than piling voters into other racks.
      - Nodes are "gone for good" only after 5 minutes.
    - **Moves:** leaders move replicas toward targets (add a learner, wait for catch-up, then one membership change).
    - **Replica ids:** each replica id carries an incarnation, and destroyed ids are tombstoned.
    - **Locks:** lease locks with fencing tokens.
    - **Joining:** join tokens signed with HMAC-SHA256.
  - **Strongly consistent LIST:** a LIST walks the ranges in key order with a ReadIndex read on each. Every write acknowledged before the LIST started is visible. A LIST is linearizable per key, but it is not an atomic snapshot across ranges (S3 does not promise one either).
  - **Exit criterion, "DST with partitions and clock skew: linearizable metadata; 1-node-loss and 1-rack-loss scenarios pass": met in simulation.**
    - **Raft workload:**
      - 5,000+ seeds each on 3- and 5-voter groups, plus 6,000 on faulty disks.
      - Faults: partitions (including one-way and bridge), loss, duplication and long delays, clock drift from 0.5× to 2×, pauses, crashes, compaction, and membership changes including joint ones.
      - No violation of election safety, state-machine safety or linearizability, and liveness holds after healing.
    - **Cluster workload:**
      - 1,000 seeds with random loss in two seed windows, 500 seeds losing a whole rack for good, and 500 losing one node for good.
      - All pass. Checks: per-range safety, linearizability including LIST, lock exclusivity, every client served after healing, and every range fully re-replicated across the surviving racks.
    - **Canaries:** six injected bugs (four Raft, two cluster) are caught (see `docs/simulation.md`).
    - **Bugs found and fixed:** the simulator found thirteen real bugs on the way, listed in `docs/simulation.md`. Several would have broken safety: committed entries overwritten, a replica that lost its log counted as a voter, and two ranges with one id.
  - **After M5:**
    - **Cluster mode in the server.** Nodes run `fs-cluster` on redb files (`RedbEngine`), talk over HTTP on the S3 port with envelopes authenticated by HMAC-SHA256 under a transport key, and form clusters with `--cluster-init` and `--join TOKEN` (`fsc admin cluster token|status|kv`). `tests/cluster/run.sh` (in CI) runs five processes over three racks: writes through every node with range splits, a restart of every node, and the loss of a node, with every acknowledged write readable at the end; forged tokens and unsigned messages are refused. The cluster simulation also runs on faulty disks (`fs-sim cluster --disk`). The restart test found a real bug: session ids repeated across restarts, so new writes were taken as duplicates and skipped; session ids are now random per request.
    - **Fixed (after M6):** under fsync EIO, redb occasionally refused to reopen a store ("primary is corrupted despite 2-phase commit"), about one node in 1,000 Raft simulation seeds. Creating a store built it under a temporary name, committed, closed and reopened it in the same process. Closing can write and sync, and redb ignores errors there. After a failed fsync the reopened file showed cached pages that never became durable, and later commits built on them until the next power loss. Creation now checks the backend's failure flag after closing and fails like any storage error instead of reopening. Confirmed on the code of the time, where the simulator reproduced it: 5 nodes lost in 4,000 seeds before the fix, none after. Later the cluster's shared file wrote only empty tables at creation, which hid the case; `a_failed_fsync_while_creating_never_corrupts_the_store` fails every fsync of creation in turn. (The same pattern, reopening after a failed close, was in metadata scrub; also fixed.)
    - **Load-based rebalancing (after M5):** once a range has reached its target, the directory leader moves user-range voters from the most to the least loaded live nodes (up to four ranges changing at once, repairs first), keeping each range's rack spread; a move under way is kept. The simulator checks that voters end up balanced within each rack (without rebalancing, 59 of 60 seeds fail that check).
    - **Range merges (M6):** the directory leader asks for two adjacent ranges holding at most `merge_keys` keys together (default 16, a quarter of `split_keys`) to merge, one merge at a time. The right range's leader **freezes** it (a command in its log: from then on it refuses every read and write of its keys, so its state is final; never undone), then ships that final state to the left range, whose log **absorbs** it: keys, locks with their fencing tokens, the lease clock (never backwards) and client sessions (per client the latest op wins, so a write that ran in the right range is not repeated). An absorb applies only if the left range ends where the right one starts, is not frozen itself, and never absorbed that range before (the set of absorbed ids moves with splits), so a stale or duplicate absorb is a no-op even after a split recreates the boundary. Once the absorbing range reports its new bounds, the directory drops the absorbed range for good (a late report cannot bring it back; its replicas are destroyed and messages for it never recreate one). Commands that missed a range are no longer recorded in its sessions, so their retries run in the range that holds the key by then.
      - **Evidence:** the cluster simulation now deletes keys so ranges shrink and merge: 4,079 merges in 1,778 of 2,000 random-loss seeds, plus node-loss, rack-loss and faulty-disk sweeps, all passing the existing checks (per-range safety, linearizability with LIST, locks, liveness, layout) and new ones (no merge left waiting, no replica of an absorbed or frozen range left). A canary (`merge-skip-freeze`) that ships a range's state without freezing it is caught as lost acknowledged writes. The rack-loss sweep also found a Raft liveness bug (a leader removed by a not-yet-committed configuration could leave its range without a leader for good), fixed in `fs-raft` (see docs/simulation.md).
      - Mixed versions: merges add commands and a snapshot format (version 2; version 1 still decodes). A node of an older version cannot apply them, so every node must run a version with merges before one starts.
- **M6 in progress: distributed data, pools and day-2 operations work end to end (preview, `FLASHSCRIBE_CLUSTER_METADATA=on`); the exit criteria pass with `fsc bench` standing in for warp.**
  - **Object metadata on Raft ranges.** The object store reaches metadata through a `MetaBackend` trait. `KvMeta` implements it on any ordered, linearizable key-value store with compare-and-swap; the server gives it the cluster's ranges.
    - One key per object holds every version (as MinIO keeps every version in one metadata file), so every change to an object is one compare-and-swap; buckets carry a random id in their object keys, so a recreated bucket starts empty.
    - The version logic (`fs_meta::versions`) is checked against the single-node `MetaStore` by a differential test (random puts with conditions, deletes, versioning changes, updates, listings), and `KvMeta` as a whole likewise (adding buckets, multipart, IAM, events, GC), plus a threaded test where racing writers lose no acknowledged version.
    - The full s3-tests suite on a one-node cluster with metadata on the ranges scores as with local metadata (652/675, the same 23 failures); a CI job keeps it so.
  - **Cross-node erasure coding.** Other nodes' drives are reached through an authenticated storage RPC that implements the `Disk` seam, so the existing store runs over one erasure set spanning every node. The drive layout is created once (compare-and-swap) when the expected number of nodes have registered, interleaving nodes across shard slots.
    - Several writers share the drives: the orphan scan is skipped (only the GC queue runs), offline drives are re-probed every 2 s and wake healing, and healing, GC, lifecycle, usage scans and event delivery run only on the node holding a coordinator lease. IAM is reloaded every 2 s.
    - The server listens before it opens the store (S3 answers 503 meanwhile), so nodes restarting together reach each other; the first node writes a `join-token` file, so joining needs no S3 call.
  - **Evidence:** `tests/distributed/run.sh` (CI) runs 4 processes with 2 drives each (one 4+4 set). Objects of every shape written through every node read back byte-for-byte through every node. A node killed under continuous reads: 0 failed reads, writes go on. It comes back and healing rebuilds its shards (asserted). With a different node killed, all 60 acknowledged objects read back. A user created through one node works through another.
  - **Pools and erasure sets.** Drives form pools, each split into erasure sets of 4 to 16 drives (MinIO's rule, with every node's drives spread evenly over the sets). One node: each `{...}` argument is a pool. Cluster: `fsc admin cluster pool add` appends the waiting nodes as a pool. A new object goes to an active pool weighted by free space, then to a set by its name's hash; every record keeps its own placement and geometry, so pools only ever append.
    - **Decommission** (`fsc admin decommission start|status|cancel`): the pool takes no new objects and the coordinator moves its versions part by part (same parts, ETags, checksums; CRCs verified), swapping a record's placement only if the version did not change meanwhile; the pool becomes retired when empty. **Rebalance** (`fsc admin rebalance start|stop|status`) moves versions from the fullest pool to the emptiest until they are within 5% free; each pass moves at most what brings the two to the same free fraction (an earlier version moved everything across and back again). Progress is kept in the metadata.
    - **Evidence:** `tests/pools/run.sh` (one node, 2 pools: decommission under continuous reads with 0 failed reads, identical objects, an empty retired pool, state across a restart) and `tests/distributed/pools.sh` (a 4-node cluster grows by 2 nodes as pool 1 while running, then decommissions pool 0; all 60 objects read back through three nodes), both in CI; unit tests for placement, drain, rebalance and set planning. `tests/pools/rebalance.sh` (in CI) gives each drive a test capacity (`FLASHSCRIBE_TEST_DRIVE_BYTES`, since all pools share one filesystem on one machine), fills pool 0, adds pool 1 and rebalances under continuous reads: free fractions 0.62 / 1.00 become 0.81 / 0.81, 0 failed reads, all objects identical, also after a restart.
  - **Rolling upgrades.** `fsc admin update ALIAS` upgrades one node at a time: every node healthy first; the node downloads the new binary (raw or a release archive), checks its SHA-256, runs it once as a self-test, installs it keeping `<exe>.old` and re-executes itself; `fsc` waits for the node to serve the new build (the SHA-256 of the executable, in `admin info`) and stops at the first that does not. A new binary that fails at startup restores the old one and runs it; `fsc admin update rollback` goes back everywhere. Formats are versioned; a feature that older nodes cannot apply (range merges) waits until every node supports it.
  - **Two nodes down at once.** Metadata ranges get 5 voters once the cluster has 5 nodes (`FLASHSCRIBE_CLUSTER_REPLICAS`, default 5, capped at the node count and kept odd). `tests/distributed/two-down.sh` (CI): 6 nodes with 3 drives each (three 3+3 sets, one drive per node), two nodes killed at once under `fsc bench` load: 0 failed requests, writes included, for 40 s with both down. Objects written meanwhile read back through a returned node, and healing rebuilds their shards (36 in 0.3 s). The simulator's `--loss two` loses two nodes at once: 200 seeds pass with 5 voters, while 46% fail with 3.
    - With 2 drives per node (one 8+4 set over 6 nodes), two nodes down leave exactly k shards: reads work, writes are refused, because the write quorum is k + 1 for a margin after acknowledgement. The set geometry decides how many node losses writes survive.
  - **Drive identities.** Every drive carries `.flashscribe-drive.json`, as MinIO's drives carry `format.json`. It records the deployment, the drive's slot, the pool table, and which slots hold the metadata.
    - Drives go to their recorded slots whatever the argument order. A slot nobody gives is an absent drive: fine for a retired pool, a warning for one in use.
    - Unidentified drives in a pool's argument replace its missing ones. A new argument is a new pool. Another deployment's drive, duplicate slots, or one argument mixing pools are refused.
    - One node: pool 0 holds the metadata replicas. Once it is retired, the next start copies each replica to its own drive of the first active pool, before anything opens them. After that, pool 0's drives can leave the command line.
    - `tests/pools/run.sh` ends this way: without pool 0's drives and with pool 1's reordered, every object reads back and a new write works. Cluster nodes must keep their drives (they are reordered by identity, but adding or omitting one is refused).
  - **Adding a pool to a running cluster.** After `fsc admin cluster pool add`, each running node notices the grown layout within 5 s and adds the new pools to its store live: the store's drives and erasure sets are one snapshot, replaced whole, and pools are only appended, so every drive keeps its index and requests under way finish on the drives they started with. No node restarts. `tests/distributed/pools.sh` checks it: all four nodes add the pool with the same process IDs while writes go on through whichever node answers (0 failed). (An earlier version restarted each node into the new layout, one at a time.)
  - **Storage RPC.**
    - Remote calls run on the runtime's blocking pool and are awaited.
    - The store issues each step for all of a part's shards at once: creating files, each block's writes, headers and syncs, opening, and reads in rounds of the first k available.
    - Opening a remote file also returns its length and first 4 KiB, so checking a shard costs one round trip instead of three; older nodes answer as before.
    - Changes to a remote file go out in batches: its create, writes and truncates wait on the caller's side and are sent in one request with the next sync (or once 1 MiB waits, or before a read), and that request also syncs the directory when it created the file. `sync_dir` is then skipped unless something else (a remove, a rename) changed that drive's directory through this node since the last one. A shard write takes one round trip instead of five (create, data, header, sync, directory). Errors show at the batch, which is where the store already looks: a shard counts only once its sync succeeded. An older node answers `unknown op` and gets the calls one by one, as before. 4 nodes, 512 KiB PUTs (above the inline size, so they reach the shards): with 1 ms added per call (a LAN), p50 36 → 21 ms one at a time and 72 → 98 PUT/s with 16 workers; on loopback, p50 29 → 24 ms and 4 MiB PUT p50 72 → 65 ms.
    - `scripts/bench/cluster.sh` (4 nodes, one 4+4 set, 4-core VM), one request at a time: 4 MiB PUT 43 → 60 MiB/s, 4 MiB GET 171 → 211 MiB/s. With 16 workers the VM is CPU-bound (PUT 125 MiB/s, GET 460–520 MiB/s) and the two versions are within noise.
  - **Healing after drives return** is a quick pass. It used to be a deep one, reading every block, once the first pass had run. Deep passes run daily.
  - **Exit criterion with warp itself.** `tests/distributed/warp.sh` (CI job "warp mixed load, two of six nodes killed"): six processes with three drives each (three 3+3 erasure sets, one drive per node; metadata ranges with five voters), `warp mixed` (GET, STAT, PUT, DELETE; 16 concurrent, 256 KiB objects) for 60 s on the four nodes that stay up, nodes 2 and 5 killed at once 20 s in. warp 1.3.1 (the newest release with a plain Linux build, checked against its checksums) reported no errors. CI keeps its full output as the `warp-output` artifact.
  - **Load and node loss (exit criterion, with `fsc bench`, a warp-style mixed load with every GET verified).** `tests/distributed/load.sh` (CI), 4 nodes, 16 workers spread over all nodes and retrying another node when one is unreachable (as a load balancer would): a node killed and restarted under load: 0 failed requests (1,418 retried); a rolling upgrade under load: 0 failed requests, all nodes on the new build; an upgrade to a build that fails at startup: the node rolls itself back and the rollout stops. During a node's restart, p99 latency rises to about 2 s.
  - **Availability through restarts and merges:** under a rolling upgrade with very small ranges (split at 64 keys, merge at 16, to stress splits and merges), metadata requests first timed out (5 to 17 per run). New tools located the causes. The simulator measures how long merges keep ranges frozen. `FLASHSCRIBE_CLUSTER_TRACE=on` logs range events. A timed-out request now reports its last answer. The causes, each fixed:
    - **Replicas moved on every restart.** A node unheard of for 1 s counted as dead, and its replicas moved away and then back, for every range it held. A node restarting for `fsc admin update` or `rollback` now announces it. That is a new wire message, sent in a batch of its own so a node of an older version drops only that message; newer nodes skip unknown message kinds instead of the whole batch. The other nodes then keep its replicas in place for up to `FLASHSCRIBE_CLUSTER_RESTART_GRACE_SECS` (default 120). An unannounced node counts as dead after `FLASHSCRIBE_CLUSTER_DEAD_SECS` (default 10), so a crash-restart rides it out, and a second failure soon after a first finds the first one's ranges repaired. A new directory leader plans at once with every node counted as alive, so joining nodes still get their copies.
    - **Dead voters in a single rack were kept for 5 minutes.** With fewer racks than replicas (one rack, the default), the rack cap counted replacing a dead voter by a live node of the same rack as concentration. So the dead voter stayed until it was gone for good (5 minutes), and a second failure meanwhile could take ranges below quorum. A range may now keep as many voters per rack as it had. With enough racks the cap stays strict: a rack that looks dead, perhaps cut off by a partition, keeps its voters rather than pile them into the others. `tests/cluster/second-failure.sh` checks this: five nodes in one rack lose a node, then a second after the dead interval, with no failed write; without the change a range loses quorum. The simulator now also runs one- and two-rack clusters.
    - **Churn while degraded.** Load balancing and merges now start only while every node has been heard from within a few heartbeats. Load balancing moves a range's leader last.
    - **Merges shipped to a stale leader.** A frozen range sent its final state to the left range's leader as the directory last knew it. It now follows the leader that replicas name and alternates with the other voters. In the simulator, the 99th-percentile longest freeze per run fell from 5.6 s to 2.5 s. The remaining long freezes are runs where the left range itself lost quorum while absorbing, which blocks its own keys too. That cannot be avoided: thawing the right range safely needs the left range to promise never to apply the shipped state, and that promise needs the left range's quorum (CockroachDB's merges have the same property). The window is short, from freeze to absorb: up to 300 ms in the load test's traces. Merges also start only while every node is reachable.
    - **Redirect loops.** A node whose stale directory copy named it the leader of a range it no longer served sent clients back to itself, about a million times in 15 s. Right after a split, the child's keys had no directory entry until it reported. Nodes now never redirect to themselves, lookups in that gap point at the split parent's voters, and clients try other nodes and back off.

    With all four fixed, `tests/distributed/load.sh` with those small ranges passes the node loss and the rolling upgrade with no failed requests. The server's ranges split at 4,096 keys and merge below 512 (`FLASHSCRIBE_CLUSTER_SPLIT_KEYS`, `FLASHSCRIBE_CLUSTER_MERGE_KEYS`; `FLASHSCRIBE_CLUSTER_MERGES=off` turns merges off).
  - **Heal reports:** missing shards of versions deleted or replaced during a heal pass, and of uploads completed or aborted meanwhile, no longer count as unrecoverable parts. Under the load test's overwrites they had reported hundreds of false "data loss" parts.
  - **Metadata and memory.**
    - A range replica's state stays in memory only while it is used. Under `FLASHSCRIBE_CLUSTER_CACHE_MB` (default 256 per node), the least recently used idle replicas drop their state once their snapshot is taken at what they applied, and reload it when an entry, a read or a request needs it. This never applies to the directory, a frozen range, or a replica with requests in flight.
    - Raft stores keep only the snapshot's metadata in memory; they used to hold a second copy of every range's state. Their redb cache is 4 MiB each (redb's default is 1 GiB per database).
    - On glibc builds the server limits malloc arenas, because per-thread arenas kept freed memory: 640 MiB RSS for 60 MiB of metadata, about 220 MiB with the limit.
    - The simulator runs every node with a 1-byte budget, so ranges are evicted and reloaded all the time under its checks. The canary `evict-stale` (evicting without a current snapshot) is caught.
    - **What node memory followed.** Measured with `scripts/bench/metadata-memory.sh` (3 nodes, 1 KiB inline objects, so the metadata is most of the data), memory followed range size, not resident state:
      - Every snapshot encoded and rewrote a whole range (6 MiB at 4,096 keys) every 64 entries, and the allocator kept those buffers.
      - Ranges now split at 1,024 keys (merging below 128). A snapshot is taken only once the log holds half as many entries as the range has keys, so a write costs at most about two values of rewriting.
      - With an 8 MiB budget, 40,000 objects: RSS 130 to 150 MiB, was about 220 MiB.
      - 160,000 objects: RSS 262 to 285 MiB, was 455 to 580 MiB. Idle range state is 7 to 8 MiB per node, 286 of 295 replicas evicted. Writes took 726 s, was 888 s. Listing all 160,000 objects takes 7 s, loading every range back.
    - **Per replica, after that.** Three costs grew with the number of replicas a node holds, and are now small:
      - **A redb file each.** That was about 71 KiB with an empty log, plus a file handle. All of a node's replicas now live in one file, `replicas.redb`, keyed by (range, replica), with one 16 MiB cache. Files of earlier versions are moved in at startup.
      - **The whole Raft log in memory, filling the cache with it.** A store now keeps each entry's term and its last 32 entries, and reads older ones from the file. Measured per store: 309 KiB → 155 KiB at 64 entries, and 162 KiB at 512.
      - **Ticks and heartbeats for every range.** An idle range whose members all hold its log goes quiet: its leader tells the members' nodes, and none of them tick until a message, a request or reconcile work wakes it. A quiet follower also wakes when its leader's node falls silent. Followers never go quiet on silence alone, since a leader that stepped down is silent too. With 143 replicas per node, idle CPU fell from about 18% to about 9% per node; an almost empty cluster idles at 5 to 7%. Mixed-version clusters wait for every node (feature level 3). `FLASHSCRIBE_CLUSTER_QUIESCE=off` turns it off.
    - **Startup and scans.** A node opens and drains one replica at a time, and with a budget, replicas loaded from disk start evicted. A restart used to decode every range at once, and RSS after a restart was higher than during writes. The budget also holds during scans such as healing or a full listing: once idle replicas are evicted, the least recently used ones with nothing in flight go too.
      - Result, 60,000 inline objects, 3 nodes, 8 MiB budget: RSS 150 to 165 MiB after writing, 128 to 149 MiB after a restart. It was 260 to 385 MiB before these two changes. Range state stays near the budget throughout.
      - With 160,000 objects and the shared file: 175 to 230 MiB (285 to 310 MiB with a file per replica).
      - A budget smaller than the working set costs speed, not correctness: with 8 MiB, writing 60,000 objects took 849 s instead of 273 s, as ranges are reloaded, and evicting a written range first rewrites it whole. Recently used ranges are now evicted only above twice the budget. Reloads are counted (`memory.loads` in cluster status), and a node warns, naming `FLASHSCRIBE_CLUSTER_CACHE_MB`, when more than 600 ranges were loaded back in a minute. The default is 256 MiB.
    - **Election storms after restarts.** With about 590 replicas per node, a restart left ranges leaderless and nodes never ready. Role changes, now traced, showed elections failing over and over. Three causes:
      - The tick loop caught up on missed ticks in a burst, with no message handled in between, so election timeouts and quorum checks expired in milliseconds. Missed ticks are now skipped: under load, Raft time runs slower than the messages, never faster.
      - Servers used the simulator's Raft timing: 20 ms heartbeats and elections after 100 to 200 ms. Now 50 ms and 0.5 to 1 s (`FLASHSCRIBE_CLUSTER_HEARTBEAT_MS`, `FLASHSCRIBE_CLUSTER_ELECTION_MS`; etcd uses 100 ms and 1 s).
      - Every replica's first election came due at once. They are now spread over about half a tick per replica the node holds, so a range's earliest node usually wins unopposed.
      - Campaigning as soon as a request reaches a leaderless replica was tried and removed: client retries turned it into a storm of its own.

      After the fixes, all three nodes are ready 4 to 5 s after a restart (about 590 replicas per node, or 296 holding 160,000 objects), and no range stays leaderless.
    - **Memory after a restart.** RSS was sampled every 0.5 s during a restart of a kept 160,000-object cluster with a 64 MiB budget, next to the node's log. It jumped from 31 to about 400 MiB within two seconds of the store being built, before the first heal pass. Every new leader commits a no-op, and after a restart every range elects one, so applying it loaded every range's whole state.
      - No-ops and configuration changes no longer load an evicted range. It remembers the snapshot index its state is at. A configuration change only raises the replica-id floor, which the evicted replica keeps, and loading the range later carries it over.
      - A replica loaded from disk at startup decodes only its snapshot's summary.
      - Reads of an evicted range (a heal pass, a full listing) are served from a copy decoded for them and dropped. A range read three times within the idle time is loaded for good.

      Now: ready 4 s after the restart at 43 MiB, and 173 MiB once the first heal pass is done (was 400 to 452 MiB).
    - **Found on the way by the simulator:** a node's own requests (range reports, planner targets, merges) used a fixed session id whose operation numbers restart at 1 with the process. After a restart they looked like old duplicates, ranges skipped them, and a range's new voters never reached the directory. Each start now picks a fresh session id. (The simulator itself still reused a node's seed across restarts, and with it the session id, until seed 119000084 of `--loss rack` showed the same symptom; it now draws a fresh seed per start, as the server does.)
      - The simulator runs with a 1-byte budget and quiet ranges in every seed. The new `--loss late` scenario loses, once things are quiet, the node leading the most ranges, and every range must find a leader again without any traffic. Canaries `evict-stale` and `quiet-deaf` are caught.
  - **Not done yet in M6:** nothing; what remains are limits that follow from consensus itself (below).
  - **Limits by design** (not planned to change):
    - A cluster of fewer than 5 nodes cannot keep metadata available with two nodes down at once. Its ranges have 3 voters (4 nodes cannot hold 5), and a Raft majority of 3 is 2: losing any 2 voters stops a range. No consistent scheme does better, since 2 of 4 nodes cannot tell a crash of the other half from a partition. From 5 nodes up, ranges have 5 voters and survive two nodes down (`tests/distributed/two-down.sh`).
    - A merge whose absorbing range loses its quorum while absorbing keeps the frozen range unavailable until that quorum returns. Releasing it without the absorbing range's decision could lose writes, and the absorbing range's own keys are unavailable then anyway (see "Availability through restarts and merges").
- **M7 done: bucket and site replication, tiering and batch jobs (key rotation with M8's KMS) work, and the exit criterion holds in simulation.**
  - **Bucket replication**, configured as in MinIO: the bucket's `?replication` rules (prefix and tag filters, priorities, delete-marker and delete replication, existing objects) name targets by ARN, and `fsc replicate add ALIAS/BUCKET --remote-bucket ALIAS2/BUCKET2 [--sync] [--replicate delete,delete-marker,existing-objects]` creates both. One-way and active-active (each bucket a target of the other); asynchronous through a persistent queue delivered in order per target with backoff, or synchronous (on the target when the PUT returns, queued if the target is down). `fsc replicate ls|status|queue|resync|rm`. Versions, delete markers, version removals, tags, retention and legal holds replicate; SSE-C objects do not (the key is the client's). `x-amz-replication-status` reads PENDING, COMPLETED, FAILED or REPLICA.
  - **MinIO's wire protocol.** Replica writes carry MinIO's `x-minio-source-*` headers, so a MinIO bucket can be a target and a MinIO site can replicate to Flashscribe. `tests/replication/minio.sh` (CI) replicates to MinIO built from its release tag: versions in the same order with the same ids, ETags, contents and tags, each REPLICA.
  - **One order on both sites.** A key's versions order by `vseq = max(floor + 1, time_ms << 10)` with the site's 10-bit salt in the low bits (`replicate add` refuses two sites with the same salt; `fsc admin replicate reroll-salt`). A replica keeps its source's id and time, and its order is recovered from the id, so both sites sort the same versions the same way whatever order they arrive in.
  - **Exit criterion met in simulation:** `fs-sim repl` runs two sites with skewed clocks writing the same keys, with deliveries lost before arriving (retried) or applied with the reply lost (sent again). Once the queues drain, both sites must list the same versions in the same order, exactly the ones written and not removed, with their contents and tags. CI sweeps 4,000 new seeds per build; 2,000 seeds locally: 83k versions, 34k delete markers, 28k removals, 20k injected delivery faults, no divergence. The canary `--bug same-salt` (two sites with one salt) is caught. `tests/replication/run.sh` (CI) checks the same with three real servers (active-active plus a sync target), including a multipart object and writes racing on both sides.
  - **What the simulator found:**
    - A replica PUT retried after its reply was lost could arrive after the version had been removed on the receiving site, and bring it back there only. Removing a replicated version now leaves a tombstone (kept 30 days, pruned hourly), also for a replicated removal that arrives before the version does; a replica of a tombstoned version is accepted and dropped.
    - Removing a key's newest version and writing the key again in the same millisecond reused the removed version's id (the key's floor had dropped). Removed versions' order is now remembered until the clock passes it. Version ids also mix in the key, so ids no longer repeat across keys (they did since the switch from a store-wide counter to time-based order).
  - **Site replication:** `fsc admin replicate add A B [C...]` makes several sites (servers or clusters) one, as MinIO's site replication does: every bucket exists on every site, versioned, and replicates its objects to every other site (wired automatically); bucket configuration (policy, tags, lifecycle, encryption, object lock, quota, CORS, ACL, notifications) and IAM (users, groups, policies, service accounts) follow, whichever site takes the change. Joining checks every site is reachable, in no other group, and has its own version-order salt, then sends each site's existing buckets, IAM and objects to the others. Changes travel in the same ordered, retried outbox as objects. Concurrent changes converge by last writer wins: each bucket's state and each IAM record carry a stamp (time, site), and a site applies only newer ones. `fsc admin replicate info|resync|rm`. Suspending versioning is refused under site replication. A bucket removed on one site but not empty on another stays there (logged). `tests/replication/site.sh` (CI): three servers, state from before the join reaches every site, then buckets, tags, users, objects, a bucket policy and a bucket removal made on different sites reach all three, and two sites changing one bucket's tags at once converge.
  - **Tiering (lifecycle transitions)** to S3 (any S3-compatible service), Azure Blob Storage and Google Cloud Storage, configured as in MinIO: `fsc ilm tier add s3|azure|gcs ALIAS NAME --endpoint --bucket --prefix ...` (checked by writing, reading and deleting a probe object; `ls|edit|rm`, removal refused while a lifecycle rule uses the tier), then `Transition` / `NoncurrentVersionTransition` rules name the tier as their `StorageClass` (`fsc ilm rule add --transition-days N --transition-tier NAME`; unknown tiers are refused). When due, the version's content as stored (compressed and encrypted as it is) goes to one object on the tier and the local data is freed; the version keeps its record, and its part layout, so reads of every kind (ranges, part numbers, SSE, compressed, copies, replication) work unchanged, fetched from the tier and checked against the content's CRC-32C on full reads. The storage class reads as the tier name. `RestoreObject` (`fsc restore`) writes a local copy for N days (202, then 200 while one exists; `x-amz-restore` on HEAD/GET), dropped by lifecycle when due. Removing or overwriting a transitioned version queues its remote object, deleted by the lifecycle pass. Clients: SigV4 (S3), Shared Key with block uploads above 64 MiB (Azure), JSON API with service-account OAuth (RS256 JWT) or none for emulators (GCS). `tests/tier/run.sh` (CI, with Azurite and fake-gcs-server): inline, single-part, encrypted multipart and noncurrent versions move to each tier with contents and a cross-part ranged read intact and local drives emptied; restore and its expiry; remote copies deleted with the versions.
  - **Batch jobs**, as MinIO's `mc batch`, from MinIO's YAML job files (or JSON): `fsc batch generate ALIAS replicate|expire|keyrotate` prints a template, `fsc batch start ALIAS FILE` runs it, `fsc batch ls|status|cancel|rm`. The server (in a cluster, the coordinator) runs jobs one page of keys at a time and records where it got to, so a job resumes after a restart or a coordinator change; credentials never show in status. `replicate` pushes every version of a local bucket (delete markers included, same version ids, through the replication protocol) to a remote bucket, or pulls the latest objects of a remote bucket in as PUTs (so bucket encryption, compression, quotas, events and replication apply), with filters on age, creation time, tags and metadata (globs). `expire` applies rules on name, age, tags, metadata and size: an `object` rule deletes as a DELETE would (a delete marker in a versioned bucket) or, with `purge.retainVersions: N`, keeps only the newest N versions; a `deleted` rule removes every version of keys whose latest version is a delete marker. Removals send events and replicate. `keyrotate` rewraps encrypted versions' data keys under another KMS key without rewriting content (see M8). `tests/batch/run.sh` (CI): a push between two servers keeps every version and id, a pull applies a tag filter and keeps content type, metadata and tags, the three kinds of expire rule, and cancelling a running job.
  - **Found on the way:** replication to real MinIO (CI) stalled on tag updates: MinIO keeps a replica's version id in UUID form and looks `versionId` up as given, so our 32-hex form missed (and version removals would have missed silently). Version ids now go out in UUID form; Flashscribe accepts both forms. MinIO also gave each replica a fresh id unless the PUT names it in `?versionId=` too (the header alone is not enough), and marks a replica REPLICA only from `x-amz-replication-status: REPLICA` on the PUT; both were found by probing MinIO in CI and are now sent.
  - **Limits:** concurrent metadata edits (tags, retention) of one version on both sites are last-delivered-wins, as in MinIO. A replica that arrives between a removal's tombstone check and its install could still be reinstalled (a window of microseconds on one site). The removed-version floor is kept in memory: it only matters within the millisecond, or while replicas from a site whose clock runs seconds ahead are present.
- **M8 done: SSE-KMS with external key management, STS with OpenID Connect, LDAP and client certificates, OPA, Kubernetes (Helm chart and operator), SFTP/FTP and Object Lambda.**
  - **Key management** (`crates/fs-s3/src/kms.rs`): every encrypted version (SSE-S3 or SSE-KMS) gets a fresh data key wrapped by a named KMS key, stored wrapped in the version's record. The data key with the bucket and object name derives the key that seals the version's object key, so the KMS sees one call per write and nothing of the content, and rotating a key rewraps a data key without rewriting data. Unwrapped keys are cached. The encryption context (the object's ARN plus any client `x-amz-server-side-encryption-context`) is bound to the wrapped key where the service supports it. SSE-KMS without a key id uses the default key, as in AWS; the key id and context are echoed on writes and reads.
  - **Backends**, configured by environment (MinIO's KES variable names work too): the built-in KMS (keys derived from `FLASHSCRIBE_KMS_SECRET_KEY`), **KES** (`/v1/key/encrypt|decrypt|create|list`, mutual TLS; failover across comma-separated endpoints), **Vault** transit (token or AppRole, namespaces), **AWS KMS** (SigV4 JSON API, keys as aliases; also any compatible endpoint), **Google Cloud KMS** (service-account OAuth, additional authenticated data) and **Azure Key Vault** (`wrapkey`/`unwrapkey` RSA-OAEP-256 with the wrapping key version kept; client-credentials OAuth). The server checks the default key at start and creates it if missing. `fsc admin kms status|key create|key list|key status`.
  - **Moving between KMSs:** each wrapped key records which KMS wrapped it; keys wrapped by the built-in KMS keep working after an external KMS is configured (while the secret key is set), and `keyrotate` batch jobs move them over. Records from before this change (sealed under the master key) still read.
  - **Tests:** `tests/kms/run.sh` (CI) against the built-in KMS, a real KES built from its release tag (mutual TLS), a Vault dev server and moto's AWS KMS API: objects written under the built-in KMS still read after the switch; keys created, listed and checked; SSE-S3 and SSE-KMS (named key, multipart) round trips, also after a restart with nothing cached; an unknown key refused; key rotation rewraps SSE-KMS objects under a new key once and moves built-in-wrapped objects to the external KMS, after which the server runs without the secret key. Locally the same script runs against stand-ins for KES and Vault. A request test checks the context binding (a changed context fails to unwrap) and pre-KMS records.
  - **Not verified against the real services:** Google Cloud KMS and Azure Key Vault have no usable emulators; their clients follow the documented REST APIs and are untested end to end. KES API keys (`kes:v1:...`) are not supported; KES takes a client certificate.
  - **STS** (`crates/fs-s3/src/handler/sts.rs`): `POST /` with an `Action` form field, MinIO's way. `AssumeRole` (signed by an IAM user or the root user; an optional session `Policy` narrows the rights; 15 min to 12 h), `AssumeRoleWithWebIdentity` (an OpenID Connect ID token, checked against the provider's discovery document and JWKS: RS256/384/512 or ES256/384 signature, issuer, audience or `azp`, expiry; policies from the token's policy claim or a role policy), `AssumeRoleWithLDAPIdentity` (lookup bind, user search, bind as the user, group search; policies mapped to the user's DN and group DNs with `fsc idp ldap policy attach`, applied at each request so a mapping change takes effect at once) and `AssumeRoleWithCertificate` (a TLS client certificate verified against the CAs in the certs directory, with `FLASHSCRIBE_IDENTITY_TLS_ENABLE=on`; the policy named like its common name; no longer than the certificate). Temporary credentials are IAM records, so they replicate between nodes and sites like users; requests must carry their session token; they end at expiry, when revoked (`fsc admin sts ls|revoke`), or when the parent user is disabled or removed, and expired records are removed every minute. Federated identities' claims are condition keys (`jwt:sub`, `ldap:username`...). Configured with MinIO's variable names (`FLASHSCRIBE_IDENTITY_OPENID_*`, `FLASHSCRIBE_IDENTITY_LDAP_*`, or the `MINIO_` ones). `fsc sts assume-role|web-identity|ldap|certificate ... --save ALIAS` stores the credentials as an alias with the session token.
  - **OPA:** with `FLASHSCRIBE_POLICY_OPA_URL` (and optionally `_AUTH_TOKEN`), an Open Policy Agent decides instead of the IAM policies for every identity but the root user: it gets `{"input": {account, accessKey, groups, action, bucket, object, conditions, claims}}` and must answer `{"result": true}` (or `{"result": {"allow": true}}`); no answer means no, after which only bucket policies and ACLs can allow.
  - **Tests:** `tests/sts/run.sh` (CI, with OpenLDAP): AssumeRole credentials work only with their token; a session policy narrows them; revoking or disabling the parent ends them; temporary credentials cannot assume roles; OpenID Connect tokens that are tampered, for another audience or issuer, expired, or name no existing policy are refused; the client certificate's CN names the policy; LDAP logins need a mapped policy, a right password (an empty one is refused, not an anonymous bind), and pick up group mappings; OPA (a stand-in) overrides IAM for users and federated identities and receives the claims, and not for the root user. Unit tests cover the IAM records (expiry, parent status, LDAP mappings, revocation).
  - **Kubernetes.** Pods form a distributed cluster without join tokens: with `FLASHSCRIBE_CLUSTER_SECRET` every node derives the same cluster id and secret, a joining node signs its own join token, and the node whose advertised URL is the join peer (`FLASHSCRIBE_CLUSTER_JOIN_PEER`, pod 0) creates the cluster; joins retry an unreachable or starting peer for ten minutes, so start order does not matter. The **Helm chart** (`deploy/helm/flashscribe`) runs one standalone pod or a StatefulSet of four or more pods (one PersistentVolumeClaim per drive plus one for the cluster's own state, a headless Service publishing pods before they are ready, Parallel pod management, spread over nodes, a PodDisruptionBudget of one, read-only root filesystem, optional TLS from a `kubernetes.io/tls` secret, optional ServiceMonitor); credentials are generated on install and kept on upgrades. The **operator** (`crates/fs-operator`, `deploy/operator/`) reconciles `FlashscribeCluster` resources (`flashscribe.io/v1alpha1`: nodes, drives per node, image, storage, credentials secret, TLS, service type, extra environment, resources) into the same objects by server-side apply through the Kubernetes REST API (no client library), owns them (deleting the resource deletes them; claims stay), reports `Starting`/`Updating`/`Ready` with ready pods and the endpoint, rolls image changes one pod at a time, and refuses to change the node count of an existing cluster (the erasure layout is fixed). `tests/k8s/run.sh` (CI, kind): the chart standalone; the chart with four pods forming a cluster, reading with a pod deleted, an upgrade keeping the credentials; the operator bringing a four-pod resource to Ready and serving S3, refusing a node-count change. Not done: expanding a cluster with more pools from the chart or the operator, and TLS certificates issued by the operator (bring a secret, e.g. from cert-manager, covering the service and `*.NAME-hl.NS.svc.cluster.local`).
  - **SFTP and FTP.** `--sftp address=:8022` and `--ftp address=:8021` (MinIO's flag form; also `FLASHSCRIBE_SFTP_*`/`FLASHSCRIBE_FTP_*`) serve the store as a file system: the root lists the user's buckets, `/` in keys makes directories, `mkdir` at the top creates a bucket and below it an empty `dir/` marker, `rmdir` removes an empty one, `rename` of a file is a server-side copy and a delete. Users log in with an access key and secret key, or an LDAP name and password (which gets STS credentials). Each operation is an S3 request signed with those credentials and handled in-process, so IAM, bucket policies, OPA, encryption, quotas, object lock, events, replication and the audit log apply unchanged. Uploads go up as multipart uploads of 8 MiB parts (started when the file is opened, so a user without write access is refused then; a small file becomes one PUT), and an interrupted upload leaves nothing behind; downloads are ranged reads with 4 MiB read-ahead. SFTP (russh) takes pipelined writes ahead of the current offset; the ed25519 host key is generated once and kept in the store's system metadata, so every node of a cluster presents the same one. FTP is written here: passive mode (`PASV`, `EPSV`, a port range, an announced address for NAT), `LIST`/`NLST`/`MLSD`/`MLST`, `SIZE`, `MDTM`, `REST` for downloads, `RNFR`/`RNTO`, explicit TLS (`AUTH TLS`, `PROT P`, with the server's certificate; `force-tls` to require it). `tests/files/run.sh` (CI): curl over sftp:// and ftp://, OpenSSH's `sftp` in batch mode, Python's ftplib over TLS, multipart and ranged transfers, read-only and LDAP users. Not done: public-key logins, active-mode FTP, appending to or rewriting part of an existing object, renaming directories.
  - **Object Lambda**, as MinIO's: webhooks configured with `MINIO_LAMBDA_WEBHOOK_ENABLE_<ID>`/`_ENDPOINT_<ID>` (also `FLASHSCRIBE_`; optional bearer token and client certificate; the certs directory's CAs are trusted) answer a GET carrying `lambdaArn=arn:minio:s3-object-lambda::<ID>:webhook`, signed or presigned. The request is authorized as GetObject first, so a caller who may not read the object never reaches the webhook. The webhook receives S3 Object Lambda's event (`getObjectContext.inputS3Url`, a URL presigned for an hour for that object and version, plus `outputRoute` and `outputToken`; `userRequest` without credentials; `userIdentity`; `configuration`; `protocolVersion`), fetches the original and answers with the transformed content and the route and token in `x-amz-request-route`/`x-amz-request-token`; an answer without them is refused (502). Content headers and `x-amz-meta-*` are passed on and the body streams through. An error is forwarded with the webhook's status, or `x-amz-fwd-status`, `x-amz-fwd-error-code` and `x-amz-fwd-error-message`. The input URL is signed with the root credentials, since the server cannot sign as every caller (anonymous and temporary ones included); it names one object version and expires in an hour. `tests/lambda/run.sh` (CI): a case-swapping webhook for the latest and an older version, through a signed and a presigned GET, the event's fields, a read-only user, a user who may not read, a wrong token, a forwarded error, an unknown ARN, a missing object. Not done: AWS's `WriteGetObjectResponse` API (MinIO's webhooks answer directly) and Object Lambda for HEAD and list requests.
- **M9 in progress (hardening toward R1 GA).**
  - **s3-tests:** 95.7% of applicable tests pass; the CI gate is 95%. The remaining failures are deliberate matches of MinIO's behaviour or tests of Ceph-specific behaviour.
  - **Fuzzing** (`fuzz/`, separate workspace): whole signed S3 requests through the service (stateful, about 40 seed requests covering policies, lifecycle, CORS, Select, multipart, chunked uploads, SSE-C, POST forms, STS and presigned URLs), the text parsers, and the binary decoders (stored records, Raft commands, node messages, shard headers, erasure round trips). A stable-Rust runner mutates seeds for local runs (`cargo run --release --bin run -- run all`); CI runs libFuzzer on each target for five minutes. It found one bug: dates with huge years or offsets overflowed (`If-Modified-Since`, ISO 8601 times); fixed.
  - **Jepsen-style test** (`tests/jepsen/`): five real server processes in cluster mode; clients read, write, compare-and-set (`If-Match`) and create (`If-None-Match: *`) through every node, while one or two nodes at a time are killed or paused. Every key's history is checked for linearizability (Wing-Gong-Lowe; unanswered operations may or may not have happened), then every node must serve reads and writes again. CI runs three new seeds per build; local runs of 60 and 150 s were all linearizable. Network partitions are not injected (the processes share loopback); the deterministic simulation covers them. The outside Jepsen engagement is still to come.
  - **Parity suite:** 25 scenarios against MinIO in CI (from 9), covering the R1 rows MinIO exposes over S3: object lock and legal hold, versioning and delete markers, presigned URLs (SigV2 and SigV4), conditional requests, anonymous bucket policies, CORS, lifecycle, SSE-S3 and SSE-C (both servers get the same KMS key), S3 Select, checksums, batch deletes, tagging, metadata and copies, STS.
  - **Parity differences, first CI run:** 12 of 25 scenarios matched MinIO. Fixed to match MinIO:
    - SSE-C is refused unless the server answers over HTTPS (also AWS's rule). `FLASHSCRIBE_SSE_C_OVER_HTTP=on` allows it behind a TLS-terminating proxy; s3-tests runs with it.
    - Temporary credentials without their session token get 403 `InvalidTokenId`.
    - Select syntax errors are `ParseSelectFailure`.
    - PutBucketTagging answers 200 (s3-tests expects 200 too).
    - Second run (22 of 25): bucket tags keep the order they were sent in; a repeated tag key in a Tagging document is `MalformedXML`; a retain-until date in the past in PutObjectRetention is `MalformedXML`; a lifecycle rule with no action is `InvalidArgument`.

    Kept, because they follow AWS, and s3-tests where noted. Each is recorded in the suite's `DELIBERATE` table with its reason:
    - 403 `AccessDenied` when deleting a locked or held version (s3-tests).
    - 403 for presigned URLs over 7 days (s3-tests).
    - `BadDigest` for a wrong `x-amz-checksum-*` (s3-tests).
    - A delete marker and version id `null` when deleting while versioning is suspended.
    - Policy status public for anonymous-read policies.
    - The bucket CORS API, which this MinIO release does not implement.
    - The encryption header on copies into buckets with default encryption.
    - 403 `AccessDenied` when deleting a compliance-mode version with the governance bypass header.
    - `AbortIncompleteMultipartUpload` lifecycle rules, which this MinIO release refuses.
    - A plain `NextMarker` (MinIO appends an internal cache tag).
    - `%20` for spaces in `encoding-type=url` listings (s3-tests; MinIO uses `+`).

    The report now lists every difference, not only the first per scenario. The lifecycle scenario sets each kind of rule separately, to show which one MinIO refuses.
  - **Performance against MinIO** (`tests/perf/compare.sh`, CI job "Performance against MinIO (report)"): the same warp benchmarks against MinIO RELEASE.2025-04-22T22-12-26Z and Flashscribe, one single-node server with four drive directories at a time on the same runner, a fresh server and a cold page cache for each, 16 clients for 20 s. The report is in the job summary; the job does not gate merges. Ratios are Flashscribe's throughput over MinIO's within one run. Absolute numbers move a lot between runners (MinIO's 1 MiB PUT was 42 MiB/s in one run and 81 MiB/s in the next), so only the ratios are compared.

    | Benchmark | First run | After the fixes, run 1 | Run 2 | |
    |---|---|---|---|---|
    | PUT 4 KiB | 2.93× | 2.21× | 2.94× | inline objects |
    | GET 4 KiB | 4.01× | 3.57× | 3.57× | |
    | STAT 4 KiB | 4.02× | 3.74× | 3.66× | |
    | PUT 1 MiB | 1.07× | 1.12× | 1.08× | |
    | GET 1 MiB | 1.08× | 1.22× | 1.47× | |
    | PUT 16 MiB | 0.86× | 0.99× | 0.99× | both disk-bound (60–100 MiB/s) |
    | GET 16 MiB | 0.63× | 0.80× | 1.08× | varies most between runs |
    | mixed 1 MiB | 1.25× | 1.46× | 1.30× | |
    | DeleteObjects, 100 keys | 0.46× | – | 2.45× | run 1 ran out of objects |
    | LIST, 1,000 keys a page | 3.71× | 3.08× | 4.23× | |

    "First run" already includes the first two fixes below; without the Nagle fix, small GETs ran at 495 per second. What changed, with local measurements (4 vCPUs, one disk):
    - **Nagle:** accepted connections now set `TCP_NODELAY`. A response whose body went out in a second small write waited for the client's delayed ACK, about 40 ms. 4 KiB GET: 495 → 20,671 per second; p50 44 → 0.7 ms.
    - **Group commit under load:** callers waiting for a metadata batch blocked runtime worker threads, so few writes were ready to join each batch (about 2). Each mutation now waits outside the runtime's workers. Batches grew to about 18 writes; 4 KiB PUT at 64 clients: 930 → 2,300 per second.
    - **fsync off the request threads:** file and directory syncs go to the blocking pool (`set_offload_hook`), so one request's shard syncs run at the same time. On drives that are really separate this should help. It is unmeasured, because the test machines put all four drive directories on one disk. Synchronous callers (redb, Raft storage inside `block_on`) still sync in place.
    - **DeleteObjects:** the keys of a batch are deleted concurrently (a repeated key waits for its earlier entry), and the answer keeps the request's order. 100-key batches: 2,574 → 7,030 keys per second, p50 611 → 226 ms.
    - **Read path copies:** blocks are decoded straight from the verified shard records, and whole blocks go to the response without another copy. 16 MiB GET: about +5% throughput for 13% less server CPU.
    - **Early writeback:** a large file being written gets a background `fdatasync` every 1 MiB, so the disk starts on a shard while the rest of the body arrives, instead of every upload queueing behind the others' final syncs. An error from a background sync is kept for the next sync, because the kernel reports a writeback error to only one sync per open file. 16 MiB PUT, 16 clients, disk-bound: 235 → 288 MiB/s, p50 1.1 → 0.9 s. Shards under 1 MiB, which covers objects up to about 2 MiB, are unchanged.

    Least certain: 16 MiB GET, 0.80× and 1.08× in two runs of the same code. Locally it is not CPU-bound (1,000 MiB/s at 60% of one core), and the cause of the variation on CI's runner is not known. Small PUTs are limited by the metadata group commit: about 3 ms of serial apply under the writer lock and 3.5 ms for redb's two-phase commit per batch.
  - **Security:** `docs/security.md` (trust boundaries, mechanisms, evidence, known weaknesses) is the brief for the outside audit; `SECURITY.md` sets out private reporting. cargo-deny checks RustSec advisories, licenses and crate sources in CI (`deny.toml`).
  - **Authenticated encryption at rest (content format 2):** encrypted content was AES-256-CTR, which has no authentication, and shard hashes are unkeyed, so someone with write access to the drives could flip plaintext bits undetected. Content is now sealed in 64 KiB AES-256-GCM packages, 28 bytes of overhead each. Each part has its own subkey, from the data key and the part number. Each package's associated data holds its sequence number and whether it is the part's last, so altered, reordered, transplanted and truncated content all fail. The format is sealed with the data key, so editing metadata cannot downgrade an object. Sizes, ranges, part numbers and ListParts report plaintext sizes; range reads verify only the packages they cover. Objects written before stay readable in format 1. A `reencrypt` batch job rewrites SSE-S3 and SSE-KMS versions in format 2 in place: each part is decrypted and sealed again under a fresh data key wrapped by the same KMS key, then the record switches to the new content only if the version is unchanged, keeping its id, ETags, checksums and metadata. SSE-C versions are skipped and counted, since the server does not hold their keys; copying them onto themselves with the key moves them. Versions on a remote tier are skipped too. Limits are in `docs/security.md`.
  - **Ops tooling:**
    - **Trace:** `fsc admin trace ALIAS` streams every finished request on every node, as MinIO's `mc admin trace` does: API, status, error code, duration, bytes in and out, caller, node. It can filter on errors, API, bucket, prefix, method and minimum duration, and include internal requests. Output is text or `--json`. The server only builds an entry while someone is listening (`admin:ServerTrace`).
    - **Speedtest:** `fsc admin speedtest ALIAS` writes, then reads, objects of a given size with N workers on every node. It goes through the erasure-coded store in a temporary bucket that is removed afterwards, and reports throughput and latency percentiles. `fsc admin speedtest drive ALIAS` measures each drive's sequential write (with fdatasync) and read (with the page cache dropped) (`admin:OBDInfo`).
    - **Profiling:** `fsc admin profile ALIAS --duration 30s` samples every node's CPU with whole stacks (pprof-rs with the framehop unwinder, which also works in the static musl release). It writes a `.pb.gz` that `go tool pprof` reads, and prints the top functions plus memory, threads and open files (`admin:Profiling`).
    - **OpenTelemetry:** with `OTEL_EXPORTER_OTLP_ENDPOINT` (or `_TRACES_ENDPOINT`), each S3 request becomes a server span exported over OTLP/HTTP JSON in batches from a bounded queue. Spans use the semantic-convention attributes (HTTP, `aws.s3.*`, `rpc.*`). A W3C `traceparent` joins the caller's trace. Headers, timeout, CA certificate, resource attributes, service name and the standard samplers come from the usual `OTEL_*` variables. Health probes get no span; 5xx answers are span errors.
    - `tests/ops/run.sh` (CI) checks all four against a running server. OTLP exports are validated against the protobuf schema, then sent to a real OpenTelemetry Collector.
  - **Performance against MinIO, local warp script:** `scripts/bench/warp-vs-minio.sh` runs warp (put, get, mixed, list) against Flashscribe and MinIO on the same machine and the same four drives (loop-mounted ext4 images), a fresh server per run, servers alternating, waiting for an idle machine. First results, one node, concurrency 16, median of 2 (warp shares the 4 cores, so the small-object and LIST numbers are lower bounds):

    | Size | PUT | GET | Mixed |
    |---|---:|---:|---:|
    | 4 KiB | +180% | +273% | +171% |
    | 64 KiB | +28% | +241% | +107% |
    | 1 MiB | +24% | +28% | +24% |
    | 4 MiB | −9% | −4% | +1% |

    LIST was +228% (4 KiB objects). Three fixes came out of it:
    - TCP_NODELAY: every small GET waited about 40 ms for a delayed ACK.
    - Metadata commits no longer hold async workers: four writers waiting for a group commit stalled the server.
    - Three fewer full copies per erasure block on GET.

    Then the 4 MiB gap (median of 3, same setup): PUT 81 vs 84 obj/s (−3%, ranges 81–83 and 80–85 overlap), GET 855 vs 786 obj/s (+9%). Run to run, the same build varies by ±8% at 4 MiB PUT, so part of the first −9% was noise. The changes:
    - MD5 and CRC-32C of each 1 MiB block run on the offload pool while the block is encoded and written, not before (server CPU per PUT −10%).
    - Directory fsyncs are group-committed per drive: callers that arrive while one runs share the next. Shard fsyncs already ran in parallel.
    - A healthy GET no longer computes the part's CRC-32C: every shard block is already checked against its BLAKE3 hash. The CRC is still checked when a part starts with a shard missing or found bad.

    Remaining hot spots, in order:
    - Streaming SigV4 SHA-256 is about a quarter of PUT CPU.
    - At 4 MiB PUT the drives are the limit (iowait about 26%): each PUT still costs a shard fsync per drive and a redb commit.
    - LIST decodes inline data.
    - Group commits spawn threads.
  - **Still to do:** the outside Jepsen engagement, the 30-day multi-node soak, the third-party audit, steadier 16 MiB GET numbers (0.80× to 1.08× MinIO), the remaining performance work above.
- **Track B, I1 (metadata tables):** done.
  - **Change tracking:** a bucket is indexed with `fsc index enable ALIAS/BUCKET`. Every metadata write to it (put, replica install, delete, version update, completed upload) then leaves a change mark (`ixq/<bucket>/<key>`) after it commits, even if the call fails. On start, the server asks for a reconcile of every table, which covers marks lost in a crash.
  - **Indexer:** runs on the coordinator. It drains marks, maps keys to the table's key ranges and re-reads the live versions of each dirty range, so the result does not depend on the order or number of marks. It rewrites those ranges copy-on-write as Parquet files of at most `--rows-per-file` rows (50,000 by default), never splitting one key's versions. Small ranges merge with a neighbour. A reconcile rescans every range and skips those whose row hash is unchanged, so **a rebuild equals the incremental result** and commits nothing when nothing changed (unit test and `tests/index/run.sh`). The watermark, lag, commits, rows, files and pending marks are in `fsc index status`.
  - **Tables:** one Iceberg v2 table per bucket (`metadata.<bucket>`), one row per version or delete marker: key, version, sequence number, latest, delete marker, size, time, ETag, content type, storage class, encryption, KMS key, object lock mode, retain-until date, legal hold, replication status, user metadata and tags (the S3 Metadata journal and inventory columns). Each snapshot has one manifest with per-file key bounds, so key filters prune files. Replaced snapshots and files are kept for 10 minutes for running readers, then removed. Files live in the system bucket `flashscribe-tables`. It is not listed, and writes to it are refused, root included. A caller may read a table's files when it may list the source bucket's versions.
  - **Catalog:** an Iceberg REST catalog at `/flashscribe/iceberg` (read only). It takes OAuth2 client credentials (access key and secret key, giving a 1-hour token) or SigV4. A caller sees only the tables of buckets it may list. Loading a table vends temporary credentials limited to that table's files. `fsc index catalog ALIAS` prints DuckDB, PyIceberg and Spark settings. `tests/index/run.sh` (CI) compares the table read by PyIceberg with ListObjectVersions after writes, overwrites, deletes, tags and object lock. It also checks visibility and vended credentials, and in CI reads the table with DuckDB's iceberg extension and checks queries finish under 5 s.
  - **Deviations:**
    - There is no transactional outbox: the metadata store only offers single-key compare-and-swap. Marks plus re-reading give the same result, and reconcile-on-start closes the crash gap.
    - The indexer runs inside the server process, not as separate indexer processes.
    - Tables are configured through the admin API and `fsc index`, not through a `.flashscribe/index.yaml` in the bucket.
    - SQL is through the Iceberg engines (DuckDB, Spark, Trino, PyIceberg); there is no SQL endpoint in the server.
- **Track B, I2 (search and vectors):** done.
  - **Enabling:** `fsc search enable ALIAS/BUCKET` (optionally `--embedder http --endpoint URL --model M --dims N` for an OpenAI-compatible `/v1/embeddings` server such as Ollama, llama.cpp, TEI or vLLM; the token comes from `FLASHSCRIBE_SEARCH_EMBED_TOKEN`). Writes then leave search marks (`sxq/<bucket>/<key>`) just like I1's index marks, and reconcile-on-start covers marks lost in a crash.
  - **Extraction:** plain text, Markdown, HTML (scripts and styles dropped), XML, JSON string values, PDF (Flate text streams) and DOCX/PPTX/XLSX/ODF text, detected from the content (PDF and ZIP signatures), then the content type and extension. Objects over `--max-object-bytes` (64 MiB by default), encrypted with SSE-C, or with no text are not indexed.
  - **Index:** text is cut into 200-word chunks with 40-word overlap. Each chunk gets BM25 terms and an embedding: the built-in model-free hash embedder (FNV-1a over words and trigrams, 256 dims by default) or the HTTP one. Vectors use our own IVF (seeded k-means, retrained as the index grows 4×; nprobe defaults to lists/10, clamped to 8–128). recall@10 is **0.939 at 1M chunks** (`cargo test --release -p fs-search -- --ignored recall_at_1m`, in CI). Each indexer pass writes the changed keys as one Parquet segment (key, version, ETag, kind, chunk, byte range, text, vector) plus a manifest in the system bucket `flashscribe-search`, merged into a new base after 16 segments. Any engine can read the segments. Each node loads the base once and then applies only new segments.
  - **Query:** `POST /flashscribe/search/v1/query` (SigV4) or `fsc search query ALIAS/BUCKET WORDS [--mode hybrid|text|vector] [--prefix P] [-k N] [--min-seq S]`. Hybrid mode merges BM25 and vector rankings with reciprocal rank fusion (K = 60). Hits carry the key, version, score, byte range and a snippet.
  - **Permission guarantee:** each candidate is rechecked at query time. The key's current version must still be the indexed one (same version id and ETag, so an unversioned overwrite, which keeps the id `null`, is caught) and not a delete marker, and the caller must be allowed `s3:GetObject` on it now (policies, bucket policy, ACLs). Rejected candidates are replaced by fetching more, up to 4,096. So a lagging index can miss a new object, but it never returns a deleted, overwritten or unauthorised one.
  - **Read your writes:** successful PUT, POST and DELETE responses carry `x-flashscribe-seq`. A query with `minSeq` waits (up to `timeoutMs`, at most 30 s) until the index watermark passes it, otherwise it returns SlowDown.
  - **Audit:** each query appends a record (caller, bucket, request, returned key/version pairs) to its node's SHA-256 hash chain, kept 7 days. `fsc search audit ALIAS BUCKET` verifies the chains.
  - **Tests:** the DST workload `fs-sim search` (CI) runs random writes, overwrites, deletes, delete markers, version removals and policy attach/detach, with index passes lagging by random amounts, and queries as root, a limited user and a user with no policy. Every hit's version and snippet are checked against the model: **0 hits for deleted, stale or unauthorised objects** in 5,000 seeds (350k queries, 700k hits, 78% of them asked while the index lagged; CI runs 2,000 new seeds per run). Once passes catch up, every live key must be found. `--bug skip-recheck` turns the recheck off and every seed fails, which shows the checker works. The workload found two bugs, both fixed: objects in unversioned buckets were never indexed (their empty version id read as "no object"), and a pass with no clock movement could rewrite the manifest forever. `tests/search/run.sh` (CI) runs it end to end against a server with every format, permissions, overwrite/delete, `minSeq`, audit and the system bucket.
  - **S3 Vectors API:** the `s3vectors` service (2025-07-15), REST-JSON with SigV4 (service `s3vectors`; the body hash is computed when the client does not send it, and the path is encoded twice as for every non-S3 service). It covers vector buckets, indexes (float32, 1–4,096 dimensions, cosine or Euclidean, non-filterable metadata keys), Put/Get/List (with pages and parallel segments)/Delete/QueryVectors with metadata filters (`$eq`, `$ne`, `$gt(e)`, `$lt(e)`, `$in`, `$nin`, `$exists`, `$and`, `$or`), bucket policies, tags and ARNs. boto3's own `s3vectors` client works unchanged (`tests/vectors/run.sh`, CI). Not supported: SSE-KMS vector buckets, the ENHANCED index mode and text queries (ValidationException).
    - **Storage and freshness:** vectors are records in the replicated metadata store (a PutVectors batch is one transaction on a single node), so an acknowledged write is durable and visible from every node, as on AWS. Each node queries an in-memory IVF copy of the index (exact below 20,000 vectors, otherwise probing enough lists to compare at least 20,000). A write also logs its keys and bumps the index generation in the same transaction. Log stamps are hybrid logical (the writer's clock, but after the previous stamp), so a node re-reads only what changed, whatever the clock skew. Every result is rechecked against the stored record, so deleted or overwritten vectors are never returned.
    - **Permissions:** IAM actions `s3vectors:<Operation>` on `arn:aws:s3vectors:<region>:000000000000:bucket/<b>[/index/<i>]`, from user policies and the vector bucket policy. A query that filters or returns metadata also needs `s3vectors:GetVectors`, as on AWS.
    - **Tests:** the DST workload `fs-sim vectors` (CI) runs two nodes with their own caches and clocks (up to 30 s apart, and jumps past the log's keep time) over one store, with random puts, overwrites, deletes, filtered queries and index re-creation. Every query must return exactly the true nearest live vectors (brute force). 20,000 seeds pass: 1.35M queries, half of them on the node that did not take the last write. `--bug frozen-cache` (nodes never refresh) fails every seed. The workload found that wall-clock log stamps lost writes when one node's clock jumped ahead; the stamps are now hybrid logical.
  - **Deviations:**
    - Search vectors are Parquet segments with our own IVF index, not Lance; Parquet keeps the files readable by the same engines as I1 without another large dependency tree.
    - Full-text is our own BM25, not tantivy, so text and vectors live in the same segments.
    - S3 Vectors data lives in the metadata store rather than in Lance files; each node holds an index's vectors in memory for queries, so very large indexes need a disk-backed index (not measured yet), and an open-format export is future work.
    - Two writes to one index that race from nodes whose clocks are more than a minute apart can leave a node missing one of them until it next reloads the index (at most 10 minutes of stamps later). Nodes are expected to run NTP.
    - The built-in embedder is a hashing embedder, not a neural model. Real semantic embeddings come from a local model server through the HTTP embedder, which keeps the server binary small and free of model weights.
- **Track B, I3 (graph, graph-expanded retrieval, MCP server):** done. Graph expansion ships **behind a flag** (opt-in per query), as the exit criterion says, because it helps the internal RAG evaluation overall but costs direct questions some recall (numbers below).
  - **Structural graph:** the search indexer gives each indexed version its edges with its chunks: `references` (Markdown and HTML links, relative paths, `s3://bucket/key` and path-style URLs in the text, and bare paths naming indexed keys), `derived_from` (the object's `x-amz-meta-derived-from`: keys or `s3://` URLs), `tagged` (object → `t:name=value`) and `similar_to` (the 3 nearest objects by mean chunk embedding, cosine ≥ 0.6). Edges are owned by the version that produced them and replaced when it is re-indexed. They are stored as a companion edge file next to each search segment (`seg-N.edges.parquet`: owner, src, dst, kind, weight, provenance), so the edge table is readable by DuckDB or Spark like the rest. `contains` (the prefix tree), `shares_tag` (through tag nodes, at most 64 per tag) and `version_of` (from the live versions) are derived when traversing. Node ids: `o:KEY`, `p:PREFIX/`, `v:KEY@VERSION`, `t:NAME=VALUE`, `e:NAME`.
  - **Traversal API:** `POST /flashscribe/graph/v1/neighbors|path|subgraph` (SigV4); `fsc graph neighbors|path|subgraph`. Every node is checked against live metadata and IAM before it is returned **or traversed through**: an object must exist (not a delete marker) and be readable (`s3:GetObject`), a prefix needs `s3:ListBucket` for it, a version `s3:GetObjectVersion`. A path therefore never passes through an object the caller cannot read. An object whose current version is not the one indexed is shown, but the edges its old content produced are not followed until it is re-indexed. Graph requests are audited like queries.
  - **Graph-expanded retrieval:** `expand: true` (or `{hops, kinds, decay}`) on a search query; `fsc search query ... --expand`. The top 5 hits seed a spreading activation (`score × weight × decay`, each node's share divided by √degree, as in personalised PageRank, so hubs pass little). Expanded objects are merged with the hits by rank score; each carries `via` (the seed and edge kind). They are checked exactly like hits (current indexed version, readable now, within the prefix).
  - **RAG evaluation** (`crates/fs-search/tests/graph_eval.rs`, CI): a generated knowledge base (420 documents: per topic, an overview linking to three detail pages, the details tagged by team, and distractor pages naming the topic), 180 direct questions (answered by a detail page in its own words) and 60 multi-hop questions (naming the topic; answered by the details, which do not share its words). Default expansion (1 hop, decay 0.5): nDCG@10 **0.609 → 0.625** overall; multi-hop recall@10 **0.006 → 0.283** (nDCG 0.094 → 0.214); direct recall@10 **0.989 → 0.939**. Two hops with decay 1 reach 0.483 multi-hop recall but lose more on direct questions. Hence opt-in. The corpus is synthetic and built to have multi-hop structure; evaluation on real corpora is for the design partners.
  - **MCP server:** `POST /flashscribe/mcp` speaks MCP's Streamable HTTP transport (JSON-RPC 2.0, protocol 2025-06-18, with 2025-03-26 and 2024-11-05 also accepted), stateless, answering in JSON, authenticated with SigV4 or `Authorization: Bearer ACCESS_KEY:SECRET_KEY`; `fsc mcp ALIAS` is the stdio bridge for desktop clients. Tools: `list`, `get_object` (ranges, byte cap, text extraction), `search` (rechecked per hit; `expand` too), `graph_neighbors` (neighbours, or a subgraph with `depth`), `sql` (S3 Select over CSV/JSON/Parquet) and `explain_access`; `put_object` only with `FLASHSCRIBE_MCP_WRITES=on`, and then subject to `s3:PutObject`. Object tools run through the same request path as S3 after authentication (`s3_op`), and `explain_access` uses the same policy evaluator (`decide`), so its answer always matches what S3 does. See `docs/mcp.md`.
  - **Tests:** the search DST now also runs graph traversals and expanded queries as root, a limited user and a user with no policy, with contents linking to each other. Every object node must be live, at its current version and readable; no prefix is shown to a user without `s3:ListBucket`; every `references` edge shown must be in its owner's *current* content. 2,000 seeds: 47k graph requests and 195k nodes and edges checked, with 0 violations. Following stale edges (a deliberate mutation) fails two seeds in three, and `--bug skip-recheck` fails every seed. `tests/search/run.sh` covers links, lineage, shared tags, a limited user's neighbours, paths and expansion, and an overwrite dropping links, end to end. MCP: `mcp_*` request tests and `tests/mcp/run.sh` (CI).
  - **Deviations:** the graph is stored as Parquet edge files beside the search segments rather than two Iceberg tables registered in the catalog (the files have the Iceberg schema, `segment::edges_iceberg_schema`, but are not registered yet). There is no SQL endpoint over the edge table; `sql` in MCP is S3 Select over an object. The registry listings (official MCP registry, Smithery, Glama) are a publishing step, not done.
- **Track B, I4 (promptObject, agent memory, LLM graph with cost governor, GNN reranker):** built and tested. The exit criterion (design-partner evaluations) is outside the code. The GNN reranker ships **opt-in**, because on the internal evaluation it does not beat the plain expansion (numbers below).
  - **Model and cost governor:** the server calls one OpenAI-compatible chat endpoint (`FLASHSCRIBE_LLM_ENDPOINT`, `_MODEL`, `_TOKEN`). Nothing is sent anywhere without it. Every call is charged to a bucket. A bucket without a budget (`fsc ai budget ALIAS/BUCKET --tokens-per-day N [--max-tokens-per-call N]`) makes no calls. A call first reserves its worst case (prompt characters ÷ 4 + `max_tokens`). The reservation is refused (429 `AIBudgetExceeded`) when it is over the per-call cap or would pass the day's budget. Once the model answers, the reservation is settled to the usage the model reports; a failed call releases it. Usage is kept per bucket, UTC day and node, summed by `ai/status` (`fsc ai status`).
  - **promptObject:** `POST /flashscribe/ai/v1/prompt-object` (`fsc ai prompt`, MCP `prompt_object`) reads the object (or version) through the S3 GET path as the caller, so authorization and encryption behave as for S3. Only after a successful read is anything sent. Text is extracted like the search tier does (PDF, Office, HTML...). When it does not fit the prompt budget (48k characters), the most relevant 200-word passages for the question are chosen by hybrid search over a throwaway index, then sent in document order. The answer cites passages as `[n]`, and the response gives each passage's character range. The call is audited in the search audit chain with a SHA-256 of the prompt, not the prompt.
  - **Agent memory:** memories are ordinary JSON objects, `NAMESPACE/mem-<ms>-<rand>.json`, so IAM, versioning, replication, lifecycle and the index apply to them as to any object. `memory/remember` writes one; `memory/forget` deletes one. `memory/recall` searches the namespace (the bucket needs search) with the per-hit recheck, then reranks by `(0.5 + 0.5 × importance) × 0.5^(age / half-life) / (rank + 1)`. `memory/consolidate` asks the model to merge up to 50 memories into one. The new memory carries `x-amz-meta-derived-from` naming its sources, so the graph shows its lineage. With `deleteOriginals` the sources are deleted. Every operation runs as the caller through the S3 request path. A user limited to `agents/alice/*` can neither write nor recall anything else. MCP: `recall` always; `remember` and `forget` only with `FLASHSCRIBE_MCP_WRITES=on`.
  - **Tests:** request tests with a fake model cover:
    - the governor: no budget, the per-call cap, an exhausted day (429 and refusals counted), a failed call releasing its reservation, `ai/status` sums and a new day;
    - promptObject: denied users and anonymous callers are refused before the model is called, and the model never receives text the caller may not read;
    - memory with a limited user: remember, recall and forget;
    - consolidate: the merged memory, `derived-from`, deleted originals, and a denied user.
    `tests/ai/run.sh` (CI) does the same end to end through `fsc` and `fsc mcp` against a fake OpenAI-compatible server. It also checks the bearer token and model name sent, and that a secret object's text never appears in any request to the model. See `docs/ai.md`.
  - **LLM graph:** opt-in per bucket and key prefix (`aigraph/enable|disable|status`, `fsc graph llm enable ALIAS/BUCKET PREFIX...`); search must be on, since it extends the search graph. After each search pass, the indexer sends the text of indexed objects under the prefixes that have no extraction for their indexed version (at most `maxObjectsPerPass`, default 8, per pass; the first 12k characters) to the model through the bucket's cost governor. The model is asked for named entities and the relations between them as JSON. The answer is only parsed: at most 32 entities and 48 relations, names case-folded and capped at 80 characters, relations only between listed entities; the system prompt tells the model the document is data. The extraction is stored in system metadata with the version and ETag it came from, and joins the graph as a separate **layer** owned by the key: `mentions` (`o:KEY` → `e:NAME`) and `relates` (`e:A` → `e:B`), provenance `llm:<model>`. Re-indexing the key drops the layer, and the next pass extracts the new version; a restarted node re-attaches stored extractions that still match. The graph's rule applies unchanged: an edge is followed only if the object it came from is readable by the caller and current, so a user never learns what only an object they cannot read says (a relation between two entities included). Without a budget, or once the day's is spent, the pass stops and `status` says why (`lastError`); it resumes when the budget allows. Objects outside the prefixes never reach the model.
  - **GNN link model:** a one-layer GraphSAGE-style encoder (`fs_search::gnn`, no ML dependency): `z = W·[x; mean of neighbours' x]` over the objects' mean chunk embeddings, with the graph's object–object edges plus chains through shared tags and entities. A pair's score is `β·(x_u·x_v) + z_u·z_v + b`, trained by link prediction (binary cross-entropy, one sampled negative per edge, the edge itself left out of both neighbour means while it is scored, L2, deterministic seed). It is trained per bucket on demand and retrained at most once a minute, off the request thread. Two uses: `rerank: "gnn"` in `expand` reorders the expanded objects by predicted affinity to the seeds (scaled to the mean affinity, so expansions keep their size); `POST /flashscribe/graph/v1/suggest` (`fsc graph suggest ALIAS/BUCKET/KEY`) lists objects not yet linked to a key that the model predicts are related, flagging near duplicates (cosine ≥ 0.98). Suggestions are checked like any graph node.
  - **GNN evaluation:** on held-out links of a two-cluster graph (the unit test), AUC is **0.76** for the trained model against **0.739** for feature similarity alone. On the RAG evaluation above, reranking 1-hop expansions with the GNN gives nDCG@10 **0.594** overall (plain expansion 0.625, no expansion 0.609) and multi-hop recall@10 **0.078** (plain 0.283): the synthetic corpus's links are already exact, so learned affinity moves good expansions out of the top 10. Hence opt-in, with the evaluation in CI so a better model can be shown to help before it becomes a default.
  - **LLM graph and GNN tests:** a request test with a fake model checks no calls without a budget (`lastError` set), extraction once the budget allows, no re-extraction, `other/` never sent, a limited user's view of entity neighbours, an overwrite replacing the extraction, and disable removing the layer. `tests/ai/run.sh` does the same end to end, and `tests/search/run.sh` covers `suggest` and `--rerank gnn` for root and a limited user. The search DST runs a deterministic model on the whole bucket while the budget runs out and is restored at random, starts traversals at entity nodes, and adds `suggest` and GNN-reranked expansions. Every `mentions` edge shown must name a word in the object's current content. 2,000 seeds pass (47k graph requests, 215k nodes and edges, 34k `mentions` checked); not dropping the layer on re-index (a deliberate mutation) fails 94 of 300 seeds.
  - **Deviations:** budgets are per bucket, not per principal. The worst-case reservation can refuse a call that would have fit. Recall needs search on the bucket rather than a separate memory index. Consolidation is on request (`fsc ai consolidate`), not on a schedule. The LLM graph's entities are names, not resolved identities (no entity linking across spellings), and its extractions are stored in system metadata rather than as Iceberg rows. The GNN is one layer trained on the CPU per node; it is not shared across a cluster's nodes.
- **Deviations from this plan:**
  - Raft is our own deterministic core, not `openraft`. Its async runtime cannot be stepped by the simulator, and the core follows the etcd/raft-rs design.
  - The metadata engine is **redb 5** (not 2.x), behind a fail-stop backend with per-record checksums (see `docs/simulation.md`).
  - M1 already includes conditional writes, flexible checksums, SigV2 and streaming SigV4, which were not in its original scope.
Durations assume **3–4 engineers** working heavily with AI agents (full parity is roughly 2× the scope of the original single-node MVP). Each milestone ends with **exit criteria**, not a date; it is not done until its criteria pass in CI.

**Track A — Core and parity**

| # | Milestone | Duration | Contents | Exit criteria |
|---|---|---|---|---|
| M0 | **Foundations** | 2 wks | Workspace, IO traits, simulator, CI, s3-tests + parity-suite harness, clean-room policy, Apache-2.0, DCO | Simulator runs a KV workload with crash injection; both suites run in CI |
| M1 | **Durable store** | 3 wks | `fs-meta` on redb, PUT/GET/DELETE/LIST, SigV4, fsync discipline | DST: zero lost acked writes over 10k seeds × crash/torn-write faults |
| M2 | **Erasure coding & healing** | 4 wks | EC sets, bitrot, heal scanner, inline objects, multipart (io_uring path moved to an M6 benchmark) | Survives loss of M drives under load (DST and real disks) |
| M3 | **S3 + IAM + WORM** | 5 wks | Versioning, object lock, retention, legal hold, tagging, policies, users/groups/service accounts, presign, CORS, SSE-S3/SSE-C, compression, quotas, lifecycle expiry, S3 Select | s3-tests applicable ≥ 90%; rclone/restic/Veeam-style workloads pass |
| M4 | **Install, console, migration** | 4 wks (parallel with M3) | `flashscribe up`, auto TLS, packaging on all channels, full console, `fsc` CLI, `fsc migrate` + live cutover, events (all targets), Prometheus/audit | Fresh VM to working console in < 5 min; migrate a 1 TB / 10M-object MinIO bucket with versions and IAM, checksum-verified |
| — | **R0 Preview release** | | | 30-day soak started; no open P0/P1 for 2 wks |
| M5 | **Distributed metadata** | 6 wks | Raft ranges, cluster membership, `join` tokens, layout planner, strongly consistent LIST, distributed locking | DST with partitions/clock skew: linearizable metadata; 1-node-loss and 1-rack-loss scenarios pass |
| M6 | **Distributed data + pools** | 5 wks | Cross-node EC, server pools, decommission, rebalance, rolling upgrade, io_uring benchmark (adopt only if it clearly wins, see M2 notes) | Kill any M nodes under `warp` load with zero errors on reads; upgrade with no downtime |
| M7 | **Replication & tiering** | 5 wks | Bucket replication (all modes), site replication, ILM transition to S3/Azure/GCS, batch jobs | Active-active convergence invariant holds in DST; parity suite passes for replication rows |
| M8 | **Enterprise identity & KMS** | 4 wks (parallel with M7) | SSE-KMS (KES API, Vault, cloud KMS), OIDC, LDAP/AD, STS, OPA, operator + Helm, SFTP/FTP, Object Lambda | Parity suite rows green |
| M9 | **Hardening → R1 GA** | 6 wks | Jepsen engagement, fuzzing, perf, docs, 30-day multi-node soak, third-party security audit | Jepsen findings fixed and published; s3-tests ≥ 95%; parity suite 100% of R1 rows |

**Track B — Intelligence tier** (runs in parallel from M2; 1 engineer)

| # | Milestone | Duration | Exit criteria |
|---|---|---|---|
| I1 | Outbox, indexers, watermarks, Iceberg metadata tables + REST catalog, SQL | 4 wks | Metadata queryable from DuckDB/Spark in < 5 s p99; rebuild equals incremental |
| I2 | Extraction, full-text, local embeddings, Lance vectors, hybrid search, authz recheck, `min_seq`, audit, S3 Vectors API | 5 wks | DST: **0** hits for deleted or unauthorised objects; recall@10 ≥ 0.9 at 1M chunks |
| I3 | Structural graph, traversal, graph-expanded retrieval, MCP server | 4 wks | Graph expansion improves an internal RAG evaluation, otherwise it ships behind a flag |
| I4 | (R2) promptObject, agent memory, LLM graph with cost governor, GNN reranker | 8 wks | Design-partner evaluations |

**Timeline:**
- **R0 Preview** in about **4–5 months**: I1–I2 included; I3 is included if it is ready.
- **R1 Parity GA** in about **11–13 months**.
- **R2** in about **15–16 months**.

AI assistance does the most for M3, M4, M7, M8 and Track B, which are large, well-specified surfaces checked by s3-tests and the parity suite. M1, M2, M5, M6 and M9 are bound by correctness evidence, Jepsen and soak time, and the plan doesn't pretend otherwise.

### 9.3 Open decisions
1. ~~`mc admin` wire compatibility~~: **decided**. Flashscribe has its own `fsc` CLI with mc-compatible command names (§3.4).
2. Default embedding model and whether to bundle it in the binary (size vs a zero-config experience).
3. Vector index engine: Lance (open format, interop) vs a custom IVF on our own shards (control).
4. ~~Product name~~: **Flashscribe** (decided); a trademark search is still to do, together with a legal check that "MinIO-compatible" / "MinIO alternative" in docs and SEO pages is acceptable nominative use. The mark never appears in our name, logo or domain.
5. ~~Core licence~~: **decided** (v0.4): Apache-2.0 + DCO, with the Trust Charter (§10.1). BSL/FSL and AGPL were rejected: they read like MinIO's playbook to the users we are courting, and obscurity, not cloud resale, is the threat at this stage.
6. ~~Telemetry~~: **decided** (v0.4): anonymous, **off by default**, announced publicly, with the exact payload documented (§10.6).
7. Foundation: when to apply to a neutral foundation (e.g. a CNCF sandbox), as the charter pledges. Proposed trigger: the R1 GA plus a second maintaining organisation.

### 9.4 Key risks and mitigations
| Risk | Mitigation |
|---|---|
| Data-loss bug destroys credibility | DST from M0, human review of core paths, a long soak, beta labelled clearly, Jepsen before 1.0 |
| AWS / AIStor bundle the same features | Compete on what they can't do: on-prem/air-gapped, Apache-2.0, permission-correct search, open formats |
| RustFS wins the drop-in race | Out-trust it with published correctness evidence, and differentiate with the intelligence tier |
| Scope creep (storage + SQL + vectors + graph) | Strict levels; each index level is a plugin and can be disabled; semantic graph deferred to R2; parity work tracked row-by-row in the parity suite |
| AGPL contamination | Clean-room policy, no MinIO source in agent context, DCO sign-off, provenance notes in PRs |
| Index cost blows up on large buckets | Per-bucket opt-in levels, throttled backfill, cost and throughput shown in the console |
| "MinIO, but alive" is not a moat (v0.4): Pigsty maintains a patched MinIO fork with the console restored; TuxCare sells MinIO patching | Lead with what a fork can't show: published correctness evidence (DST, s3-tests, parity suite, Jepsen) and the migration/cutover tooling, then the AI tier |
| RustFS (~24K stars) and SeaweedFS (~23K) already lead on attention (v0.4) | Don't fight on "also S3": win on migration plus correctness evidence plus the charter, and publish a neutral compatibility scoreboard that includes them (§10.5) |
| AI-washing (v0.4): the README promises an AI data layer that has no code yet | No AI claim on the README or site until one AI feature works end to end (§9.1 amendment, §10.4) |
| The S3 Vectors API changes under us (v0.4) | Version the compatibility layer; track AWS changes in a public matrix, as s3-tests results are published |
| Launch exposes a drop-in failure (v0.4) | §10.3 gaps closed and tested against real compose files before any public launch |
| Bandwidth: releases stop (v0.4) | Fixed public release cadence, co-maintainer by month 4, security fixes on a published SLA (§10.1) |

---

## 10. Release readiness (v0.4)

What the first public release needs, checked against the repository: the project's public commitments, the launch checklist, the drop-in gaps a MinIO swap would hit, the order of the AI work, and distribution work that is engineering.

### 10.1 Trust Charter (decided)
Published in the README and on the site, and treated as product, not boilerplate:

1. The core stays Apache-2.0 forever. Contributions come in under DCO (`scripts/check-dco.sh`, already enforced in CI), not a CLA, so relicensing is not possible in practice.
2. A feature, once free, never moves behind a paywall. That covers the console, OIDC/LDAP/STS, replication, versioning, object lock, lifecycle, KMS, the S3 Vectors API and the MCP server.
3. Official binaries, images and the Helm chart ship for every release, on every channel (§6).
4. Security fixes on a public SLA for the latest two minor versions. **Needs:** a `SECURITY.md` (none exists yet), a private reporting address, and release branches per minor version.
5. A move to a neutral foundation once adoption is meaningful (§9.3, decision 7).

### 10.2 Launch checklist, against the repository

| Item | State (2026-12-06) |
|---|---|
| s3-tests compatibility score, published | Done: 96.6% (652/675) applicable on a full run (2026-12-06; the suite has grown since 620/641); CI gate. Published on the nightly scoreboard (§10.5): 96.1% (539/561) there, with the same test set as the other servers |
| `mc` and `warp` against the server | Done: `mc` S3 commands, `warp mixed` in CI (`tests/distributed/warp.sh`) |
| Migration tool with buckets, objects, versions, policies, users; dry run | Done: `fsc migrate` (resumable, checksum-verified, `--dry-run`), `fsc admin cutover`, `fsc admin iam import` |
| `MINIO_*` variables as aliases | Done |
| Multi-arch binaries, GHCR, Helm chart, Homebrew | Built in `release.yml`, **but no release is tagged**, so none of them can be fetched |
| Docker Hub image, Helm chart on Artifact Hub | Docker Hub: in `release.yml`, pushed when the repository variable `DOCKERHUB_REPOSITORY` and the `DOCKERHUB_USERNAME`/`DOCKERHUB_TOKEN` secrets are set (2026-12-06). Artifact Hub: missing (needs the chart published to a chart repository first) |
| Signed with cosign, SBOMs | Done in `release.yml` (2026-12-06): every release file signed keyless (a Sigstore bundle next to each, one verified in the job), SPDX and CycloneDX SBOMs of the workspace (from `Cargo.lock`; the binaries are built from it), the image signed by digest with BuildKit SBOM and provenance attestations. Runs for the first time on the first tag |
| README quickstart GIF, Trust Charter, honest comparison table, public roadmap | Done except the GIF (2026-12-06): a quickstart (checked against a local server), the Trust Charter, a comparison with MinIO, RustFS, SeaweedFS and Garage that leads with our own maturity gap, the roadmap, telemetry and how to verify a release. The GIF needs a recording of the tagged image |
| Docs site, Discussions, Discord | Missing |
| 3–5 alpha users migrate a real setup | Not started |

### 10.3 Drop-in gaps the compose-file campaign would hit
The best distribution idea is a one-line PR swapping `image: minio/minio` for ours in other projects' compose files. Checked against the code, that swap fails today:

1. ~~**`--console-address` is refused.**~~ **Done.** Almost every MinIO compose file runs `server /data --console-address ":9001"`; `flashscribe server` used to reject unknown flags, so the container exited. It now accepts MinIO's server flags (`crates/fs-server/src/main.rs`, `parse_server`): `--console-address` (or `FLASHSCRIBE_CONSOLE_ADDRESS` / `MINIO_CONSOLE_ADDRESS`) serves the console on that port too, with `/` redirecting to it, and it stays at `/flashscribe/console/` on the S3 port; `--quiet` drops the startup banner; `--json` and `--anonymous` are accepted with no effect; `--flag=value` works; MinIO flags with no equivalent are ignored with a warning; flags that are not MinIO's are still errors. Tested by `crates/fs-server/tests/console_address.rs` (the compose command line, unchanged).
2. ~~**`mc admin` in init containers.**~~ **Done.** Compose files often run a `minio/mc` init container with `mc mb` (plain S3) and `mc admin user add` / `mc admin policy attach` (MinIO's admin protocol, which we decided not to implement, §3.4). **The decision stands**: the swap replaces `minio/mc` with our image and `mc` with `fsc`. The recipe is `docs/minio-compose.md`, applied by `scripts/minio-compose-swap.py`. Running real init scripts showed what `fsc` lacked, now fixed: `alias set` now checks the server as mc does, so `until mc alias set ...` waits for it (`--api` skips the check); `ready ALIAS` and mc's built-in `local` alias (`mc ready local` as a health check); `MC_HOST_<alias>`; mc's global flags; one-letter switches (`mb -p`, `rm -r`) and `--flag=value`; the older forms compose files still use (`config host add`, `policy set`, `admin policy set ... user=NAME`, `ilm add --expiry-days`); `anonymous set-json`; `ilm rule add` twice in one second gave two rules the same ID. One fix is a security fix: `anonymous set download ALIAS/BUCKET/PREFIX` let anyone list the **whole** bucket; listing is now allowed for that prefix only, as with mc. The parity suite's `init_script` scenario runs the common init-script commands with `mc` against MinIO and `fsc` against Flashscribe and compares the outcome (31 steps, matching).
3. ~~**Health checks.**~~ **Done.** `/minio/health/live`, `/ready` and `/cluster` are served, `curl` is in the image, and `mc ready local` works as `fsc ready local`.
4. ~~**Console port expectations.**~~ **Done** with item 1: the console is on 9001 when the compose file says `--console-address ":9001"`.
5. ~~**Found by the exit test: the image itself.**~~ **Done.** (a) A bind mount Docker creates as root (`./data:/data`) made the server exit (`Permission denied`): the image ran as uid 1000, MinIO's runs as root. The image now starts as root, hands an *empty* data directory to uid 1000 and runs the server as that user (`FLASHSCRIBE_RUN_AS`, `crates/fs-server/src/privs.rs`); a data directory holding someone else's files keeps the server root rather than being re-owned. Kubernetes (`runAsUser: 1000`) is unaffected. (b) The image's defaults were `FLASHSCRIBE_ADDRESS`/`FLASHSCRIBE_VOLUMES`, which take precedence over `MINIO_*`, so a compose file's `MINIO_VOLUMES` was ignored; the defaults are now under the `MINIO_*` names. (c) `command: minio server /data` (MinIO's entrypoint accepts the program name) is accepted.

Exit test for §10.3: a corpus of real compose files that use `minio/minio` (taken from public repositories, with their own tests where they have them) runs in CI with only the image line changed, plus the `mc` → `fsc` swap where an init container exists. **In place:** `tests/compose/run.sh` (CI job `compose`) swaps each file in `tests/compose/cases/` with the script, brings it up, waits for health checks and init containers, and checks the result. The five cases cover the shapes seen in MinIO compose files (console port and `mc ready` health check; `mc config host add` / `policy set` init loop; IAM init after `service_healthy`; root-owned bind mount with `MINIO_VOLUMES` and `--quiet --json`; mc's image used without an entrypoint, with `MC_HOST_*`). Four more are taken from public repositories, the MinIO services excerpted unchanged, with the repository, commit and licence in each case's `SOURCE`: Langfuse (MIT), Milvus, databricks/docker-spark-iceberg and Supabase (Apache-2.0). They found four gaps, now closed: Langfuse creates its bucket with `mkdir -p /data/langfuse` before `minio server` under `entrypoint: sh`, so the image now has `minio` and `mc` commands and an empty top-level directory on a drive becomes a bucket at startup (`crates/fs-server/src/adopt.rs`); Milvus uses the older `MINIO_ACCESS_KEY`/`MINIO_SECRET_KEY`, now read; and Langfuse and Supabase use Chainguard's images, Milvus its own mirror, which the swap script now matches; and the Spark quickstart keeps its `mc` container running (`tail -f /dev/null`), which the Flashscribe image's server health check marked unhealthy, so converted `mc` services with no health check of their own now get `healthcheck: {disable: true}`, as mc's image has none.

### 10.4 Track B re-ordered: the first AI slice
The AI wedge (S3 Vectors API, MCP server, auto-indexing) maps onto Track B, but in a different order from I1→I4. The new order puts the cheapest demonstrable feature first:

| # | Slice | Depends on | Why first |
|---|---|---|---|
| **B1** | **S3 Vectors-compatible API** (vector buckets, indexes, `PutVectors`, `QueryVectors` with metadata filters), on Lance; authority check per hit | Vector index + §4.4 step 3 | Client-supplied vectors: no extraction, no model. One AWS SDK script running unchanged on-prem is the AI launch demo |
| **B2** | **MCP server** with `list`, `get_object`, `put_object` (policy-gated), `explain_access`, then `search` once B1/B3 exist; listed in the official MCP registry, Smithery, Glama | IAM only, for the first tools | Agents reach the store with zero indexing; directory listings are free distribution |
| **B3** | Outbox, watermarks, L0 metadata tables + Iceberg REST catalog (old I1) | The outbox | Foundation for automatic indexing |
| **B4** | L1–L3 auto-indexing, hybrid search, `min_seq` (old I2) | B1, B3 | "Your objects become searchable" without a pipeline |
| **B5** | Graph, graph-expanded retrieval (old I3); then R2 items (old I4) | B4 | Unchanged |

The exit criteria of the old I1–I3 carry over to B3–B5; B1's is "boto3 S3 Vectors examples run unchanged; DST: **0** vector hits for deleted or unauthorised objects". LangChain, LlamaIndex and Haystack integrations follow B1/B2, with PRs to their docs.

### 10.5 Product work that is distribution
Several distribution ideas are engineering tasks and belong in the plan:

- **Public compatibility scoreboard:** run the pinned s3-tests nightly against Flashscribe, RustFS, SeaweedFS, Garage and the last MinIO community release, and publish the table. **Built (2026-12-06):** `.github/workflows/scoreboard.yml` runs nightly. Each server runs from its own image or release with default settings, set up by `tests/s3-compat/scoreboard/run.sh`. The results go through `tests/s3-compat/run.sh` with `S3TESTS_PROFILE=scoreboard`, which uses the same test set for every server: it leaves out lifecycle expiration and SSE-C, which need test-only settings. Owner IDs are read back from each server. On a server without ListObjectVersions, the fixture's cleanup falls back to ListObjectsV2. `build_page.py` publishes a static page to GitHub Pages at `/scoreboard/`. The page has a summary, a table by feature, the list of tests Flashscribe fails that another server passes, and the method. Every test's outcome is in `scoreboard.json`. Publishing needs Pages switched on (Settings → Pages → Source: GitHub Actions).
- **Reproducible benchmarks:** one `make bench` (warp plus `scripts/bench/`) on any machine, with competitors invited to send tuning. Publish nothing that cannot be reproduced.
- **Public DST dashboard**: seeds run, invariants, canaries caught.
- **Meet developers in their CI:** a Testcontainers module (Java, Go, Python, Node) and a `setup-flashscribe` GitHub Action. **The Action is built (2026-12-06):** `actions/setup` (`uses: flashscribe/flashscribe/actions/setup@<tag>`). It installs a release with checksum verification, starts the server, creates buckets (plain or versioned), and can export the `AWS_*` environment. The CI job `setup-action` tests it, including with the AWS CLI. A Marketplace listing needs the action in a repository of its own (`action.yml` at the root); that is a copy, to do at R0. **The Testcontainers modules are built too (2026-12-06):** `testcontainers/{python,go,java,node}`. Their method names copy each language's MinIO module, they wait for `/health/ready`, and they create plain or versioned buckets with `fsc` inside the container, so the modules depend on no S3 SDK. The CI job `testcontainers` runs each suite against the image built from the commit. Publishing to PyPI, Maven Central and npm, and listing on testcontainers.com, waits for R0. The MinIO modules also run Flashscribe's image unchanged, since it accepts MinIO's variables and health path.
- **One-click templates:** Coolify, Dokploy, CapRover, Unraid, TrueNAS, CasaOS, Proxmox community scripts.
- **Integration guides** tested in CI where practical: Velero, Loki/Mimir/Tempo, Iceberg + Trino, Spark, restic (already tested), Nextcloud, GitLab, Harbor.
- **Playground:** a browser sandbox (Killercoda or Codespaces) on the single-node image.
- **Contributor flywheel:** 20 labelled good-first-issues; areas outside the storage path (console, `fsc`, docs, integrations) are where outside contributions are safe under the review rules of §7.

**Distribution gate:** §10.3 closed, R0 tagged on every channel, the scoreboard live, and 5 compose-file PRs merged.

### 10.6 Telemetry
Opt-in, off by default, anonymous, announced publicly. `fsc admin telemetry show` prints the exact payload before anything is sent: version, OS/arch, node and drive counts, capacity bucket (rounded), enabled features, and `fsc migrate` completions (counts only). No bucket or object names, no addresses, no credentials. Off entirely in air-gapped mode (§5). It counts running deployments, alongside a self-reported "who uses this" list.

**Built (2026-12-06).** `FLASHSCRIBE_TELEMETRY=on` plus `FLASHSCRIBE_TELEMETRY_URL` (the collector; there is no default, so turning it on is always an explicit choice of destination) and `FLASHSCRIBE_TELEMETRY_INTERVAL` (seconds, a day by default). The report (`crates/fs-s3/src/handler/telemetry.rs`, schema 1): a random deployment id, version, OS, CPU architecture, node and drive counts, capacity rounded to a range (`<1TiB` … `>=1000TiB`), the names of features in use, and completed `fsc migrate` runs into the deployment (`fsc migrate` reports a completion to the target's admin API, best effort; dry runs do not count). `fsc admin telemetry show ALIAS` prints the exact report whether or not sending is on, plus the last send and its error. In a cluster only the coordinator sends. The first report waits a minute, so a server that starts and stops sends nothing. Tests: unit tests for the settings and the capacity rounding; `tests/telemetry/run.sh` (CI job `ops`) checks that nothing reaches a local collector by default, that `on` without a URL refuses to start, that reports match `show` and contain no bucket, object or user names and no addresses, that a migration is counted and a dry run is not, and that a collector that is down is recorded while the server keeps serving. Deviation: there is no project collector yet, so the URL is the operator's; the plan's air-gapped mode is covered by telemetry being off unless a URL is given.
