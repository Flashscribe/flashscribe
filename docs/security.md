# Security model

This is the starting point for a security review (M9's third-party audit). It covers what Flashscribe trusts, how each boundary is enforced, where the code is, and the weaknesses we already know about. To report a vulnerability, see [SECURITY.md](../SECURITY.md).

## Trust boundaries

| Boundary | Who is on the other side | Enforced by | Code |
|---|---|---|---|
| S3 API (`:9000` by default) | Any network client | SigV4 (header, presigned, streaming chunks and trailers), SigV2, POST policy forms; then IAM policies, bucket policies, ACLs, or OPA | `crates/fs-s3/src/auth.rs`, `handler/authz.rs`, `crates/fs-iam/` |
| STS (same port, `POST /` with `Action`) | Users and federated identities | Signed AssumeRole; OpenID Connect ID tokens (signature, issuer, audience, expiry); LDAP bind as the user; TLS client certificates | `handler/sts.rs`, `oidc.rs`, `ldap.rs` |
| Admin API (`/flashscribe/admin/v1/...`, same port) | Administrators | SigV4; each operation needs its `admin:` action (`admin:ServerInfo`, `admin:Decommission`...), which the root user always has | `handler/admin.rs` |
| Console (`/flashscribe/console/`) | Browsers | The assets are public; the browser signs every S3 and admin request itself with the user's keys | `handler/console.rs` |
| Node to node: storage RPC (`/flashscribe/storage/v1`) | Other cluster members | HMAC-SHA256 under the cluster transport key over the operation and body hash; requests more than 60 s old or ahead are refused | `crates/fs-server/src/storage.rs` |
| Node to node: Raft messages (`/flashscribe/cluster/v1/msg`) | Other cluster members | HMAC-SHA256 under the cluster transport key over the message batch | `crates/fs-server/src/cluster.rs` |
| Joining a cluster | A new node | Join token: HMAC-SHA256 under the cluster secret, with an expiry; rotating the secret revokes outstanding tokens | `crates/fs-cluster/src/token.rs` |
| Replication and site replication targets | Another cluster or MinIO | The remote's own S3 credentials, stored on the source | `handler/replicate.rs`, `handler/site.rs` |
| KMS (KES, Vault, AWS, GCP, Azure) | The key service | Mutual TLS (KES), tokens or AppRole (Vault), SigV4 (AWS), OAuth (GCP, Azure) | `crates/fs-s3/src/kms.rs`, `crates/fs-server/src/kms.rs` |
| Event targets, Object Lambda, OPA | Services the operator configured | Each service's own authentication (bearer tokens, TLS client certificates) | `crates/fs-server/src/notify/`, `lambda.rs`, `opa.rs` |
| SFTP (`--sftp`) and FTP (`--ftp`) | Any network client | Access key and secret, or an LDAP name and password; each operation is then an S3 request signed as that user | `crates/fs-server/src/sftp.rs`, `ftp.rs`, `bridge.rs` |
| Drives | The local operating system | Files are trusted to the OS; every shard block carries a hash (bitrot), metadata records carry checksums | `crates/fs-ec/`, `crates/fs-meta/` |

## Mechanisms

- **Authentication.** Signatures are compared in constant time. Presigned SigV4 URLs are valid for at most 7 days, and request dates must be within 15 minutes of the server's clock. Temporary credentials need their session token. They end when they expire, when they are revoked, or when their parent user is disabled or removed.
- **Authorization.** An explicit Deny in any applicable policy wins. Without an Allow, the request is refused. Bucket policies and ACLs can grant access to anonymous users. With OPA configured, OPA decides for every identity except the root user.
- **Encryption at rest.**
  - Every encrypted object version has its own random 256-bit data key. The data key is sealed with AES-256-GCM under a key-encryption key bound to the bucket and object name. For SSE-S3 and SSE-KMS that key comes from the KMS. For SSE-C it comes from the customer's key, which is never stored, only a salted MAC of it. Requests carrying a customer key are refused unless the server answers over HTTPS (`FLASHSCRIBE_SSE_C_OVER_HTTP=on` allows them behind a TLS-terminating proxy).
  - Content is authenticated (format 2). It is cut into 64 KiB packages, each sealed with AES-256-GCM: a random nonce, the ciphertext and a tag (28 bytes per package). Each part has its own subkey, derived from the data key and the part number. Each package's associated data holds its position in the part and whether it is the part's last. A changed, reordered, truncated or transplanted package fails to decrypt, and the read stops with an error. Range reads decrypt and verify only the packages they cover.
  - The content format is part of the sealed data key's associated data, so editing the metadata cannot downgrade an object to the unauthenticated format.
  - Code: `crates/fs-s3/src/sse.rs` and `handler/encrypt.rs`; tamper tests in `request_tests.rs` (`encrypted_content_is_authenticated`).
- **Encryption in transit.** TLS is built in (rustls), configured from a certs directory or ACME. It is optional on every port, including between nodes.
- **Memory safety.** `unsafe` is forbidden in every crate of the workspace (`[workspace.lints]`). Dependencies use `unsafe` where they must (cryptography, erasure coding, the async runtime).

## Evidence

- **Deterministic simulation** (`fs-sim`, `docs/simulation.md`): disk faults, crashes, partitions and clock skew, with invariants checked: linearizable metadata, no lost acknowledged writes, and replication that converges. CI runs thousands of new seeds per build.
- **Jepsen-style test** (`tests/jepsen/`): real processes are killed and paused while clients make conditional writes; every key's history is checked for linearizability. CI runs three new seeds per build.
- **Fuzzing** (`fuzz/`): whole signed S3 requests through the service, the text parsers (policies, SQL, XML configurations, dates, ranges) and the binary decoders (stored records, Raft commands, node messages, shard headers). CI runs libFuzzer on each target for five minutes.
- **Request tests** (`crates/fs-s3/src/handler/request_tests.rs`) pin down the security-relevant decisions: authorization, ACLs, policies, object lock and encryption.
- **Supply chain**: cargo-deny checks RustSec advisories, licenses and crate sources on every build (`deny.toml`).

## Known weaknesses and open questions

These are deliberate trade-offs or open items. The review should look at each one.

1. **IAM secrets are stored in plaintext** in the replicated metadata, on the server's own drives (as MinIO stores them, unencrypted when no KMS is configured). Anyone who can read the drives can read the keys. Encrypting them under the KMS is planned.
2. **The built-in KMS key comes from the environment** (`FLASHSCRIBE_KMS_SECRET_KEY`). Anyone who can read the process environment can decrypt SSE-S3 objects. External KMSs avoid this.
3. **Traffic between nodes is plaintext unless TLS is configured.** It is authenticated (HMAC), but anyone on the network path can read object data and metadata. Raft messages carry no timestamp. A replayed old message is authenticated, and Raft is expected to ignore it by term and index. That reasoning should be reviewed.
4. **SigV2 is accepted** (header and presigned), for compatibility with old clients, as MinIO does. SigV2 presigned URLs have no 7-day cap.
5. **Object Lambda input URLs are signed with the root credentials.** Each URL names one object version and expires in an hour, but whoever holds it can read that version, and the audit log shows the root user as the reader.
6. **The console keeps credentials in the browser** (session storage) and signs requests there. Its assets are public and served with a strict Content-Security-Policy (scripts from the server only), but any XSS in the console would expose the keys.
7. **The admin API shares the S3 port.** It can only be separated by network policy, not by configuration.
8. **Rate limiting and lockout are absent.** Failed signatures, LDAP binds and SFTP/FTP logins are not throttled, beyond SSH's one-second delay after a failed attempt.
9. **Limits of content authentication.**
   - Objects encrypted before format 2 (AES-256-CTR, no authentication) stay readable and stay unauthenticated until rewritten. A `reencrypt` batch job (`fsc batch generate ALIAS reencrypt`) rewrites SSE-S3 and SSE-KMS versions in place, keeping version ids, ETags and metadata; SSE-C versions need their customer key, so the client rewrites them by copying each object onto itself. The record's `sse-format` system metadata tells them apart.
   - Rollback is not detected. Someone who can write to the drives can put back an older state of the same version, including its metadata.
   - A multipart object's part list is not authenticated. Reordering parts is detected (part numbers are bound into the subkeys and must increase), but removing whole parts from the record is not.
   - Unencrypted objects are protected against bitrot (unkeyed BLAKE3 per shard block), not against deliberate tampering.

## Out of scope for the code review

- The operating system, the container runtime and Kubernetes RBAC around the operator. The operator needs the rights its ClusterRole grants in `deploy/operator/operator.yaml`.
- MinIO, KES, Vault and the cloud KMSs. They are reached only over their documented APIs.
