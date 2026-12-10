//! `flashscribe`: the server binary.
//!
//! ```text
//! flashscribe server [--address HOST:PORT] DRIVE...
//! ```
//!
//! Each `DRIVE` is a directory (one per physical drive). MinIO's ellipsis
//! syntax is accepted: `/mnt/disk{1...4}/data` expands to four drives.
//! All drives form one erasure set; parity is picked from the set size
//! (1: none, 2-3: 1, 4-5: 2, 6-7: 3, 8+: 4).
//!
//! ```text
//! flashscribe up [DRIVE...]     # set up credentials, TLS and a service, and start
//! flashscribe version
//! ```
//!
//! Configuration (environment; `MINIO_*` names are accepted as aliases so
//! existing deployments can switch with minimal changes):
//!
//! | Variable | Default |
//! |---|---|
//! | `FLASHSCRIBE_ROOT_USER` / `MINIO_ROOT_USER` / `MINIO_ACCESS_KEY` | `minioadmin`, as MinIO (with a warning) |
//! | `FLASHSCRIBE_ROOT_PASSWORD` / `MINIO_ROOT_PASSWORD` / `MINIO_SECRET_KEY` | `minioadmin`, as MinIO (with a warning) |
//! | `FLASHSCRIBE_ACCESS_KEYS` | bootstrap users as `access:secret` pairs, comma-separated, created with the `readwrite` policy (manage users with `fsc admin user ...`) |
//! | `FLASHSCRIBE_KMS_SECRET_KEY` / `MINIO_KMS_SECRET_KEY` | unset: SSE-S3 refused (SSE-C works). `NAME:BASE64` of a 32-byte master key |
//! | `FLASHSCRIBE_VOLUMES` / `MINIO_VOLUMES` | drives, space-separated (when none are given as arguments) |
//! | `FLASHSCRIBE_ADDRESS` / `MINIO_ADDRESS` | `127.0.0.1:9000` (`:9000` means all interfaces) |
//! | `FLASHSCRIBE_RUN_AS` | unset; started as root, run as this user after handing it the drives (empty ones only; drives holding someone else's data keep the server root). The images set `flashscribe` |
//! | `FLASHSCRIBE_CONSOLE_ADDRESS` / `MINIO_CONSOLE_ADDRESS` | unset; also serve the console (and the API it calls) there, `/` redirecting to it (`--console-address :9001`). The console stays on the S3 port too |
//! | `FLASHSCRIBE_MCP_WRITES` | `off`; `on` offers the MCP server's `put_object` tool (`/flashscribe/mcp`; writes still need `s3:PutObject`) |
//! | `FLASHSCRIBE_LLM_ENDPOINT` | unset; an OpenAI-compatible chat endpoint (`/v1/chat/completions`) for the AI features (prompt-object, memory consolidation, the LLM graph); nothing is sent anywhere without it |
//! | `FLASHSCRIBE_LLM_MODEL` | `default`; the model name sent to it |
//! | `FLASHSCRIBE_LLM_TOKEN` | unset; its bearer token |
//! | `FLASHSCRIBE_CERTS_DIR` / `MINIO_CERTS_DIR` | `~/.flashscribe/certs` or `~/.minio/certs` if they hold `public.crt` + `private.key`: TLS (reloaded on change) |
//! | `FLASHSCRIBE_REGION` / `MINIO_REGION` | `us-east-1` |
//! | `FLASHSCRIBE_DOMAIN` / `MINIO_DOMAIN` | unset (path-style only) |
//! | `FLASHSCRIBE_PROMETHEUS_AUTH_TYPE` / `MINIO_PROMETHEUS_AUTH_TYPE` | `jwt`: scrapes need the bearer token from `fsc admin prometheus generate`; `public`: no token |
//! | `FLASHSCRIBE_NOTIFY_WEBHOOK_ENDPOINT_<ID>` / `MINIO_NOTIFY_WEBHOOK_ENDPOINT_<ID>` | bucket event target `arn:minio:sqs::<ID>:webhook` (`..._AUTH_TOKEN_<ID>`, `..._ENABLE_<ID>=off`) |
//! | `FLASHSCRIBE_ACME_DOMAINS` | unset; comma-separated names: certificates from ACME (Let's Encrypt by default) into the certs dir, renewed automatically (`--acme-domain`) |
//! | `FLASHSCRIBE_ACME_EMAIL` / `_DIRECTORY` / `_HTTP_ADDRESS` / `_CA` | contact email; directory URL; HTTP-01 listener (`:80`); extra CA for the ACME server |
//! | `FLASHSCRIBE_CLUSTER_METADATA` | `off`; `on` (cluster mode, M6 preview): object metadata on the cluster's Raft ranges and one erasure set over every node's drives |
//! | `FLASHSCRIBE_CLUSTER_SECRET` | unset; a shared secret (16+ characters) from which the cluster id and secret derive: nodes join without a token, and the node whose `--advertise` URL is the join peer creates the cluster (for Kubernetes) |
//! | `FLASHSCRIBE_CLUSTER_JOIN_PEER` | unset; the member to join through (`--join-peer`) |
//! | `FLASHSCRIBE_LAMBDA_WEBHOOK_ENABLE_<ID>` / `MINIO_LAMBDA_WEBHOOK_ENABLE_<ID>` | Object Lambda `arn:minio:s3-object-lambda::<ID>:webhook` (`..._ENDPOINT_<ID>`, `..._AUTH_TOKEN_<ID>`, `..._CLIENT_CERT_<ID>`/`..._CLIENT_KEY_<ID>`) |
//! | `FLASHSCRIBE_SFTP_ADDRESS` | unset; serve SFTP there (`--sftp address=:8022`) |
//! | `FLASHSCRIBE_SFTP_HOST_KEY` | unset (an ed25519 key made on first start, kept in the store); an OpenSSH private key file (`--sftp ssh-private-key=FILE`) |
//! | `FLASHSCRIBE_FTP_ADDRESS` | unset; serve FTP there (`--ftp address=:8021`) |
//! | `FLASHSCRIBE_FTP_PASSIVE_PORTS` | any free port; passive data ports, `FROM-TO` (`--ftp passive-port-range=`) |
//! | `FLASHSCRIBE_FTP_FORCE_TLS` / `_PUBLIC_IP` | `off`: refuse logins before `AUTH TLS`; the address announced for passive mode (behind NAT) |
//! | `FLASHSCRIBE_CLUSTER_NODES` | `1`; nodes whose drives make up the erasure set (the layout is created when that many have registered; `--cluster-nodes`) |
//! | `FLASHSCRIBE_CLUSTER_REPLICAS` | `5`; voters per metadata range, at most the node count and odd (5 survives two nodes down at once; 3 below 5 nodes) |
//! | `FLASHSCRIBE_CLUSTER_CACHE_MB` | `256`; metadata range state kept in memory per node; idle ranges beyond it are dropped from memory and reloaded from disk on use |
//! | `FLASHSCRIBE_CLUSTER_DEAD_SECS` | `10`; seconds a node may be unreachable before its metadata replicas move to other nodes |
//! | `FLASHSCRIBE_CLUSTER_RESTART_GRACE_SECS` | `120`; how long the other nodes wait for a node that announced a restart (`fsc admin update` and `rollback`) before moving its replicas |
//! | `FLASHSCRIBE_CLUSTER_SPLIT_KEYS`, `FLASHSCRIBE_CLUSTER_MERGE_KEYS` | `1024`, `128`; a metadata range splits at that many keys; adjacent ranges merge below the second |
//! | `FLASHSCRIBE_CLUSTER_MERGES` | `on`; `off` never merges ranges |
//! | `FLASHSCRIBE_CLUSTER_TRACE` | `off`; `on` logs range events (splits, merges, replica moves) |
//! | `FLASHSCRIBE_COMPRESSION_ENABLE` / `MINIO_COMPRESSION_ENABLE` | `off`; `on` compresses new objects (LZ4, by 1 MiB block) |
//! | `FLASHSCRIBE_COMPRESSION_EXTENSIONS` / `MINIO_COMPRESSION_EXTENSIONS` | `.txt,.log,.csv,.json,.tar,.xml,.bin` (empty with empty MIME types: everything) |
//! | `FLASHSCRIBE_COMPRESSION_MIME_TYPES` / `MINIO_COMPRESSION_MIME_TYPES` | `text/*,application/json,application/xml,binary/octet-stream` |
//! | `FLASHSCRIBE_COMPRESSION_ALLOW_ENCRYPTION` / `MINIO_COMPRESSION_ALLOW_ENCRYPTION` | `off`; `on` also compresses encrypted objects |
//! | `FLASHSCRIBE_AUDIT_WEBHOOK_ENDPOINT` / `MINIO_AUDIT_WEBHOOK_ENDPOINT` | unset; when set, every request is posted there as a JSON audit record |
//! | `FLASHSCRIBE_AUDIT_WEBHOOK_AUTH_TOKEN` / `MINIO_AUDIT_WEBHOOK_AUTH_TOKEN` | sent as the `Authorization` header to the audit webhook |
//!
//! Status (M4): one erasure set per node, with IAM users, groups, policies
//! and service accounts (admin API at `/flashscribe/admin/v1/`). Disk and metadata I/O are blocking
//! syscalls run under `tokio::task::block_in_place`, so they do not stall
//! other requests scheduled on the same worker.

mod acme;
mod adopt;
mod audit;
mod bridge;
mod cluster;
mod drives;
mod ftp;
mod identity;
mod kms;
mod notify;
mod otel;
mod perf;
mod privs;
mod sftp;
mod storage;
mod telemetry;
mod tls;
mod up;
mod update;

use std::convert::Infallible;
use std::process::ExitCode;
use std::sync::Arc;

use fs_core_io::real::{OsEntropy, RealClock, StdDisk};
use fs_s3::{Credentials, S3Config, S3Service};
use fs_store::{ObjectStore, StoreConfig};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;

const VERSION: &str = env!("CARGO_PKG_VERSION");
const USAGE: &str = "usage:\n  flashscribe up [DRIVE...] [--address HOST:PORT] [--domain NAME] [--no-tls] [--no-service] [--yes]\n                 set up and start a server (credentials, TLS, service unit)\n  flashscribe server [--address HOST:PORT] [--console-address HOST:PORT] [--certs-dir DIR] DRIVE...\n                 run a server (default address 127.0.0.1:9000; DRIVE may use /disk{1...4})\n                 MinIO's --quiet, --json and --anonymous are accepted; its other flags are ignored with a warning\n                 cluster mode: [--cluster-init | --join TOKEN --join-peer URL] [--advertise URL]\n                               [--rack NAME] [--cluster-dir DIR] [--cluster-ca FILE]\n                 certificates over ACME: --acme-domain NAME[,NAME] [--acme-email E] [--acme-http :80]\n                               [--acme-directory URL] [--acme-ca FILE]\n                 file transfer: --sftp address=:8022 [--sftp ssh-private-key=FILE]\n                               --ftp address=:8021 [--ftp passive-port-range=30000-40000] [--ftp force-tls=on]\n  flashscribe version";

/// Expands MinIO-style ellipses: `a{1...3}b` -> `a1b a2b a3b` (nested left to right).
fn expand(arg: &str) -> Result<Vec<String>, String> {
    let Some(open) = arg.find('{') else {
        return Ok(vec![arg.to_string()]);
    };
    let close = arg[open..]
        .find('}')
        .map(|i| i + open)
        .ok_or_else(|| format!("unclosed {{ in {arg}"))?;
    let inner = &arg[open + 1..close];
    let (a, b) = inner
        .split_once("...")
        .ok_or_else(|| format!("expected {{N...M}} in {arg}"))?;
    let width = if a.starts_with('0') && a.len() > 1 {
        a.len()
    } else {
        0
    };
    let (a, b): (u64, u64) = (
        a.parse().map_err(|_| format!("bad range in {arg}"))?,
        b.parse().map_err(|_| format!("bad range in {arg}"))?,
    );
    if a > b || b - a > 1023 {
        return Err(format!("bad range in {arg}"));
    }
    let mut out = Vec::new();
    for i in a..=b {
        let piece = format!("{}{i:0width$}{}", &arg[..open], &arg[close + 1..]);
        out.extend(expand(&piece)?);
    }
    Ok(out)
}

fn env(names: &[&str]) -> Option<String> {
    names
        .iter()
        .find_map(|n| std::env::var(n).ok().filter(|v| !v.is_empty()))
}

/// The root user, and bootstrap users from `FLASHSCRIBE_ACCESS_KEYS`.
fn credentials() -> Result<((String, String), Credentials), String> {
    let mut creds = Credentials::default();
    // MINIO_ACCESS_KEY / MINIO_SECRET_KEY: MinIO's names before 2021, still
    // in compose files (Milvus's, for one).
    let user = env(&[
        "FLASHSCRIBE_ROOT_USER",
        "MINIO_ROOT_USER",
        "MINIO_ACCESS_KEY",
    ]);
    let pass = env(&[
        "FLASHSCRIBE_ROOT_PASSWORD",
        "MINIO_ROOT_PASSWORD",
        "MINIO_SECRET_KEY",
    ]);
    let root = match (user, pass) {
        (Some(u), Some(p)) => {
            if p.len() < 8 {
                return Err("FLASHSCRIBE_ROOT_PASSWORD must be at least 8 characters".into());
            }
            (u, p)
        }
        (None, None) => {
            eprintln!(
                "WARNING: using the default credentials minioadmin:minioadmin (as MinIO).\n         Set FLASHSCRIBE_ROOT_USER and FLASHSCRIBE_ROOT_PASSWORD for anything but local testing."
            );
            ("minioadmin".to_string(), "minioadmin".to_string())
        }
        _ => {
            return Err(
                "set both FLASHSCRIBE_ROOT_USER and FLASHSCRIBE_ROOT_PASSWORD (or neither)".into(),
            );
        }
    };
    if let Some(extra) = env(&["FLASHSCRIBE_ACCESS_KEYS"]) {
        for pair in extra.split(',').filter(|p| !p.trim().is_empty()) {
            let (ak, sk) = pair
                .trim()
                .split_once(':')
                .ok_or("FLASHSCRIBE_ACCESS_KEYS entries must be access:secret")?;
            creds.insert(ak, sk);
        }
    }
    Ok((root, creds))
}

async fn serve(opts: ServeOpts) -> Result<(), String> {
    // Test hook: a build that fails to start (exercises the automatic
    // rollback of upgrades).
    if env(&["FLASHSCRIBE_TEST_FAIL_START_BUILD"]).as_deref() == Some(update::build_id()) {
        return Err("test: this build is set to fail at startup".into());
    }
    let ServeOpts {
        address,
        console_address,
        quiet,
        dirs,
        pool_sizes,
        certs_dir,
        cluster: cluster_opts,
        acme: acme_opts,
        expect_nodes,
        files,
    } = opts;
    // How traces name this node.
    let node_name = cluster_opts
        .as_ref()
        .map_or_else(|| address.clone(), |c| c.advertise.clone());
    // Each drive goes to the slot its identity records (drives.rs).
    let mut groups: Vec<Vec<std::path::PathBuf>> = Vec::new();
    let mut at = 0;
    for &n in &pool_sizes {
        groups.push(
            dirs[at..at + n]
                .iter()
                .map(std::path::PathBuf::from)
                .collect(),
        );
        at += n;
    }
    let local_drives: Vec<std::path::PathBuf> = groups.iter().flatten().cloned().collect();
    for d in groups.iter().flatten() {
        std::fs::create_dir_all(d).map_err(|e| format!("cannot use drive {}: {e}", d.display()))?;
    }
    let mut placement = drives::place(&groups, &cluster::random_id()?)?;
    let absent: Vec<usize> = (0..placement.slots.len())
        .filter(|s| placement.slots[*s].is_none())
        .collect();
    if cluster_opts.is_some() && (placement.pools.len() > 1 || !absent.is_empty()) {
        return Err(
            "in a cluster, give a node the same drives every time (grow the cluster with `fsc admin cluster pool add`)"
                .into(),
        );
    }
    let pool_sizes = placement.pools.clone();
    let mut drives = Vec::with_capacity(placement.slots.len());
    let mut slot_disks = Vec::with_capacity(placement.slots.len());
    for d in &placement.slots {
        match d {
            Some(d) => {
                let disk = StdDisk::open(d)
                    .map_err(|e| format!("cannot use drive {}: {e}", d.display()))?;
                drives.push(disk.clone());
                slot_disks.push(storage::NodeDisk::Local(disk));
            }
            None => slot_disks.push(storage::NodeDisk::Absent),
        }
    }
    let clock = Arc::new(RealClock::new());

    // Listen first: in a cluster, other nodes need this node's cluster and
    // storage endpoints before it can open its store (which needs them).
    // S3 requests get 503 until the store is open.
    if let (Some(a), Some(d)) = (&acme_opts, &certs_dir) {
        acme::prepare(d, &a.domains)?;
        let challenges = acme::Challenges::default();
        acme::serve_challenges(a.http_address.clone(), challenges.clone()).await?;
        tokio::spawn(acme::maintain(a.clone(), d.clone(), challenges));
    }
    let tls = match &certs_dir {
        Some(d) => tls::server_config(d, identity::tls_enabled())?,
        None => None,
    };
    let listener = tokio::net::TcpListener::bind(&address)
        .await
        .map_err(|e| format!("bind {address}: {e}"))?;
    let local = listener.local_addr().map_err(|e| e.to_string())?;
    let scheme = if tls.is_some() { "https" } else { "http" };
    let acceptor = tls.as_ref().map(|(cfg, reload)| {
        // Pick up renewed certificates without a restart.
        let reload = reload.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(std::time::Duration::from_secs(30)).await;
                reload.refresh();
            }
        });
        tokio_rustls::TlsAcceptor::from(cfg.clone())
    });
    let slots: Arc<Slots> = Arc::default();
    let mut accepting = vec![tokio::spawn(accept_loop(
        listener,
        acceptor.clone(),
        slots.clone(),
        false,
    ))];
    // MinIO's `--console-address`: the console on a port of its own. It is
    // the same endpoint (the console calls the API on its own origin), with
    // `/` leading to the console.
    let mut console_local = None;
    if let Some(a) = &console_address {
        let l = tokio::net::TcpListener::bind(a)
            .await
            .map_err(|e| format!("console: bind {a}: {e}"))?;
        console_local = Some(l.local_addr().map_err(|e| e.to_string())?);
        accepting.push(tokio::spawn(accept_loop(
            l,
            acceptor.clone(),
            slots.clone(),
            true,
        )));
    }
    let stop_accepting = move || accepting.iter().for_each(tokio::task::JoinHandle::abort);

    // Distributed mode (M6): object metadata on the cluster's Raft ranges
    // and one erasure set over every node's drives.
    let distributed = cluster_opts.is_some()
        && env(&["FLASHSCRIBE_CLUSTER_METADATA"])
            .is_some_and(|v| matches!(v.to_ascii_lowercase().as_str(), "on" | "1" | "true"));
    let cluster = match cluster_opts {
        Some(o) => {
            let c = cluster::Cluster::start(o).await?;
            let _ = slots.cluster.set(c.clone());
            let _ = slots.storage.set(Arc::new(storage::StorageServer::new(
                c.transport_key().to_vec(),
                drives.clone(),
            )));
            Some(c)
        }
        None => None,
    };
    let coordinator = match (&cluster, distributed) {
        (Some(c), true) => c.coordinator(),
        _ => Arc::new(std::sync::atomic::AtomicBool::new(true)),
    };
    let (store, report) = match &cluster {
        Some(c) if distributed => {
            let (layout, disks) = storage::resolve_layout(c, &drives, expect_nodes).await?;
            let nodes: std::collections::BTreeSet<u64> =
                layout.drives.iter().map(|(n, _)| *n).collect();
            eprintln!(
                "metadata: on the cluster's ranges; erasure set over {} drives on {} node(s)",
                layout.drives.len(),
                nodes.len()
            );
            let meta = fs_meta::kvmeta::KvMeta::new(
                cluster::ClusterKv::new(c.clone()),
                fs_meta::kvmeta::wall_vseq(clock.clone()),
            );
            ObjectStore::open_with_meta(
                disks,
                Arc::new(meta),
                clock.clone(),
                Arc::new(OsEntropy::new()),
                StoreConfig {
                    topology: Some(layout.topology()),
                    ..StoreConfig::default()
                },
            )
            .await
        }
        _ => {
            // Pools from the command line, each split into erasure sets.
            let mut topology = Vec::new();
            let mut first = 0;
            for &n in &pool_sizes {
                topology.push(fs_store::pools::plan_pool(first, &vec![0; n]));
                first += n;
            }
            ObjectStore::open(
                slot_disks,
                clock.clone(),
                Arc::new(OsEntropy::new()),
                StoreConfig {
                    topology: Some(topology),
                    meta_drives: Some(placement.meta.clone()),
                    ..StoreConfig::default()
                },
            )
            .await
        }
    }
    .map_err(|e| format!("recovery: {e}"))?;
    if distributed {
        // Other nodes may still be starting: give their drives a moment.
        for _ in 0..60 {
            if store.online_drives().len() == store.drive_count() {
                break;
            }
            store.probe_offline().await;
            tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        }
    }
    let layout = store.layout();
    eprintln!(
        "erasure set: {} drives ({} data + {} parity); metadata replicas {} of {}",
        store.drive_count(),
        layout.k,
        layout.m,
        report.meta.opened,
        report.meta.replicas
    );
    if !report.offline_drives.is_empty() {
        let names: Vec<String> = report
            .offline_drives
            .iter()
            .map(|&i| store.drive_name(i))
            .collect();
        eprintln!("WARNING: drives offline: {names:?}");
    }
    if !distributed {
        // Empty top-level directories as buckets, as MinIO treats them
        // (`mkdir -p /data/mybucket` before the server starts).
        for b in adopt::adopt(&store, &local_drives) {
            eprintln!("bucket {b}: created from its directory on the drive");
        }
        let pools = store.pools();
        let retired = |p: usize| {
            pools
                .get(p)
                .is_some_and(|i| i.state == fs_store::PoolState::Retired)
        };
        for s in &absent {
            let p = placement.pool_of(*s);
            if !retired(p) {
                eprintln!(
                    "WARNING: no drive given for slot {s} of pool {} (in use): running degraded",
                    p + 1
                );
            }
        }
        // Metadata on a retired pool's drives moves to the first active
        // pool at the next start, so those drives can then go.
        if placement
            .meta
            .iter()
            .any(|s| retired(placement.pool_of(*s)))
        {
            let start = (0..pools.len()).find(|p| !retired(*p)).map(|p| {
                placement.pools[..p].iter().sum::<usize>()
                    ..placement.pools[..=p].iter().sum::<usize>()
            });
            let to: Vec<usize> = start
                .into_iter()
                .flatten()
                .filter(|s| placement.slots[*s].is_some())
                .take(placement.meta.len())
                .collect();
            if to.len() == placement.meta.len() {
                placement.schedule_meta_move(&to)?;
                eprintln!(
                    "drives: the metadata is on a retired pool; it moves to slots {to:?} at the next start (then the retired drives can be removed)"
                );
            }
        }
    }
    if report.meta.rebuilt > 0 || report.orphans_removed + report.gc_completed > 0 {
        eprintln!(
            "recovery: rebuilt {} metadata replica(s), removed {} orphaned shard file(s), finished {} pending deletion(s)",
            report.meta.rebuilt, report.orphans_removed, report.gc_completed
        );
    }
    let store = Arc::new(store);
    // Reads of versions transitioned to remote tiers.
    let tiers = fs_s3::tier::Backend::install(&store, clock.clone());
    // Lifecycle expiration: hourly. FLASHSCRIBE_LIFECYCLE_DEBUG_DAY_SECS
    // shortens a lifecycle "day" (and the pass interval) for tests.
    {
        let store = store.clone();
        let clock = clock.clone();
        let debug_day: Option<u64> = env(&["FLASHSCRIBE_LIFECYCLE_DEBUG_DAY_SECS"])
            .and_then(|v| v.parse().ok())
            .filter(|d| *d > 0);
        let (day_ms, every) = match debug_day {
            Some(d) => (d * 1000, (d / 2).max(1)),
            None => (86_400_000, 3600),
        };
        let coord = coordinator.clone();
        let tiers = tiers.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(std::time::Duration::from_secs(every)).await;
                if !coord.load(std::sync::atomic::Ordering::SeqCst) {
                    continue;
                }
                let now = u64::try_from(fs_core_io::Clock::wall_unix_nanos(&*clock) / 1_000_000)
                    .unwrap_or(u64::MAX);
                match fs_s3::lifecycle::run_with_tiers(&store, Some(&tiers), now, day_ms).await {
                    Ok(r) if r != fs_s3::lifecycle::LifecycleReport::default() => {
                        eprintln!("lifecycle: {r:?}");
                    }
                    Ok(_) => {}
                    Err(e) => eprintln!("lifecycle failed: {e}"),
                }
            }
        });
    }
    // Event targets trust the CA certificates in `certs/CAs/` (MinIO's
    // convention), besides the public roots.
    if let Some(d) = &certs_dir {
        notify::tls::trust_certs_dir(std::path::Path::new(d));
    }
    let targets = notify::targets()?;
    for arn in targets.keys() {
        eprintln!("events: target {arn}");
    }
    {
        let store = store.clone();
        let targets = targets.clone();
        tokio::spawn(notify::deliver(store, targets, coordinator.clone()));
    }
    let sse_master_key = match env(&["FLASHSCRIBE_KMS_SECRET_KEY", "MINIO_KMS_SECRET_KEY"]) {
        Some(v) => Some(fs_s3::sse::parse_master_key(&v).ok_or(
            "FLASHSCRIBE_KMS_SECRET_KEY must be NAME:BASE64 (or BASE64) of a 32-byte key",
        )?),
        None => None,
    };
    let compression = env(&["FLASHSCRIBE_COMPRESSION_ENABLE", "MINIO_COMPRESSION_ENABLE"])
        .filter(|v| matches!(v.to_ascii_lowercase().as_str(), "on" | "true" | "1"))
        .map(|_| {
            let mut c = fs_s3::CompressionConfig::default();
            let list = |names: &[&str]| {
                // Set but empty means "none"; unset keeps the default.
                names.iter().find_map(|n| std::env::var(n).ok()).map(|v| {
                    v.split(',')
                        .map(str::trim)
                        .filter(|x| !x.is_empty())
                        .map(String::from)
                        .collect::<Vec<_>>()
                })
            };
            if let Some(l) = list(&[
                "FLASHSCRIBE_COMPRESSION_EXTENSIONS",
                "MINIO_COMPRESSION_EXTENSIONS",
            ]) {
                c.extensions = l;
            }
            if let Some(l) = list(&[
                "FLASHSCRIBE_COMPRESSION_MIME_TYPES",
                "MINIO_COMPRESSION_MIME_TYPES",
            ]) {
                c.mime_types = l;
            }
            c.allow_encryption = env(&[
                "FLASHSCRIBE_COMPRESSION_ALLOW_ENCRYPTION",
                "MINIO_COMPRESSION_ALLOW_ENCRYPTION",
            ])
            .is_some_and(|v| matches!(v.to_ascii_lowercase().as_str(), "on" | "true" | "1"));
            c
        });
    let kms = {
        let c: Arc<dyn fs_core_io::Clock> = clock.clone();
        kms::from_env(&c)?
    };
    if let Some(k) = kms.clone() {
        tokio::task::spawn_blocking(move || kms::check_default(&k));
    }
    let clock_dyn: Arc<dyn fs_core_io::Clock> = clock.clone();
    let telemetry_cfg = telemetry::from_env(|k| std::env::var(k).ok())?;
    if let Some(t) = &telemetry_cfg {
        eprintln!(
            "telemetry: on, an anonymous report to {} every {} s (`fsc admin telemetry show` prints it)",
            t.endpoint, t.interval_s
        );
    }
    let cfg = S3Config {
        region: env(&["FLASHSCRIBE_REGION", "MINIO_REGION"]).unwrap_or_else(|| "us-east-1".into()),
        kms,
        domain: env(&["FLASHSCRIBE_DOMAIN", "MINIO_DOMAIN"]),
        sse_master_key,
        notify_arns: targets.keys().cloned().collect(),
        build: update::build_id().to_string(),
        prometheus_public: env(&[
            "FLASHSCRIBE_PROMETHEUS_AUTH_TYPE",
            "MINIO_PROMETHEUS_AUTH_TYPE",
        ])
        .is_some_and(|v| v.eq_ignore_ascii_case("public")),
        compression,
        oidc: identity::oidc(&clock_dyn)?,
        ldap: identity::ldap()?,
        opa: identity::opa()?,
        lambdas: identity::lambdas(certs_dir.as_deref())?,
        tls: tls.is_some(),
        sse_c_over_http: env(&["FLASHSCRIBE_SSE_C_OVER_HTTP"])
            .is_some_and(|v| matches!(v.to_ascii_lowercase().as_str(), "on" | "true" | "1")),
        day_ms: env(&["FLASHSCRIBE_LIFECYCLE_DEBUG_DAY_SECS"])
            .and_then(|v| v.parse::<u64>().ok())
            .filter(|d| *d > 0)
            .map_or(86_400_000, |d| d * 1000),
        node: node_name.clone(),
        embed_token: env(&["FLASHSCRIBE_SEARCH_EMBED_TOKEN"]),
        mcp_writes: env(&["FLASHSCRIBE_MCP_WRITES"])
            .is_some_and(|v| matches!(v.to_ascii_lowercase().as_str(), "on" | "true" | "1")),
        llm_endpoint: env(&["FLASHSCRIBE_LLM_ENDPOINT"]),
        llm_model: env(&["FLASHSCRIBE_LLM_MODEL"]),
        llm_token: env(&["FLASHSCRIBE_LLM_TOKEN"]),
        telemetry_endpoint: telemetry_cfg.as_ref().map(|t| t.endpoint.clone()),
        telemetry_interval_s: telemetry_cfg.as_ref().map_or(86_400, |t| t.interval_s),
        ..S3Config::default()
    };
    let (root, extra) = credentials()?;
    let mut service = S3Service::new(
        store.clone(),
        root,
        clock.clone(),
        Arc::new(OsEntropy::new()),
        cfg,
    )
    .map_err(|e| format!("IAM: {e}"))?
    .with_sleeper(Arc::new(|d| Box::pin(tokio::time::sleep(d))));
    if let Some(endpoint) = env(&[
        "FLASHSCRIBE_AUDIT_WEBHOOK_ENDPOINT",
        "MINIO_AUDIT_WEBHOOK_ENDPOINT",
    ]) {
        let token = env(&[
            "FLASHSCRIBE_AUDIT_WEBHOOK_AUTH_TOKEN",
            "MINIO_AUDIT_WEBHOOK_AUTH_TOKEN",
        ]);
        eprintln!("audit log: posting to {endpoint}");
        service = service.with_audit(Arc::new(audit::WebhookAudit::start(
            endpoint, token, 100_000,
        )));
    }
    if let Some(c) = &cluster {
        service = service.with_cluster(c.clone());
    }
    if let Some(cfg) = otel::from_env(|k| std::env::var(k).ok(), &node_name, VERSION)? {
        eprintln!(
            "OpenTelemetry: exporting traces to {} (sampler {:?})",
            cfg.endpoint, cfg.sampler
        );
        service = service.with_tracing(Arc::new(otel::Exporter::start(&cfg)?), cfg.sampler);
    }
    let restart: Arc<NodeOps> = Arc::new(NodeOps {
        drives: local_drives,
        node: node_name,
        ..NodeOps::default()
    });
    service = service.with_server_ops(restart.clone());
    // Bootstrap users get full S3 access (they predate IAM provisioning).
    service
        .bootstrap_users(&extra, &["readwrite"])
        .map_err(|e| format!("FLASHSCRIBE_ACCESS_KEYS: {e}"))?;
    let service = Arc::new(service);
    let metrics = service.metrics();
    // Bucket replication: queued tasks are delivered by the coordinator.
    // Bucket and site replication: delivers queued changes (in a cluster,
    // on the coordinator).
    {
        let (svc, active) = (service.clone(), coordinator.clone());
        tokio::spawn(async move {
            let mut st = fs_s3::handler::replicate::Delivery::default();
            let mut housekeeping = tokio::time::Instant::now();
            loop {
                if !active.load(std::sync::atomic::Ordering::SeqCst) {
                    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                    continue;
                }
                if housekeeping.elapsed() > std::time::Duration::from_secs(3600) {
                    housekeeping = tokio::time::Instant::now();
                    svc.replication_housekeeping();
                }
                match svc.replication_pass(&mut st).await {
                    Ok(n) if n > 0 => {}
                    Ok(_) => tokio::time::sleep(std::time::Duration::from_millis(300)).await,
                    Err(e) => {
                        eprintln!("replication: {e}");
                        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
                    }
                }
            }
        });
    }
    // Expired temporary credentials (in a cluster, by the coordinator).
    {
        let (svc, active) = (service.clone(), coordinator.clone());
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(std::time::Duration::from_secs(60)).await;
                if active.load(std::sync::atomic::Ordering::SeqCst) {
                    let s = svc.clone();
                    if let Ok(Err(e)) =
                        tokio::task::spawn_blocking(move || s.sts_housekeeping()).await
                    {
                        eprintln!("sts: removing expired credentials: {e}");
                    }
                }
            }
        });
    }
    // Batch jobs, a page at a time (in a cluster, on the coordinator).
    {
        let (svc, active) = (service.clone(), coordinator.clone());
        tokio::spawn(async move {
            loop {
                let ran =
                    active.load(std::sync::atomic::Ordering::SeqCst) && svc.batch_pass().await;
                if !ran {
                    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
                }
            }
        });
    }
    // Metadata tables, kept up to date from change marks (in a cluster, by
    // the coordinator).
    {
        let (svc, active) = (service.clone(), coordinator.clone());
        tokio::spawn(async move {
            loop {
                let ran =
                    active.load(std::sync::atomic::Ordering::SeqCst) && svc.index_pass().await;
                // Busy tables are revisited soon, gathering a few changes per
                // snapshot; idle ones once a second.
                let pause = if ran { 250 } else { 1000 };
                tokio::time::sleep(std::time::Duration::from_millis(pause)).await;
            }
        });
    }
    // Anonymous usage reports, only when the operator turned them on (in a
    // cluster, by the coordinator).
    if let Some(t) = telemetry_cfg.clone() {
        let (svc, active) = (service.clone(), coordinator.clone());
        tokio::spawn(async move {
            tokio::time::sleep(telemetry::first_delay(&t)).await;
            loop {
                if active.load(std::sync::atomic::Ordering::SeqCst) {
                    let result = match svc.telemetry_payload().await {
                        Ok(report) => {
                            let t = t.clone();
                            tokio::task::spawn_blocking(move || telemetry::send(&t, &report))
                                .await
                                .unwrap_or_else(|e| Err(e.to_string()))
                        }
                        Err(e) => Err(e.to_string()),
                    };
                    if let Err(e) = &result {
                        eprintln!("telemetry: report not sent: {e}");
                    }
                    svc.telemetry_record(result);
                }
                tokio::time::sleep(std::time::Duration::from_secs(t.interval_s)).await;
            }
        });
    }
    // Search indexes, kept up to date from change marks (in a cluster, by
    // the coordinator).
    {
        let (svc, active) = (service.clone(), coordinator.clone());
        tokio::spawn(async move {
            loop {
                let ran =
                    active.load(std::sync::atomic::Ordering::SeqCst) && svc.search_pass().await;
                let pause = if ran { 100 } else { 500 };
                tokio::time::sleep(std::time::Duration::from_millis(pause)).await;
            }
        });
    }
    if distributed {
        // IAM changes made through other nodes.
        let service = service.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(std::time::Duration::from_secs(2)).await;
                let s = service.clone();
                if let Ok(Err(e)) = tokio::task::spawn_blocking(move || s.reload_iam()).await {
                    eprintln!("IAM reload failed: {e}");
                }
            }
        });
    }
    // Background healing: a quick pass shortly after start, then deep passes daily.
    {
        let store = store.clone();
        let heal_metrics = metrics.clone();
        let coord = coordinator.clone();
        // Drives that come back (a restarted node's) wake healing at once.
        let wake = Arc::new(tokio::sync::Notify::new());
        if distributed {
            let (store, wake) = (store.clone(), wake.clone());
            tokio::spawn(async move {
                loop {
                    tokio::time::sleep(std::time::Duration::from_secs(2)).await;
                    let back = store.probe_offline().await;
                    if back > 0 {
                        eprintln!("drives: {back} back in service");
                        wake.notify_one();
                        // Only the coordinator heals, and it may not have
                        // seen these drives go (it marks a drive offline
                        // only when one of its own requests to it failed):
                        // tell it through the metadata.
                        let at = std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .map_or(0, |d| d.as_millis());
                        if let Err(e) = store.sys_set(HEAL_WAKE, Some(&at.to_string())) {
                            eprintln!("drives: cannot signal the coordinator to heal: {e}");
                        }
                    }
                }
            });
        }
        tokio::spawn(async move {
            // A quick pass (missing or damaged shards) at start, again 10 s
            // after one that rebuilt something, and whenever drives come
            // back (offline drives are probed every 2 s); a deep
            // pass (every block hash) once a day. A wake-up never makes a
            // pass deep: a node coming back needs its shards rebuilt now,
            // not a read of every byte first.
            const DAY: std::time::Duration = std::time::Duration::from_secs(86_400);
            let mut wake_seen = store.sys_get(HEAL_WAKE).ok().flatten();
            let mut last_deep = tokio::time::Instant::now();
            let mut woken = false;
            // Quick passes still owed after a wake-up while some shards'
            // drives do not answer yet (see below).
            const WOKEN_RETRIES: u32 = 6;
            let mut retries = 0;
            let mut retrying = false;
            loop {
                if !coord.load(std::sync::atomic::Ordering::SeqCst) {
                    tokio::time::sleep(std::time::Duration::from_secs(10)).await;
                    continue;
                }
                let deep = last_deep.elapsed() >= DAY;
                if deep {
                    last_deep = tokio::time::Instant::now();
                }
                if woken {
                    retries = WOKEN_RETRIES;
                }
                if woken || retrying {
                    // A wake-up may come from another node's probe before
                    // this node's own has put the drives back in service:
                    // a pass would then skip their shards as unreachable,
                    // rebuild nothing, and the next one would be a day
                    // away. Probe first.
                    store.probe_offline().await;
                }
                let t0 = tokio::time::Instant::now();
                let result = store.heal(deep).await;
                let took = t0.elapsed().as_secs_f64();
                let rebuilt = matches!(&result, Ok(r) if r.shards_rebuilt > 0);
                // Drives that came back but do not serve yet (a node still
                // starting): try again shortly, a few times, then fall back
                // to the daily pass (a drive that stays away is not ours to
                // wait for).
                let unreachable = matches!(&result, Ok(r) if r.shards_unreachable > 0);
                retrying = unreachable && retries > 0;
                if retrying {
                    retries -= 1;
                }
                let more = rebuilt || retrying;
                if let Ok(r) = &result {
                    heal_metrics.set_heal(format!("{r:?}"));
                }
                match result {
                    Ok(r)
                        if woken
                            || r.shards_rebuilt > 0
                            || r.parts_unrecoverable > 0
                            || r.meta_replicas_restored > 0 =>
                    {
                        eprintln!(
                            "heal: {r:?} ({took:.1}s{})",
                            if woken {
                                ", after drives came back"
                            } else {
                                ""
                            }
                        );
                    }
                    Ok(_) => {}
                    Err(e) => eprintln!("heal failed: {e}"),
                }
                let pause = if more {
                    std::time::Duration::from_secs(10)
                } else {
                    DAY.saturating_sub(last_deep.elapsed())
                };
                woken = tokio::select! {
                    () = tokio::time::sleep(pause) => false,
                    () = wake.notified() => true,
                    // Another node saw drives come back (see the probe).
                    () = async {
                        loop {
                            tokio::time::sleep(std::time::Duration::from_secs(3)).await;
                            if store.sys_get(HEAL_WAKE).ok().flatten() != wake_seen {
                                break;
                            }
                        }
                    } => true,
                };
                wake_seen = store.sys_get(HEAL_WAKE).ok().flatten();
            }
        });
    }
    // A pool added to the cluster's layout (`fsc admin cluster pool add`)
    // reaches a running node live: it adds the new pools' drives (on other
    // nodes, so over the storage RPC) and erasure sets to its store.
    // Requests under way finish on the drives they started with.
    if let (Some(c), true) = (&cluster, distributed) {
        let (c, store, drives) = (c.clone(), store.clone(), drives.clone());
        tokio::spawn(async move {
            // Left by an older build that restarted into a new layout.
            c.release_restart_lock().await;
            loop {
                tokio::time::sleep(std::time::Duration::from_secs(5)).await;
                let c2 = c.clone();
                let Ok(Ok(Some(layout))) =
                    tokio::task::spawn_blocking(move || storage::current_layout(&c2)).await
                else {
                    continue;
                };
                let topology = layout.topology();
                let have = store.pools().len();
                if topology.len() <= have {
                    continue;
                }
                let disks = storage::layout_disks(&c, &layout, &drives);
                match store.add_pools(disks, &topology).await {
                    Ok(n) => eprintln!(
                        "cluster: added {n} pool(s) from the layout ({} drives, {} pools now)",
                        store.drive_count(),
                        topology.len()
                    ),
                    Err(e) => eprintln!("cluster: cannot add the layout's new pools: {e}"),
                }
            }
        });
    }
    // Pool jobs (decommission, rebalance) and capacity, on the coordinator.
    {
        let store = store.clone();
        let coord = coordinator.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(std::time::Duration::from_secs(5)).await;
                // Pool states change through any node.
                if let Err(e) = store.load_pool_states() {
                    eprintln!("pool states: {e}");
                }
                // Each round in a task of its own: a panic (a bug) is
                // logged and the next round still runs.
                let s = store.clone();
                let coord = coord.clone();
                let round = tokio::spawn(async move {
                    s.refresh_capacity().await;
                    if !coord.load(std::sync::atomic::Ordering::SeqCst) {
                        return;
                    }
                    if let Err(e) = pool_jobs(&s).await {
                        eprintln!("pool jobs: {e}");
                    }
                });
                if let Err(e) = round.await {
                    eprintln!("pool jobs: {e}");
                }
            }
        });
    }
    // Usage scan for the metrics: shortly after start, then every 5 minutes.
    {
        let service = service.clone();
        let coord = coordinator.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(std::time::Duration::from_secs(30)).await;
                if !coord.load(std::sync::atomic::Ordering::SeqCst) {
                    continue;
                }
                let s = service.clone();
                if let Ok(Err(e)) = tokio::task::spawn_blocking(move || s.scan_usage()).await {
                    eprintln!("usage scan failed: {e}");
                }
                tokio::time::sleep(std::time::Duration::from_secs(270)).await;
            }
        });
    }

    let region = service.region().to_string();
    let _ = slots.service.set(service);
    start_file_servers(&files, &store, &slots, region, acceptor.clone()).await?;
    update::STARTED.store(true, std::sync::atomic::Ordering::SeqCst);
    if !quiet {
        eprintln!(
            "flashscribe {VERSION} (build {}) serving S3 on {scheme}://{local}",
            update::build_id()
        );
        let console = console_local.unwrap_or(local);
        eprintln!(
            "console: {scheme}://{console}{}",
            fs_s3::handler::CONSOLE_PREFIX
        );
    }

    // Ctrl-C, SIGTERM from systemd/launchd/Docker, or a restart after an
    // upgrade.
    #[cfg(unix)]
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .map_err(|e| e.to_string())?;
    #[cfg(unix)]
    let terminated = term.recv();
    #[cfg(not(unix))]
    let terminated = std::future::pending::<Option<()>>();
    tokio::select! {
        r = tokio::signal::ctrl_c() => r.map_err(|e| e.to_string())?,
        _ = terminated => {},
        () = restart.wanted.notified() => {
            stop_accepting();
            // A planned restart: the other nodes keep this node's replicas
            // in place while it is away (up to the restart grace).
            if let Some(c) = &cluster {
                c.announce_restart();
            }
            // Let requests in flight finish; storage is crash-safe anyway.
            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
            let from = restart.from.lock().unwrap_or_else(|e| e.into_inner()).clone();
            let exe = update::current()?;
            eprintln!("restarting into the new binary");
            return Err(update::reexec(&exe, from.as_deref()));
        }
    }
    eprintln!("shutting down");
    stop_accepting();
    Ok(())
}

/// Node operations on the admin API: `server/update` installs a new
/// binary and restarts into it, `server/rollback` restores the previous
/// one, `server/build` reports this binary.
#[derive(Default)]
struct NodeOps {
    wanted: tokio::sync::Notify,
    /// The binary to fall back to if the restarted one fails to start.
    from: std::sync::Mutex<Option<std::path::PathBuf>>,
    /// This node's drives (for the drive speedtest).
    drives: Vec<std::path::PathBuf>,
    /// How this node is named in results.
    node: String,
}

impl fs_s3::ClusterAdmin for NodeOps {
    fn call(
        &self,
        op: String,
        args: serde_json::Value,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<serde_json::Value, String>> + Send + '_>,
    > {
        Box::pin(async move {
            match op.as_str() {
                "build" => Ok(serde_json::json!({"build": update::build_id(), "version": VERSION})),
                "update" => {
                    let agent = fs_client::agent(args["ca"].as_str())?;
                    let r = tokio::task::spawn_blocking(move || update::install(&args, &agent))
                        .await
                        .map_err(|e| e.to_string())??;
                    let old = update::current()?.with_extension("old");
                    *self.from.lock().unwrap_or_else(|e| e.into_inner()) = Some(old);
                    self.schedule();
                    Ok(r)
                }
                "rollback" => {
                    let r = update::rollback()?;
                    *self.from.lock().unwrap_or_else(|e| e.into_inner()) = None;
                    self.schedule();
                    Ok(r)
                }
                "profile" => {
                    let p = perf::ProfileParams::from_args(&args)?;
                    let started = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map_or(0, |d| d.as_nanos() as i64);
                    let t0 = std::time::Instant::now();
                    let stacks = perf::cpu_profile(p).await?;
                    let took = t0.elapsed().as_nanos() as i64;
                    let samples: i64 = stacks.iter().map(|s| s.count).sum();
                    let gz = perf::encode_pprof(&stacks, p.frequency, started, took);
                    let top: Vec<serde_json::Value> = perf::top_functions(&stacks, 25)
                        .into_iter()
                        .map(|(f, own, total)| serde_json::json!({"function": f, "self": own, "total": total}))
                        .collect();
                    Ok(serde_json::json!({
                        "node": self.node,
                        "seconds": p.seconds,
                        "frequency": p.frequency,
                        "samples": samples,
                        "top": top,
                        "process": perf::process_stats(),
                        "pprof": base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &gz),
                    }))
                }
                "drive-speedtest" => {
                    let p = perf::DriveParams::from_args(&args)?;
                    let drives = self.drives.clone();
                    let tag = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map_or(0, |d| d.as_nanos() as u64);
                    let mut v =
                        tokio::task::spawn_blocking(move || perf::drive_speedtest(&drives, p, tag))
                            .await
                            .map_err(|e| e.to_string())?;
                    v["node"] = serde_json::json!(self.node);
                    Ok(v)
                }
                _ => Err(format!("unknown node operation {op}")),
            }
        })
    }
}

impl NodeOps {
    /// Restarts shortly, after the answer went out.
    fn schedule(&self) {
        // `notify_one` keeps a permit, so the serving loop sees it even if
        // it is not waiting yet.
        self.wanted.notify_one();
    }
}

/// One round of the pool jobs: a decommission pass while a pool drains,
/// a rebalance pass while one is asked for. Progress is kept in the
/// metadata (`job/decommission`, `job/rebalance`), so it survives
/// restarts and coordinator changes.
async fn pool_jobs(store: &ObjectStore<storage::NodeDisk>) -> Result<(), String> {
    use fs_store::PoolState;
    let load = |name: &str| -> serde_json::Value {
        store
            .sys_get(name)
            .ok()
            .flatten()
            .and_then(|v| serde_json::from_str(&v).ok())
            .unwrap_or_else(|| serde_json::json!({}))
    };
    let add = |doc: &mut serde_json::Value, r: &fs_store::pools::MoveReport| {
        for (k, v) in [
            ("moved", r.moved),
            ("bytes", r.bytes),
            ("skipped", r.skipped),
        ] {
            doc[k] = serde_json::json!(doc[k].as_u64().unwrap_or(0) + v);
        }
        doc["remaining"] = serde_json::json!(r.remaining);
        doc["updatedMs"] = serde_json::json!(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_millis() as u64)
        );
    };
    if store.pools().iter().any(|p| p.state == PoolState::Draining) {
        let r = store.drain_pass().await.map_err(|e| e.to_string())?;
        let mut doc = load("job/decommission");
        add(&mut doc, &r);
        if !store.pools().iter().any(|p| p.state == PoolState::Draining) {
            doc["state"] = serde_json::json!("done");
            eprintln!("decommission: done ({} versions moved)", doc["moved"]);
        }
        store
            .sys_set("job/decommission", Some(&doc.to_string()))
            .map_err(|e| e.to_string())?;
    }
    let mut reb = load("job/rebalance");
    if reb["state"] == "running" {
        // A few GiB per round; done once the pools are within 5% free.
        let r = store
            .rebalance_pass(0.05, 4 << 30)
            .await
            .map_err(|e| e.to_string())?;
        add(&mut reb, &r);
        if r.moved == 0 && r.skipped == 0 {
            reb["state"] = serde_json::json!("done");
            eprintln!("rebalance: done ({} versions moved)", reb["moved"]);
        }
        store
            .sys_set("job/rebalance", Some(&reb.to_string()))
            .map_err(|e| e.to_string())?;
    }
    Ok(())
}

/// Metadata key a node sets when drives come back into service, so the
/// coordinator (which alone heals) runs a quick pass even if it never saw
/// them go.
const HEAL_WAKE: &str = "heal/wake";

/// What the HTTP endpoints serve, filled in as startup progresses.
#[derive(Default)]
struct Slots {
    service: std::sync::OnceLock<Arc<S3Service<storage::NodeDisk>>>,
    cluster: std::sync::OnceLock<Arc<cluster::Cluster>>,
    storage: std::sync::OnceLock<Arc<storage::StorageServer>>,
}

async fn accept_loop(
    listener: tokio::net::TcpListener,
    acceptor: Option<tokio_rustls::TlsAcceptor>,
    slots: Arc<Slots>,
    console: bool,
) {
    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(v) => v,
            Err(e) => {
                eprintln!("accept: {e}");
                continue;
            }
        };
        // Responses are written in pieces (head, then body frames): without
        // this, Nagle holds the last piece until the client's delayed ACK,
        // adding ~40 ms to small requests.
        let _ = stream.set_nodelay(true);
        let acceptor = acceptor.clone();
        let slots = slots.clone();
        tokio::spawn(async move {
            let handler = |cert: Option<fs_s3::auth::ClientCert>| {
                service_fn(move |mut req: hyper::Request<hyper::body::Incoming>| {
                    req.extensions_mut().insert(peer);
                    if let Some(c) = &cert {
                        req.extensions_mut().insert(c.clone());
                    }
                    let slots = slots.clone();
                    async move {
                        let path = req.uri().path();
                        if console && path == "/" && opens_console(&req) {
                            return Ok::<_, Infallible>(to_console());
                        }
                        if path.starts_with("/flashscribe/storage/v1")
                            && let Some(st) = slots.storage.get()
                        {
                            return Ok::<_, Infallible>(storage_http(st, req).await);
                        }
                        if path.starts_with("/flashscribe/cluster/v1/")
                            && let Some(c) = slots.cluster.get()
                        {
                            return Ok::<_, Infallible>(cluster_http(c, req).await);
                        }
                        match slots.service.get() {
                            Some(svc) => Ok::<_, Infallible>(svc.handle(req).await),
                            None => Ok(starting()),
                        }
                    }
                })
            };
            let result = match acceptor {
                Some(a) => match a.accept(stream).await {
                    Ok(tls) => {
                        // A verified client certificate (when they are asked for).
                        let cert = tls
                            .get_ref()
                            .1
                            .peer_certificates()
                            .and_then(|c| c.first())
                            .and_then(|c| identity::client_cert(c.as_ref()));
                        http1::Builder::new()
                            .serve_connection(TokioIo::new(tls), handler(cert))
                            .await
                    }
                    Err(_) => return, // failed handshake (port scans, plain HTTP)
                },
                None => {
                    http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), handler(None))
                        .await
                }
            };
            if let Err(e) = result
                && !e.is_incomplete_message()
            {
                eprintln!("connection: {e}");
            }
        });
    }
}

/// On the console port, `/` opened by a browser or a bare client (no query,
/// no signature) leads to the console; signed API requests pass through.
fn opens_console<B>(req: &hyper::Request<B>) -> bool {
    (req.method() == hyper::Method::GET || req.method() == hyper::Method::HEAD)
        && req.uri().query().is_none()
        && !req.headers().contains_key(hyper::header::AUTHORIZATION)
}

fn to_console() -> hyper::Response<fs_s3::S3Body> {
    hyper::Response::builder()
        .status(302)
        .header("location", fs_s3::handler::CONSOLE_PREFIX)
        .body(fs_s3::S3Body::Full(None))
        .unwrap_or_else(|_| hyper::Response::new(fs_s3::S3Body::Full(None)))
}

/// 503 while the store is still opening (cluster forming, recovery).
fn starting() -> hyper::Response<fs_s3::S3Body> {
    let body = b"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<Error><Code>ServiceUnavailable</Code><Message>The server is starting.</Message></Error>";
    hyper::Response::builder()
        .status(503)
        .header("content-type", "application/xml")
        .header("retry-after", "1")
        .body(fs_s3::S3Body::Full(Some(bytes::Bytes::from_static(body))))
        .unwrap_or_else(|_| hyper::Response::new(fs_s3::S3Body::Full(None)))
}

/// Remote drive operations (cluster mode).
async fn storage_http(
    st: &storage::StorageServer,
    req: hyper::Request<hyper::body::Incoming>,
) -> hyper::Response<fs_s3::S3Body> {
    use http_body_util::BodyExt;
    let h = |n: &str| {
        req.headers()
            .get(n)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string)
    };
    let (op, mac) = (h("x-flashscribe-op"), h("x-flashscribe-mac"));
    let body = match http_body_util::Limited::new(req.into_body(), 64 << 20)
        .collect()
        .await
    {
        Ok(b) => b.to_bytes(),
        Err(_) => bytes::Bytes::new(),
    };
    let (status, out) = st.handle(op.as_deref(), mac.as_deref(), &body).await;
    hyper::Response::builder()
        .status(status)
        .body(fs_s3::S3Body::Full(Some(bytes::Bytes::from(out))))
        .unwrap_or_else(|_| hyper::Response::new(fs_s3::S3Body::Full(None)))
}

/// Node-to-node endpoints (cluster mode).
async fn cluster_http(
    c: &cluster::Cluster,
    req: hyper::Request<hyper::body::Incoming>,
) -> hyper::Response<fs_s3::S3Body> {
    use http_body_util::BodyExt;
    let respond = |status: u16, body: Vec<u8>| {
        hyper::Response::builder()
            .status(status)
            .header("content-type", "application/json")
            .body(fs_s3::S3Body::Full(Some(bytes::Bytes::from(body))))
            .unwrap_or_else(|_| hyper::Response::new(fs_s3::S3Body::Full(None)))
    };
    if req.method() != hyper::Method::POST {
        return respond(405, b"{}".to_vec());
    }
    let path = req.uri().path().to_string();
    let sig = req
        .headers()
        .get("x-flashscribe-mac")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    // Bounded: a batch carries at most a snapshot or a few hundred entries.
    let body = match http_body_util::Limited::new(req.into_body(), 256 << 20)
        .collect()
        .await
    {
        Ok(b) => b.to_bytes(),
        Err(_) => return respond(413, b"{}".to_vec()),
    };
    match path.trim_start_matches("/flashscribe/cluster/v1/") {
        "msg" => match c.receive(&body, sig.as_deref()) {
            Ok(()) => respond(200, b"{}".to_vec()),
            Err((code, m)) => respond(
                code,
                serde_json::json!({"error": m}).to_string().into_bytes(),
            ),
        },
        "join" => {
            let v: serde_json::Value = serde_json::from_slice(&body).unwrap_or_default();
            match c.join(&v).await {
                Ok(v) => respond(200, v.to_string().into_bytes()),
                Err(m) => respond(
                    403,
                    serde_json::json!({"error": m}).to_string().into_bytes(),
                ),
            }
        }
        _ => respond(404, b"{}".to_vec()),
    }
}

/// Settings for `flashscribe server`, from flags or the environment.
struct ServeOpts {
    address: String,
    /// A second listener for the console (MinIO's `--console-address`).
    console_address: Option<String>,
    /// `--quiet`: no startup banner.
    quiet: bool,
    dirs: Vec<String>,
    /// Drives per pool, in order (each `{...}` argument is a pool).
    pool_sizes: Vec<usize>,
    certs_dir: Option<std::path::PathBuf>,
    cluster: Option<cluster::ClusterOpts>,
    acme: Option<acme::AcmeOpts>,
    /// Distributed mode: nodes to wait for before creating the drive layout.
    expect_nodes: usize,
    /// SFTP and FTP front ends.
    files: FileServers,
}

/// SFTP and FTP server modes (`--sftp key=value`, `--ftp key=value`).
#[derive(Default)]
struct FileServers {
    sftp: Option<String>,
    sftp_host_key: Option<String>,
    ftp: Option<String>,
    ftp_opts: ftp::FtpOpts,
}

impl FileServers {
    /// MinIO's form: `--sftp address=:8022`, `--sftp ssh-private-key=FILE`,
    /// `--ftp address=:8021`, `--ftp passive-port-range=30000-40000`,
    /// `--ftp force-tls=on`, `--ftp public-ip=IP`.
    fn set(&mut self, which: &str, kv: &str) -> Result<(), String> {
        let (k, v) = kv
            .split_once('=')
            .ok_or_else(|| format!("--{which} takes key=value, not {kv}"))?;
        let on = |v: &str| matches!(v.to_ascii_lowercase().as_str(), "on" | "true" | "1" | "yes");
        match (which, k) {
            ("sftp", "address") => self.sftp = Some(normalize_address(v)),
            ("sftp", "ssh-private-key") => self.sftp_host_key = Some(v.into()),
            ("ftp", "address") => self.ftp = Some(normalize_address(v)),
            ("ftp", "passive-port-range") => self.ftp_opts.passive = Some(ftp::port_range(v)?),
            ("ftp", "force-tls") => self.ftp_opts.force_tls = on(v),
            ("ftp", "public-ip") => {
                self.ftp_opts.public_ip = Some(
                    v.parse()
                        .map_err(|_| format!("--ftp public-ip={v}: not an IP address"))?,
                );
            }
            ("ftp", "tls-private-key" | "tls-public-key") => {
                return Err("FTP over TLS uses the server's certificate (--certs-dir)".into());
            }
            _ => return Err(format!("--{which}: unknown setting {k}")),
        }
        Ok(())
    }

    fn from_env() -> Result<Self, String> {
        let mut f = Self::default();
        for (name, which, key) in [
            ("FLASHSCRIBE_SFTP_ADDRESS", "sftp", "address"),
            ("FLASHSCRIBE_SFTP_HOST_KEY", "sftp", "ssh-private-key"),
            ("FLASHSCRIBE_FTP_ADDRESS", "ftp", "address"),
            ("FLASHSCRIBE_FTP_PASSIVE_PORTS", "ftp", "passive-port-range"),
            ("FLASHSCRIBE_FTP_FORCE_TLS", "ftp", "force-tls"),
            ("FLASHSCRIBE_FTP_PUBLIC_IP", "ftp", "public-ip"),
        ] {
            if let Some(v) = env(&[name]) {
                f.set(which, &format!("{key}={v}"))?;
            }
        }
        Ok(f)
    }
}

/// System metadata key of the generated SFTP host key (shared by the
/// nodes of a cluster, so clients see one host).
const SFTP_HOST_KEY: &str = "sftp/host_key";

async fn start_file_servers(
    f: &FileServers,
    store: &Arc<fs_store::ObjectStore<storage::NodeDisk>>,
    slots: &Arc<Slots>,
    region: String,
    tls: Option<tokio_rustls::TlsAcceptor>,
) -> Result<(), String> {
    let bridge = bridge::Bridge::new(slots.clone(), region);
    if let Some(addr) = &f.sftp {
        let stored = if f.sftp_host_key.is_some() {
            None
        } else {
            store.sys_get(SFTP_HOST_KEY).map_err(|e| e.to_string())?
        };
        let (mut key, generated) = sftp::host_key(f.sftp_host_key.as_deref(), stored)?;
        if let Some(pem) = generated {
            store
                .sys_set(SFTP_HOST_KEY, Some(&pem))
                .map_err(|e| format!("keeping the SFTP host key: {e}"))?;
            // Another node may have made one at the same moment: use the kept one.
            if let Some(kept) = store.sys_get(SFTP_HOST_KEY).map_err(|e| e.to_string())? {
                key = sftp::host_key(None, Some(kept))?.0;
            }
        }
        let fp = key.public_key().fingerprint(russh::keys::HashAlg::Sha256);
        let l = tokio::net::TcpListener::bind(addr)
            .await
            .map_err(|e| format!("SFTP: bind {addr}: {e}"))?;
        eprintln!(
            "serving SFTP on {} (host key {fp})",
            l.local_addr().map_err(|e| e.to_string())?
        );
        tokio::spawn(sftp::serve(l, key, bridge.clone()));
    }
    if let Some(addr) = &f.ftp {
        if f.ftp_opts.force_tls && tls.is_none() {
            return Err("FTP force-tls needs a certificate (--certs-dir)".into());
        }
        let l = tokio::net::TcpListener::bind(addr)
            .await
            .map_err(|e| format!("FTP: bind {addr}: {e}"))?;
        eprintln!(
            "serving FTP on {}{}",
            l.local_addr().map_err(|e| e.to_string())?,
            if tls.is_some() {
                " (AUTH TLS available)"
            } else {
                ""
            }
        );
        tokio::spawn(ftp::serve(l, tls, f.ftp_opts.clone(), bridge));
    }
    Ok(())
}

/// `:9000` means every interface.
fn normalize_address(a: &str) -> String {
    if a.starts_with(':') {
        format!("0.0.0.0{a}")
    } else {
        a.to_string()
    }
}

/// MinIO server and global flags that take a value and have no
/// equivalent here: accepted with a warning so MinIO command lines work.
const MINIO_IGNORED_WITH_VALUE: &[&str] = &[
    "--config-dir",
    "-C",
    "--interface",
    "--dns-cache-ttl",
    "--memlimit",
    "--idle-timeout",
    "--read-header-timeout",
    "--conn-user-timeout",
    "--conn-read-deadline",
    "--conn-write-deadline",
    "--conn-client-read-deadline",
    "--conn-client-write-deadline",
    "--shutdown-timeout",
    "--send-buf-size",
    "--recv-buf-size",
    "--crossdomain-xml",
    "--max-idle-conns-per-host",
    "--listeners",
];

/// MinIO flags without a value and without an equivalent here.
const MINIO_IGNORED: &[&str] = &["--no-compat"];

fn parse_server(args: &[String]) -> Result<ServeOpts, String> {
    let mut address = env(&["FLASHSCRIBE_ADDRESS", "MINIO_ADDRESS"]);
    let mut console_address = env(&["FLASHSCRIBE_CONSOLE_ADDRESS", "MINIO_CONSOLE_ADDRESS"]);
    let mut quiet = false;
    let mut certs_dir = env(&["FLASHSCRIBE_CERTS_DIR", "MINIO_CERTS_DIR"]).map(Into::into);
    let mut dirs = Vec::new();
    let mut pool_sizes: Vec<usize> = Vec::new();
    // MinIO's convention: every argument with an ellipsis is a pool; plain
    // paths together form one.
    let mut add_pool = |dirs: &mut Vec<String>, d: &str| -> Result<(), String> {
        let more = expand(d)?;
        if d.contains("...") || pool_sizes.is_empty() {
            pool_sizes.push(more.len());
        } else if let Some(last) = pool_sizes.last_mut() {
            *last += more.len();
        }
        dirs.extend(more);
        Ok(())
    };
    let mut cluster_dir = env(&["FLASHSCRIBE_CLUSTER_DIR"]).map(std::path::PathBuf::from);
    let (mut init, mut join, mut join_peer) = (false, None, None);
    let mut advertise = env(&["FLASHSCRIBE_ADVERTISE"]);
    let mut rack = env(&["FLASHSCRIBE_RACK"]).unwrap_or_else(|| "default".into());
    let mut cluster_ca = env(&["FLASHSCRIBE_CLUSTER_CA"]);
    let mut acme_domains: Vec<String> = env(&["FLASHSCRIBE_ACME_DOMAINS"])
        .map(|v| {
            v.split(',')
                .map(|d| d.trim().to_string())
                .filter(|d| !d.is_empty())
                .collect()
        })
        .unwrap_or_default();
    let mut acme_email = env(&["FLASHSCRIBE_ACME_EMAIL"]);
    let mut acme_directory =
        env(&["FLASHSCRIBE_ACME_DIRECTORY"]).unwrap_or_else(|| acme::LETS_ENCRYPT.into());
    let mut acme_http = env(&["FLASHSCRIBE_ACME_HTTP_ADDRESS"]).unwrap_or_else(|| ":80".into());
    let mut acme_ca = env(&["FLASHSCRIBE_ACME_CA"]);
    let mut expect_nodes: usize = env(&["FLASHSCRIBE_CLUSTER_NODES"])
        .and_then(|v| v.parse().ok())
        .unwrap_or(1);
    let mut files = FileServers::from_env()?;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        // `--flag=value`, as MinIO's command line also allows.
        let (a, mut inline) = match a.split_once('=') {
            Some((f, v)) if f.starts_with("--") => (f, Some(v.to_string())),
            _ => (a.as_str(), None),
        };
        let mut value = || -> Result<String, String> {
            match inline.take() {
                Some(v) => Ok(v),
                None => it.next().cloned().ok_or_else(|| USAGE.to_string()),
            }
        };
        match a {
            "--sftp" => files.set("sftp", &value()?)?,
            "--ftp" => files.set("ftp", &value()?)?,
            "--address" => address = Some(value()?),
            "--certs-dir" | "-S" => certs_dir = Some(value()?.into()),
            "--cluster-dir" => cluster_dir = Some(value()?.into()),
            "--cluster-init" => init = true,
            "--join" => join = Some(value()?),
            "--join-peer" => join_peer = Some(value()?),
            "--advertise" => advertise = Some(value()?),
            "--rack" => rack = value()?,
            "--cluster-ca" => cluster_ca = Some(value()?),
            "--acme-domain" => acme_domains.extend(
                value()?
                    .split(',')
                    .map(|d| d.trim().to_string())
                    .filter(|d| !d.is_empty()),
            ),
            "--acme-email" => acme_email = Some(value()?),
            "--acme-directory" => acme_directory = value()?,
            "--acme-http" => acme_http = value()?,
            "--acme-ca" => acme_ca = Some(value()?),
            "--cluster-nodes" => {
                expect_nodes = value()?
                    .parse()
                    .map_err(|_| "--cluster-nodes takes a number")?;
            }
            "--console-address" => console_address = Some(value()?),
            // MinIO's global flags. --json and --anonymous are accepted and
            // change nothing: logs stay plain text.
            "--quiet" => quiet = true,
            "--json" | "--anonymous" => {}
            flag if MINIO_IGNORED_WITH_VALUE.contains(&flag) => {
                let v = value()?;
                eprintln!("WARNING: ignoring MinIO flag {flag} {v} (no Flashscribe equivalent)");
            }
            flag if MINIO_IGNORED.contains(&flag) => {
                eprintln!("WARNING: ignoring MinIO flag {flag} (no Flashscribe equivalent)");
            }
            flag if flag.starts_with('-') => return Err(format!("unknown flag {flag}\n{USAGE}")),
            d => add_pool(&mut dirs, d)?,
        }
    }
    if dirs.is_empty()
        && let Some(v) = env(&["FLASHSCRIBE_VOLUMES", "MINIO_VOLUMES"])
    {
        for d in v.split_whitespace() {
            add_pool(&mut dirs, d)?;
        }
    }
    if dirs.is_empty() {
        add_pool(&mut dirs, "./data")?;
    }
    let acme = if acme_domains.is_empty() {
        None
    } else {
        // Certificates go to the certs directory (by default ~/.flashscribe/certs).
        if certs_dir.is_none() {
            let home = std::env::var_os("HOME").ok_or("--acme-domain needs --certs-dir or HOME")?;
            certs_dir = Some(std::path::Path::new(&home).join(".flashscribe/certs"));
        }
        Some(acme::AcmeOpts {
            domains: acme_domains,
            email: acme_email,
            directory: acme_directory,
            http_address: normalize_address(&acme_http),
            ca_file: acme_ca,
        })
    };
    // MinIO's default certs directory layout, when present.
    if certs_dir.is_none()
        && let Some(home) = std::env::var_os("HOME")
    {
        for d in [".flashscribe/certs", ".minio/certs"] {
            let p = std::path::Path::new(&home).join(d);
            if p.join(tls::CERT).exists() {
                certs_dir = Some(p);
                break;
            }
        }
    }
    let address = normalize_address(&address.unwrap_or_else(|| "127.0.0.1:9000".into()));
    let console_address = console_address
        .filter(|a| !a.is_empty())
        .map(|a| normalize_address(&a));
    // Cluster mode: asked for, or this node already belongs to a cluster.
    let default_dir =
        std::path::PathBuf::from(format!("{}.cluster", dirs[0].trim_end_matches('/')));
    let dir = cluster_dir.unwrap_or(default_dir);
    let bootstrap = env(&["FLASHSCRIBE_CLUSTER_SECRET"]).filter(|s| !s.is_empty());
    if let Some(b) = &bootstrap
        && b.len() < 16
    {
        return Err("FLASHSCRIBE_CLUSTER_SECRET must be at least 16 characters".into());
    }
    let join_peer = join_peer.or_else(|| env(&["FLASHSCRIBE_CLUSTER_JOIN_PEER"]));
    let cluster = if init
        || join.is_some()
        || (bootstrap.is_some() && join_peer.is_some())
        || dir.join("identity.json").exists()
    {
        let advertise = match advertise {
            Some(a) => a,
            None if address.starts_with("0.0.0.0") => {
                return Err("cluster mode on all interfaces needs --advertise URL (how other nodes reach this one)".into());
            }
            None => format!(
                "{}://{address}",
                if certs_dir.is_some() { "https" } else { "http" }
            ),
        };
        // With a bootstrap secret, the join peer itself creates the cluster.
        let same = |a: &str, b: &str| a.trim_end_matches('/') == b.trim_end_matches('/');
        let init = init
            || (bootstrap.is_some() && join_peer.as_deref().is_some_and(|p| same(p, &advertise)));
        Some(cluster::ClusterOpts {
            dir,
            init,
            join,
            join_peer,
            advertise,
            rack,
            ca_file: cluster_ca,
            bootstrap,
        })
    } else {
        None
    };
    Ok(ServeOpts {
        address,
        console_address,
        quiet,
        dirs,
        pool_sizes,
        certs_dir,
        cluster,
        acme,
        expect_nodes,
        files,
    })
}

fn run(fut: impl std::future::Future<Output = Result<(), String>>) -> ExitCode {
    // Disk syscalls block; under the multi-threaded runtime they run in
    // block_in_place so they never stall other tasks on the same worker.
    fs_core_io::real::set_blocking_hook(|f| match tokio::runtime::Handle::try_current() {
        Ok(h) if h.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread => {
            tokio::task::block_in_place(f)
        }
        _ => f(),
    });
    // Fsyncs run on the blocking pool, so those of one request's shards
    // overlap instead of running one after another.
    fs_core_io::real::set_offload_hook(|job| match tokio::runtime::Handle::try_current() {
        Ok(h) => {
            h.spawn_blocking(job);
        }
        Err(_) => job(),
    });
    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::FAILURE;
        }
    };
    let r = rt.block_on(fut);
    // Background tasks just stop (storage is crash-safe); waiting for them
    // only makes them complain about the runtime going away.
    rt.shutdown_background();
    match r {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

/// glibc's malloc gives threads arenas of their own (up to 8 per core) and
/// keeps what they freed: with the many threads remote drive calls run on,
/// a node's memory grew to several times what it held (640 MiB for 60 MiB
/// of metadata in scripts/bench/metadata-memory.sh, 165 MiB with 2
/// arenas). The arena limit is read at process start, so a server started
/// without one re-executes itself with `MALLOC_ARENA_MAX=4`; set the
/// variable to choose another value. (Release builds use musl, whose
/// allocator has no such arenas.)
fn limit_malloc_arenas() {
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    if std::env::var_os("MALLOC_ARENA_MAX").is_none()
        && let Ok(exe) = std::env::current_exe()
    {
        use std::os::unix::process::CommandExt;
        let e = std::process::Command::new(exe)
            .args(std::env::args_os().skip(1))
            .env("MALLOC_ARENA_MAX", "4")
            .exec();
        eprintln!("note: could not limit malloc arenas: {e}");
    }
}

fn main() -> ExitCode {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    // `minio server /data`, as compose files for MinIO's image write it (its
    // entrypoint takes the program name too).
    if args.first().map(String::as_str) == Some("minio") {
        args.remove(0);
    }
    if matches!(args.first().map(String::as_str), Some("server" | "up")) {
        limit_malloc_arenas();
    }
    match args.first().map(String::as_str) {
        Some("version" | "--version" | "-V") => {
            println!("flashscribe {VERSION}");
            ExitCode::SUCCESS
        }
        Some("server") => match parse_server(&args[1..]) {
            Ok(opts) => {
                // In a container started as root: run as the image's user.
                if let Err(e) = privs::run_as(&privs::server_dirs(&opts)) {
                    eprintln!("error: {e}");
                    return ExitCode::FAILURE;
                }
                update::init();
                let code = run(serve(opts));
                if code != ExitCode::SUCCESS {
                    update::rollback_on_failure("the server exited with an error");
                }
                code
            }
            Err(e) => {
                eprintln!("error: {e}");
                ExitCode::from(2)
            }
        },
        Some("up") => match up::run(&args[1..]) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("error: {e}");
                ExitCode::FAILURE
            }
        },
        _ => {
            eprintln!("{USAGE}");
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{expand, parse_server};

    fn parse(args: &[&str]) -> Result<super::ServeOpts, String> {
        parse_server(&args.iter().map(ToString::to_string).collect::<Vec<_>>())
    }

    #[test]
    fn minio_command_lines() {
        // The command of nearly every MinIO compose file.
        let o = parse(&["/data", "--console-address", ":9001"]).expect("compose");
        assert_eq!(o.console_address.as_deref(), Some("0.0.0.0:9001"));
        assert_eq!(o.dirs, ["/data"]);
        let o = parse(&["--console-address=127.0.0.1:9001", "/data"]).expect("inline");
        assert_eq!(o.console_address.as_deref(), Some("127.0.0.1:9001"));
        let o = parse(&["--quiet", "--json", "--anonymous", "/data"]).expect("globals");
        assert!(o.quiet);
        // MinIO flags with no equivalent are ignored, values and all.
        let o = parse(&[
            "--memlimit",
            "4G",
            "--no-compat",
            "--idle-timeout=30s",
            "/data",
        ])
        .expect("ignored");
        assert_eq!(o.dirs, ["/data"]);
        assert!(parse(&["--console-address"]).is_err());
        assert!(parse(&["--not-a-minio-flag", "/data"]).is_err());
    }

    #[test]
    fn ellipsis() {
        assert_eq!(expand("/d").expect("plain"), ["/d"]);
        assert_eq!(
            expand("/mnt/disk{1...3}/data").expect("one"),
            ["/mnt/disk1/data", "/mnt/disk2/data", "/mnt/disk3/data"]
        );
        assert_eq!(expand("/d{01...02}").expect("width"), ["/d01", "/d02"]);
        assert_eq!(
            expand("/n{1...2}/d{1...2}").expect("nested"),
            ["/n1/d1", "/n1/d2", "/n2/d1", "/n2/d2"]
        );
        assert!(expand("/d{3...1}").is_err());
        assert!(expand("/d{1..3}").is_err());
    }
}
