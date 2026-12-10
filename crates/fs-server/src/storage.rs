//! Drives of other nodes (M6): erasure sets that span nodes read and write
//! remote shards through a small storage RPC.
//!
//! `POST /flashscribe/storage/v1` carries one disk operation, or a `batch`
//! of them on one file (a shard's create, writes and sync in one round
//! trip; see [`RemoteFile`]). The request
//! line is in `x-flashscribe-op` (JSON: op, drive, name, to, offset, len,
//! ts); `x-flashscribe-mac` is HMAC-SHA256 under the cluster's transport
//! key of that JSON and the SHA-256 of the body. Requests older or newer
//! than 60 s are refused, which bounds replays; use TLS between nodes so
//! they cannot be observed at all. Errors keep their kind (`NotFound`
//! matters to the store).
//!
//! [`NodeDisk`] is a drive of the layout: local ([`StdDisk`]) or remote
//! ([`RemoteDisk`]), so one erasure set can mix both.

use std::io;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use fs_core_io::real::{StdDisk, StdFile};
use fs_core_io::{Disk, DiskFile};
use hmac::{Hmac, KeyInit, Mac};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::cluster::Cluster;

const PATH: &str = "/flashscribe/storage/v1";
const SKEW_MS: u64 = 60_000;

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

fn sign(key: &[u8], op: &str, body: &[u8]) -> String {
    let mut m = <Hmac<Sha256> as KeyInit>::new_from_slice(key).expect("any key length");
    m.update(b"flashscribe-storage-v1\n");
    m.update(op.as_bytes());
    m.update(b"\n");
    m.update(&Sha256::digest(body));
    m.finalize()
        .into_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn same(a: &str, b: &str) -> bool {
    a.len() == b.len()
        && a.bytes()
            .zip(b.bytes())
            .fold(0u8, |acc, (x, y)| acc | (x ^ y))
            == 0
}

fn kind_name(k: io::ErrorKind) -> &'static str {
    match k {
        io::ErrorKind::NotFound => "NotFound",
        io::ErrorKind::AlreadyExists => "AlreadyExists",
        io::ErrorKind::InvalidInput => "InvalidInput",
        io::ErrorKind::UnexpectedEof => "UnexpectedEof",
        _ => "Other",
    }
}

fn kind_of(s: &str) -> io::ErrorKind {
    match s {
        "NotFound" => io::ErrorKind::NotFound,
        "AlreadyExists" => io::ErrorKind::AlreadyExists,
        "InvalidInput" => io::ErrorKind::InvalidInput,
        "UnexpectedEof" => io::ErrorKind::UnexpectedEof,
        _ => io::ErrorKind::Other,
    }
}

/// Serves this node's drives to the others.
#[derive(Debug)]
pub struct StorageServer {
    key: Vec<u8>,
    drives: Vec<StdDisk>,
}

/// A response: status, body.
pub type Answer = (u16, Vec<u8>);

impl StorageServer {
    /// Serves `drives` (indices as in this node's drive list).
    pub fn new(key: Vec<u8>, drives: Vec<StdDisk>) -> Self {
        Self { key, drives }
    }

    fn err(e: &io::Error) -> Answer {
        (
            500,
            json!({"kind": kind_name(e.kind()), "error": e.to_string()})
                .to_string()
                .into_bytes(),
        )
    }

    /// Handles one request (`op`: the `x-flashscribe-op` header).
    pub async fn handle(&self, op: Option<&str>, mac: Option<&str>, body: &[u8]) -> Answer {
        let (Some(op), Some(mac)) = (op, mac) else {
            return (403, b"{\"error\":\"unsigned\"}".to_vec());
        };
        if !same(mac, &sign(&self.key, op, body)) {
            return (403, b"{\"error\":\"bad signature\"}".to_vec());
        }
        let Ok(req) = serde_json::from_str::<Value>(op) else {
            return (400, b"{\"error\":\"bad request\"}".to_vec());
        };
        let ts = req["ts"].as_u64().unwrap_or(0);
        if now_ms().abs_diff(ts) > SKEW_MS {
            return (
                403,
                b"{\"error\":\"stale request (clocks out of sync?)\"}".to_vec(),
            );
        }
        let Some(d) = req["drive"]
            .as_u64()
            .and_then(|i| self.drives.get(usize::try_from(i).ok()?))
        else {
            return (404, b"{\"error\":\"no such drive\"}".to_vec());
        };
        let name = req["name"].as_str().unwrap_or("");
        let offset = req["offset"].as_u64().unwrap_or(0);
        let r: io::Result<Vec<u8>> = match req["op"].as_str().unwrap_or("") {
            "list" => d
                .list()
                .await
                .map(|l| serde_json::to_vec(&l).unwrap_or_default()),
            "sync_dir" => d.sync_dir().await.map(|()| Vec::new()),
            "space" => d.space().await.map(|s| {
                serde_json::to_vec(&s.map(|(f, t)| json!({"free": f, "total": t})))
                    .unwrap_or_default()
            }),
            "create" => d.create(name).await.map(|_| Vec::new()),
            "remove" => d.remove(name).await.map(|()| Vec::new()),
            "rename" => d
                .rename(name, req["to"].as_str().unwrap_or(""))
                .await
                .map(|()| Vec::new()),
            // With `peek`, also the file's length and its first `peek`
            // bytes (at most 64 KiB): what a shard check reads next, in the
            // same round trip. Without it, an empty answer (older callers).
            "exists" => match (d.open(name).await, req["peek"].as_u64()) {
                (Ok(_), None) => Ok(Vec::new()),
                (Ok(f), Some(peek)) => match f.len().await {
                    Ok(len) => {
                        let mut buf = vec![0u8; peek.min(64 << 10).min(len) as usize];
                        let mut n = 0;
                        while n < buf.len() {
                            match f.read_at(n as u64, &mut buf[n..]).await {
                                Ok(0) => break,
                                Ok(k) => n += k,
                                Err(e) => return Self::err(&e),
                            }
                        }
                        buf.truncate(n);
                        let mut out = len.to_le_bytes().to_vec();
                        out.extend_from_slice(&buf);
                        Ok(out)
                    }
                    Err(e) => Err(e),
                },
                (Err(e), _) => Err(e),
            },
            "read" => {
                let len = req["len"].as_u64().unwrap_or(0).min(64 << 20) as usize;
                match d.open(name).await {
                    Ok(f) => {
                        let mut buf = vec![0u8; len];
                        let mut n = 0;
                        // Fill as much as the file has (a short read at EOF).
                        loop {
                            match f.read_at(offset + n as u64, &mut buf[n..]).await {
                                Ok(0) => break,
                                Ok(k) => {
                                    n += k;
                                    if n == len {
                                        break;
                                    }
                                }
                                Err(e) => return Self::err(&e),
                            }
                        }
                        buf.truncate(n);
                        Ok(buf)
                    }
                    Err(e) => Err(e),
                }
            }
            "write" => match d.open(name).await {
                Ok(f) => f.write_at(offset, body).await.map(|()| Vec::new()),
                Err(e) => Err(e),
            },
            "len" => match d.open(name).await {
                Ok(f) => f.len().await.map(|l| l.to_string().into_bytes()),
                Err(e) => Err(e),
            },
            "truncate" => match d.open(name).await {
                Ok(f) => f.truncate(offset).await.map(|()| Vec::new()),
                Err(e) => Err(e),
            },
            "sync" => match d.open(name).await {
                Ok(f) => f.sync().await.map(|()| Vec::new()),
                Err(e) => Err(e),
            },
            "batch" => Self::batch(d, name, &req, body).await,
            _ => return (400, b"{\"error\":\"unknown op\"}".to_vec()),
        };
        match r {
            Ok(b) => (200, b),
            Err(e) => Self::err(&e),
        }
    }
}

impl StorageServer {
    /// Several operations on one file, in order, stopping at the first
    /// error: `ops` lists them (`create`, `write` with `offset` and `len`,
    /// `truncate` with `offset`, `sync`) and the body holds the writes'
    /// bytes one after the other. With `sync_dir`, the drive's directory
    /// is synced last (the file's create is then durable too).
    async fn batch(d: &StdDisk, name: &str, req: &Value, body: &[u8]) -> io::Result<Vec<u8>> {
        let ops = req["ops"].as_array().cloned().unwrap_or_default();
        let mut file: Option<StdFile> = None;
        let mut at = 0usize;
        for op in &ops {
            let offset = op["offset"].as_u64().unwrap_or(0);
            if op["op"] == "create" {
                file = Some(d.create(name).await?);
                continue;
            }
            let f = match &file {
                Some(f) => f,
                None => file.insert(d.open(name).await?),
            };
            match op["op"].as_str().unwrap_or("") {
                "write" => {
                    let len = usize::try_from(op["len"].as_u64().unwrap_or(0))
                        .map_err(io::Error::other)?;
                    let data = body.get(at..at.saturating_add(len)).ok_or_else(|| {
                        io::Error::new(io::ErrorKind::InvalidInput, "short batch body")
                    })?;
                    f.write_at(offset, data).await?;
                    at += len;
                }
                "truncate" => f.truncate(offset).await?,
                "sync" => f.sync().await?,
                other => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("unknown batch op {other:?}"),
                    ));
                }
            }
        }
        if req["sync_dir"].as_bool() == Some(true) {
            d.sync_dir().await?;
        }
        Ok(Vec::new())
    }
}

/// Directory changes made through a [`RemoteDisk`] (shared by its clones):
/// `sync_dir` goes out only if something changed since the last one.
#[derive(Debug, Default)]
struct DirState {
    changed: std::sync::atomic::AtomicU64,
    synced: std::sync::atomic::AtomicU64,
    /// The node does not know `batch` (an older build): one call per
    /// operation, as before.
    legacy: std::sync::atomic::AtomicBool,
}

/// A drive of another node.
#[derive(Clone)]
pub struct RemoteDisk {
    cluster: Arc<Cluster>,
    node: fs_raft::NodeId,
    drive: usize,
    dir: Arc<DirState>,
}

impl std::fmt::Debug for RemoteDisk {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "RemoteDisk(node {}, drive {})", self.node, self.drive)
    }
}

impl RemoteDisk {
    /// Drive `drive` of `node`, reached through `cluster`'s address book.
    pub fn new(cluster: Arc<Cluster>, node: fs_raft::NodeId, drive: usize) -> Self {
        Self {
            cluster,
            node,
            drive,
            dir: Arc::default(),
        }
    }

    fn dir_changed(&self) {
        self.dir
            .changed
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }

    fn legacy(&self) -> bool {
        self.dir.legacy.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// One call. The HTTP request runs on the runtime's blocking pool and
    /// is awaited, so a store's shard operations on several remote drives
    /// overlap instead of running one after the other.
    async fn call(&self, mut op: Value, body: Vec<u8>) -> io::Result<Vec<u8>> {
        let addr = self
            .cluster
            .addr_of(self.node)
            .ok_or_else(|| io::Error::other(format!("node {} has no known address", self.node)))?;
        op["drive"] = json!(self.drive);
        op["ts"] = json!(now_ms());
        let op = op.to_string();
        let mac = sign(self.cluster.transport_key(), &op, &body);
        let url = format!("{}{PATH}", addr.trim_end_matches('/'));
        let agent = self.cluster.agent();
        let (node, drive) = (self.node, self.drive);
        let blocking = move || call_blocking(&agent, &url, &op, &mac, &body, node, drive);
        match tokio::runtime::Handle::try_current() {
            Ok(h) => h
                .spawn_blocking(blocking)
                .await
                .map_err(|e| io::Error::other(format!("node {node} drive {drive}: {e}")))?,
            Err(_) => blocking(),
        }
    }
}

fn call_blocking(
    agent: &ureq::Agent,
    url: &str,
    op: &str,
    mac: &str,
    body: &[u8],
    node: fs_raft::NodeId,
    drive: usize,
) -> io::Result<Vec<u8>> {
    let r = agent
        .post(url)
        .set("x-flashscribe-op", op)
        .set("x-flashscribe-mac", mac)
        .timeout(Duration::from_secs(30))
        .send_bytes(body)
        .map_err(Box::new);
    let read = |resp: ureq::Response| -> io::Result<Vec<u8>> {
        let mut out = Vec::new();
        std::io::Read::read_to_end(&mut resp.into_reader(), &mut out)?;
        Ok(out)
    };
    match r {
        Ok(resp) => read(resp),
        Err(e) if matches!(*e, ureq::Error::Status(..)) => {
            let ureq::Error::Status(_, resp) = *e else {
                unreachable!("checked")
            };
            let v: Value = serde_json::from_slice(&read(resp)?).unwrap_or_default();
            Err(io::Error::new(
                kind_of(v["kind"].as_str().unwrap_or("")),
                format!(
                    "node {node} drive {drive}: {}",
                    v["error"].as_str().unwrap_or("error")
                ),
            ))
        }
        Err(e) => Err(io::Error::other(format!("node {node} drive {drive}: {e}"))),
    }
}

/// A file on a [`RemoteDisk`].
///
/// Changes are sent in batches: `create`, writes and truncates wait in
/// [`Pending`] and go out in one request with the next `sync` (or once
/// [`FLUSH_AT`] bytes are waiting, or before a read or `len`), so a shard
/// write is one round trip instead of one per operation. Their errors show
/// at that request, which is where the store looks (it counts a shard only
/// once `sync` succeeded). A handle dropped without a `sync` may leave its
/// changes unsent, as an unsynced local file may lose them in a crash.
#[derive(Debug, Clone)]
pub struct RemoteFile {
    disk: RemoteDisk,
    name: String,
    /// The length and first bytes, as the open saw them (dropped on a
    /// write or truncate through this handle): a shard check (open, read
    /// the header, the length) then costs one round trip, not three.
    peek: Arc<std::sync::Mutex<Peek>>,
    pending: Arc<std::sync::Mutex<Pending>>,
    /// One batch in flight per file, so they apply in order.
    sending: Arc<tokio::sync::Mutex<()>>,
}

/// Changes not sent yet.
#[derive(Debug, Default)]
struct Pending {
    ops: Vec<Value>,
    body: Vec<u8>,
    /// Created by this handle and its directory entry not synced yet.
    created: bool,
}

/// Waiting write bytes that make a file send them without a `sync`.
const FLUSH_AT: usize = 1 << 20;

/// A file's length and first bytes.
type Peek = Option<(u64, Vec<u8>)>;

/// Bytes fetched with an open (a shard header is 64 bytes or so; a small
/// inline-sized read fits too).
const PEEK: u64 = 4096;

impl RemoteFile {
    fn new(disk: &RemoteDisk, name: &str, peek: Peek, pending: Pending) -> Self {
        Self {
            disk: disk.clone(),
            name: name.to_string(),
            peek: Arc::new(std::sync::Mutex::new(peek)),
            pending: Arc::new(std::sync::Mutex::new(pending)),
            sending: Arc::default(),
        }
    }

    fn peeked(&self) -> std::sync::MutexGuard<'_, Peek> {
        self.peek.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn pending(&self) -> std::sync::MutexGuard<'_, Pending> {
        self.pending.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Queues an operation (and its bytes); sends what waits once it is
    /// large.
    async fn queue(&self, op: Value, data: &[u8]) -> io::Result<()> {
        let big = {
            let mut p = self.pending();
            p.ops.push(op);
            p.body.extend_from_slice(data);
            p.body.len() >= FLUSH_AT
        };
        if big { self.flush(false).await } else { Ok(()) }
    }

    /// Sends what waits, ending with a `sync` (and the directory's, for a
    /// file this handle created) if `sync`.
    async fn flush(&self, sync: bool) -> io::Result<()> {
        let _one = self.sending.lock().await;
        let (mut ops, body, created) = {
            let mut p = self.pending();
            let created = sync && std::mem::take(&mut p.created);
            (
                std::mem::take(&mut p.ops),
                std::mem::take(&mut p.body),
                created,
            )
        };
        if sync {
            ops.push(json!({"op": "sync"}));
        }
        if ops.is_empty() {
            return Ok(());
        }
        let r = if self.disk.legacy() {
            Err(io::Error::other("unknown op"))
        } else {
            self.disk
                .call(
                    json!({"op": "batch", "name": self.name, "ops": ops, "sync_dir": created}),
                    body.clone(),
                )
                .await
                .map(|_| ())
        };
        match r {
            Err(e) if e.to_string().ends_with("unknown op") => {
                // An older node: the same operations one by one; its
                // directory sync is the caller's `sync_dir`, as before.
                self.disk
                    .dir
                    .legacy
                    .store(true, std::sync::atomic::Ordering::SeqCst);
                let mut at = 0usize;
                for op in ops {
                    let mut op = op;
                    op["name"] = json!(self.name);
                    let data = if op["op"] == "write" {
                        let len = op["len"].as_u64().unwrap_or(0) as usize;
                        let d = body[at..at + len].to_vec();
                        at += len;
                        d
                    } else {
                        Vec::new()
                    };
                    if op["op"] == "create" {
                        self.disk.dir_changed();
                    }
                    self.disk.call(op, data).await?;
                }
                Ok(())
            }
            r => {
                if r.is_err() && created {
                    // Not known to be in the directory durably.
                    self.disk.dir_changed();
                }
                r
            }
        }
    }
}

impl Disk for RemoteDisk {
    type File = RemoteFile;

    async fn create(&self, name: &str) -> io::Result<RemoteFile> {
        // Sent with the file's first batch.
        Ok(RemoteFile::new(
            self,
            name,
            Some((0, Vec::new())),
            Pending {
                ops: vec![json!({"op": "create"})],
                body: Vec::new(),
                created: true,
            },
        ))
    }

    async fn open(&self, name: &str) -> io::Result<RemoteFile> {
        let b = self
            .call(
                json!({"op": "exists", "name": name, "peek": PEEK}),
                Vec::new(),
            )
            .await?;
        // An older node answers nothing: no peek, every read goes out.
        let peek = (b.len() >= 8).then(|| {
            let mut len = [0u8; 8];
            len.copy_from_slice(&b[..8]);
            (u64::from_le_bytes(len), b[8..].to_vec())
        });
        Ok(RemoteFile::new(self, name, peek, Pending::default()))
    }

    async fn remove(&self, name: &str) -> io::Result<()> {
        let r = self
            .call(json!({"op": "remove", "name": name}), Vec::new())
            .await
            .map(|_| ());
        self.dir_changed();
        r
    }

    async fn rename(&self, from: &str, to: &str) -> io::Result<()> {
        let r = self
            .call(json!({"op": "rename", "name": from, "to": to}), Vec::new())
            .await
            .map(|_| ());
        self.dir_changed();
        r
    }

    async fn list(&self) -> io::Result<Vec<String>> {
        let b = self.call(json!({"op": "list"}), Vec::new()).await?;
        serde_json::from_slice(&b).map_err(io::Error::other)
    }

    async fn sync_dir(&self) -> io::Result<()> {
        // Nothing changed the directory through this drive handle since the
        // last sync (a batch that created a file synced it already).
        use std::sync::atomic::Ordering::SeqCst;
        let changed = self.dir.changed.load(SeqCst);
        if changed == self.dir.synced.load(SeqCst) {
            return Ok(());
        }
        self.call(json!({"op": "sync_dir"}), Vec::new()).await?;
        self.dir.synced.fetch_max(changed, SeqCst);
        Ok(())
    }

    async fn space(&self) -> io::Result<Option<(u64, u64)>> {
        let b = self.call(json!({"op": "space"}), Vec::new()).await?;
        let v: Value = serde_json::from_slice(&b).unwrap_or(Value::Null);
        Ok(v["free"].as_u64().zip(v["total"].as_u64()))
    }
}

impl DiskFile for RemoteFile {
    async fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        if !self.pending().ops.is_empty() {
            self.flush(false).await?;
        }
        if let Some((len, head)) = self.peeked().as_ref() {
            // Within what the open fetched (or wholly past the end).
            let end = offset.saturating_add(buf.len() as u64);
            if end <= head.len() as u64 || (head.len() as u64 == *len && offset <= *len) {
                let from = (offset as usize).min(head.len());
                let n = buf.len().min(head.len() - from);
                buf[..n].copy_from_slice(&head[from..from + n]);
                return Ok(n);
            }
        }
        let b = self
            .disk
            .call(
                json!({"op": "read", "name": self.name, "offset": offset, "len": buf.len()}),
                Vec::new(),
            )
            .await?;
        let n = b.len().min(buf.len());
        buf[..n].copy_from_slice(&b[..n]);
        Ok(n)
    }

    async fn write_at(&self, offset: u64, data: &[u8]) -> io::Result<()> {
        *self.peeked() = None;
        self.queue(
            json!({"op": "write", "offset": offset, "len": data.len()}),
            data,
        )
        .await
    }

    async fn len(&self) -> io::Result<u64> {
        if !self.pending().ops.is_empty() {
            self.flush(false).await?;
        }
        if let Some((len, _)) = self.peeked().as_ref() {
            return Ok(*len);
        }
        let b = self
            .disk
            .call(json!({"op": "len", "name": self.name}), Vec::new())
            .await?;
        String::from_utf8_lossy(&b)
            .trim()
            .parse()
            .map_err(io::Error::other)
    }

    async fn truncate(&self, len: u64) -> io::Result<()> {
        *self.peeked() = None;
        self.queue(json!({"op": "truncate", "offset": len}), &[])
            .await
    }

    async fn sync(&self) -> io::Result<()> {
        self.flush(true).await
    }
}

/// A drive of the cluster's layout: on this node or another.
#[derive(Debug, Clone)]
pub enum NodeDisk {
    /// A drive of this node.
    Local(StdDisk),
    /// A drive of another node.
    Remote(RemoteDisk),
    /// A slot no drive was given for (a retired pool's drive, or a failed
    /// one): always offline.
    Absent,
}

/// Test hook: `FLASHSCRIBE_TEST_DRIVE_BYTES=PREFIX=BYTES[;PREFIX=BYTES...]`
/// gives drives whose directory starts with PREFIX a capacity of BYTES
/// (their free space is that minus what they hold), so pools on one
/// filesystem can differ in free space, as rebalancing needs.
fn test_capacity(root: &std::path::Path) -> Option<u64> {
    static RULES: std::sync::OnceLock<Vec<(String, u64)>> = std::sync::OnceLock::new();
    let rules = RULES.get_or_init(|| {
        std::env::var("FLASHSCRIBE_TEST_DRIVE_BYTES")
            .unwrap_or_default()
            .split(';')
            .filter_map(|r| {
                let (p, b) = r.rsplit_once('=')?;
                Some((p.to_string(), b.trim().parse().ok()?))
            })
            .collect()
    });
    let root = root.to_string_lossy();
    rules
        .iter()
        .find(|(p, _)| !p.is_empty() && root.starts_with(p.as_str()))
        .map(|(_, b)| *b)
}

/// Bytes of the files under `dir`.
fn dir_bytes(dir: &std::path::Path) -> u64 {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return 0;
    };
    entries
        .flatten()
        .map(|e| match e.file_type() {
            Ok(t) if t.is_dir() => dir_bytes(&e.path()),
            Ok(_) => e.metadata().map(|m| m.len()).unwrap_or(0),
            Err(_) => 0,
        })
        .sum()
}

fn absent() -> io::Error {
    io::Error::new(io::ErrorKind::NotFound, "no drive given for this slot")
}

/// A file on a [`NodeDisk`].
#[derive(Debug)]
pub enum NodeFile {
    /// Local.
    Local(StdFile),
    /// Remote.
    Remote(RemoteFile),
}

impl Disk for NodeDisk {
    type File = NodeFile;

    async fn create(&self, name: &str) -> io::Result<NodeFile> {
        match self {
            Self::Local(d) => d.create(name).await.map(NodeFile::Local),
            Self::Remote(d) => d.create(name).await.map(NodeFile::Remote),
            Self::Absent => Err(absent()),
        }
    }
    async fn open(&self, name: &str) -> io::Result<NodeFile> {
        match self {
            Self::Local(d) => d.open(name).await.map(NodeFile::Local),
            Self::Remote(d) => d.open(name).await.map(NodeFile::Remote),
            Self::Absent => Err(absent()),
        }
    }
    async fn remove(&self, name: &str) -> io::Result<()> {
        match self {
            Self::Local(d) => d.remove(name).await,
            Self::Remote(d) => d.remove(name).await,
            Self::Absent => Err(absent()),
        }
    }
    async fn rename(&self, from: &str, to: &str) -> io::Result<()> {
        match self {
            Self::Local(d) => d.rename(from, to).await,
            Self::Remote(d) => d.rename(from, to).await,
            Self::Absent => Err(absent()),
        }
    }
    async fn list(&self) -> io::Result<Vec<String>> {
        match self {
            Self::Local(d) => d.list().await,
            Self::Remote(d) => d.list().await,
            Self::Absent => Err(absent()),
        }
    }
    async fn sync_dir(&self) -> io::Result<()> {
        match self {
            Self::Local(d) => d.sync_dir().await,
            Self::Remote(d) => d.sync_dir().await,
            Self::Absent => Err(absent()),
        }
    }
    async fn space(&self) -> io::Result<Option<(u64, u64)>> {
        match self {
            Self::Local(d) => match test_capacity(d.root()) {
                Some(total) => {
                    let used = dir_bytes(d.root());
                    Ok(Some((total.saturating_sub(used), total)))
                }
                None => d.space().await,
            },
            Self::Remote(d) => d.space().await,
            Self::Absent => Err(absent()),
        }
    }
}

impl DiskFile for NodeFile {
    async fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Local(f) => f.read_at(offset, buf).await,
            Self::Remote(f) => f.read_at(offset, buf).await,
        }
    }
    async fn write_at(&self, offset: u64, data: &[u8]) -> io::Result<()> {
        match self {
            Self::Local(f) => f.write_at(offset, data).await,
            Self::Remote(f) => f.write_at(offset, data).await,
        }
    }
    async fn len(&self) -> io::Result<u64> {
        match self {
            Self::Local(f) => f.len().await,
            Self::Remote(f) => f.len().await,
        }
    }
    async fn truncate(&self, len: u64) -> io::Result<()> {
        match self {
            Self::Local(f) => f.truncate(len).await,
            Self::Remote(f) => f.truncate(len).await,
        }
    }
    async fn sync(&self) -> io::Result<()> {
        match self {
            Self::Local(f) => f.sync().await,
            Self::Remote(f) => f.sync().await,
        }
    }
}

/// The cluster's drive layout: which node's which drive is shard slot `i`
/// of the erasure set. Created once (compare-and-swap) when the expected
/// number of nodes have registered their drives, then the same on every
/// node.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Layout {
    /// `(node, drive index on that node)` per slot.
    pub drives: Vec<(fs_raft::NodeId, usize)>,
    /// Pools and their erasure sets, as slot indices (empty in layouts
    /// written before pools: one pool over every slot).
    #[serde(default)]
    pub pools: Vec<Vec<Vec<usize>>>,
}

impl Layout {
    /// The store topology (pool -> set -> slot).
    pub fn topology(&self) -> Vec<Vec<Vec<usize>>> {
        if self.pools.is_empty() {
            let nodes: Vec<u64> = self.drives.iter().map(|(n, _)| *n).collect();
            vec![fs_store::pools::plan_pool(0, &nodes)]
        } else {
            self.pools.clone()
        }
    }

    /// Appends `nodes`' drives as a new pool.
    fn with_pool(&self, nodes: &[(fs_raft::NodeId, usize)]) -> Self {
        let mut next = self.clone();
        if next.pools.is_empty() {
            next.pools = self.topology();
        }
        let first = next.drives.len();
        let mut added: Vec<(fs_raft::NodeId, usize)> = nodes
            .iter()
            .flat_map(|&(node, n)| (0..n).map(move |d| (node, d)))
            .collect();
        added.sort_by_key(|(node, d)| (*d, *node));
        let owners: Vec<u64> = added.iter().map(|(n, _)| *n).collect();
        next.pools.push(fs_store::pools::plan_pool(first, &owners));
        next.drives.extend(added);
        next
    }
}

const LAYOUT_KEY: &[u8] = b"L/layout";

fn drives_key(node: fs_raft::NodeId) -> Vec<u8> {
    format!("L/drives/{node:016x}").into_bytes()
}

/// Registers this node's drives and waits until the cluster's layout
/// exists (creating it once `expect_nodes` nodes have registered), then
/// returns this node's view of it: local drives as [`NodeDisk::Local`].
pub async fn resolve_layout(
    cluster: &Arc<Cluster>,
    local: &[StdDisk],
    expect_nodes: usize,
) -> Result<(Layout, Vec<NodeDisk>), String> {
    use fs_meta::kvmeta::Kv;
    let kv = crate::cluster::ClusterKv::new(cluster.clone());
    let me = cluster.node_id();
    kv.put(&drives_key(me), Some(local.len().to_string().as_bytes()))?;
    let mut said = false;
    let layout = loop {
        if let Some(b) = kv.get(LAYOUT_KEY)? {
            break serde_json::from_slice::<Layout>(&b).map_err(|e| format!("layout: {e}"))?;
        }
        let rows = kv.scan(b"L/drives/", b"L/drives0", 10_000)?;
        if rows.len() >= expect_nodes.max(1) {
            let mut drives = Vec::new();
            for (k, v) in &rows {
                let node = u64::from_str_radix(&String::from_utf8_lossy(&k[9..]), 16)
                    .map_err(|e| format!("layout: {e}"))?;
                let n: usize = String::from_utf8_lossy(v)
                    .parse()
                    .map_err(|e| format!("layout: {e}"))?;
                drives.extend((0..n).map(|d| (node, d)));
            }
            // Interleave nodes (drive 0 of every node, then drive 1, ...),
            // so consecutive shard slots sit on different nodes.
            drives.sort_by_key(|(node, d)| (*d, *node));
            let owners: Vec<u64> = drives.iter().map(|(n, _)| *n).collect();
            let l = Layout {
                pools: vec![fs_store::pools::plan_pool(0, &owners)],
                drives,
            };
            let b = serde_json::to_vec(&l).map_err(|e| e.to_string())?;
            kv.cas(LAYOUT_KEY, None, Some(&b))?;
            continue;
        }
        if !said {
            eprintln!(
                "cluster: waiting for {} node(s) to register their drives ({} so far)",
                expect_nodes,
                rows.len()
            );
            said = true;
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    };
    // A node added after the layout was made waits for an operator to add
    // it as a new pool (`fsc admin cluster pool add`).
    let layout = {
        let mut l = layout;
        let mut said = false;
        while !l.drives.iter().any(|(n, _)| *n == me) {
            if !said {
                eprintln!(
                    "cluster: this node is not in the drive layout yet; run `fsc admin cluster pool add ALIAS` to add the waiting nodes as a new pool"
                );
                said = true;
            }
            tokio::time::sleep(Duration::from_secs(2)).await;
            if let Some(b) = kv.get(LAYOUT_KEY)? {
                l = serde_json::from_slice(&b).map_err(|e| format!("layout: {e}"))?;
            }
        }
        l
    };
    let mine = layout.drives.iter().filter(|(n, _)| *n == me).count();
    if mine != local.len() {
        return Err(format!(
            "this node has {} drive(s) but the cluster layout has {mine} for it",
            local.len()
        ));
    }
    let disks = layout_disks(cluster, &layout, local);
    Ok((layout, disks))
}

/// A layout's drives as this node reaches them: its own drives directly,
/// the others' over the storage RPC.
pub fn layout_disks(cluster: &Arc<Cluster>, layout: &Layout, local: &[StdDisk]) -> Vec<NodeDisk> {
    let me = cluster.node_id();
    layout
        .drives
        .iter()
        .map(|&(node, d)| match local.get(d) {
            Some(disk) if node == me => NodeDisk::Local(disk.clone()),
            _ => NodeDisk::Remote(RemoteDisk::new(cluster.clone(), node, d)),
        })
        .collect()
}

/// Adds every registered node that is not in the layout as a new pool.
/// The cluster's current drive layout, if it has one.
pub fn current_layout(cluster: &Arc<Cluster>) -> Result<Option<Layout>, String> {
    use fs_meta::kvmeta::Kv;
    let kv = crate::cluster::ClusterKv::new(cluster.clone());
    match kv.get(LAYOUT_KEY)? {
        Some(raw) => serde_json::from_slice(&raw)
            .map(Some)
            .map_err(|e| format!("layout: {e}")),
        None => Ok(None),
    }
}

pub fn add_pool(cluster: &Arc<Cluster>) -> Result<Layout, String> {
    use fs_meta::kvmeta::Kv;
    let kv = crate::cluster::ClusterKv::new(cluster.clone());
    for _ in 0..10 {
        let raw = kv
            .get(LAYOUT_KEY)?
            .ok_or("the cluster has no drive layout yet")?;
        let layout: Layout = serde_json::from_slice(&raw).map_err(|e| format!("layout: {e}"))?;
        let mut waiting = Vec::new();
        for (k, v) in kv.scan(b"L/drives/", b"L/drives0", 10_000)? {
            let node = u64::from_str_radix(&String::from_utf8_lossy(&k[9..]), 16)
                .map_err(|e| format!("layout: {e}"))?;
            let n: usize = String::from_utf8_lossy(&v)
                .parse()
                .map_err(|e| format!("layout: {e}"))?;
            if !layout.drives.iter().any(|(m, _)| *m == node) {
                waiting.push((node, n));
            }
        }
        if waiting.is_empty() {
            return Err("no registered node is waiting to be added".into());
        }
        let next = layout.with_pool(&waiting);
        let b = serde_json::to_vec(&next).map_err(|e| e.to_string())?;
        if kv.cas(LAYOUT_KEY, Some(&raw), Some(&b))? {
            return Ok(next);
        }
    }
    Err("the layout kept changing; try again".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layouts_grow_by_pools() {
        let l = Layout {
            drives: vec![(1, 0), (2, 0), (1, 1), (2, 1)],
            pools: Vec::new(),
        };
        assert_eq!(l.topology(), vec![vec![vec![0, 1, 2, 3]]]);
        let next = l.with_pool(&[(3, 4), (4, 4)]);
        assert_eq!(next.drives.len(), 12);
        let t = next.topology();
        assert_eq!(t.len(), 2);
        assert_eq!(t[0], vec![vec![0, 1, 2, 3]], "old slots unchanged");
        let new: Vec<usize> = t[1].iter().flatten().copied().collect();
        assert_eq!(new.len(), 8);
        assert!(new.iter().all(|&s| s >= 4));
        // Interleaved: consecutive slots on different nodes.
        assert_ne!(next.drives[4].0, next.drives[5].0);
    }
}
