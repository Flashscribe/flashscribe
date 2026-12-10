//! SFTP server mode: buckets and objects over SSH (password logins with an
//! access key and secret key, or an LDAP user name and password). Every
//! operation goes through [`crate::bridge`], so it is an authorized S3
//! request.

use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;
use std::sync::Arc;

use bytes::Bytes;
use russh::keys::{PrivateKey, ssh_key};
use russh::server::{Auth, ChannelOpenHandle, Msg, Session as SshSession};
use russh::{Channel, ChannelId, MethodKind, MethodSet};
use russh_sftp::protocol::{
    Attrs, Data, File, FileAttributes, Handle, Name, OpenFlags, SftpHandle, SftpString, Status,
    StatusCode, Version,
};
use tokio::sync::Mutex;

use crate::bridge::{self, Bridge, Entry, FsError, Loc, Upload};

/// Bytes fetched ahead of a reader.
const READ_AHEAD: u64 = 4 * 1024 * 1024;
/// Out-of-order writes held back, at most.
const MAX_PENDING: usize = 64 * 1024 * 1024;
/// Entries per READDIR answer.
const DIR_BATCH: usize = 256;

/// The host key: from `path` (OpenSSH format) or else the one kept in the
/// store (`stored`), made on first start and shared by every node.
pub fn host_key(
    path: Option<&str>,
    stored: Option<String>,
) -> Result<(PrivateKey, Option<String>), String> {
    if let Some(p) = path {
        let pem = std::fs::read_to_string(p).map_err(|e| format!("SFTP host key {p}: {e}"))?;
        let key =
            PrivateKey::from_openssh(pem.trim()).map_err(|e| format!("SFTP host key {p}: {e}"))?;
        return Ok((key, None));
    }
    if let Some(pem) = stored {
        let key =
            PrivateKey::from_openssh(pem.trim()).map_err(|e| format!("SFTP host key: {e}"))?;
        return Ok((key, None));
    }
    let mut seed = [0u8; 32];
    ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut seed)
        .map_err(|_| "no randomness for the SFTP host key".to_string())?;
    let pair = ssh_key::private::Ed25519Keypair::from_seed(&seed);
    let key = PrivateKey::from(pair);
    let pem = key
        .to_openssh(ssh_key::LineEnding::LF)
        .map_err(|e| e.to_string())?
        .to_string();
    Ok((key, Some(pem)))
}

/// Serves SFTP on `listener` until the process ends.
pub async fn serve(listener: tokio::net::TcpListener, key: PrivateKey, bridge: Arc<Bridge>) {
    let config = Arc::new(russh::server::Config {
        methods: MethodSet::from(&[MethodKind::Password][..]),
        auth_rejection_time: std::time::Duration::from_secs(1),
        auth_rejection_time_initial: Some(std::time::Duration::ZERO),
        inactivity_timeout: Some(std::time::Duration::from_secs(600)),
        keepalive_interval: Some(std::time::Duration::from_secs(30)),
        keys: vec![key],
        nodelay: true,
        ..Default::default()
    });
    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(v) => v,
            Err(e) => {
                eprintln!("sftp accept: {e}");
                continue;
            }
        };
        let handler = Ssh {
            bridge: bridge.clone(),
            peer,
            session: None,
            channels: Arc::new(Mutex::new(HashMap::new())),
        };
        let config = config.clone();
        tokio::spawn(async move {
            match russh::server::run_stream(config, stream, handler).await {
                Ok(running) => {
                    let _ = running.await;
                }
                Err(e) => eprintln!("sftp {peer}: {e}"),
            }
        });
    }
}

struct Ssh {
    bridge: Arc<Bridge>,
    peer: SocketAddr,
    session: Option<bridge::Session>,
    channels: Arc<Mutex<HashMap<ChannelId, Channel<Msg>>>>,
}

fn reject() -> Auth {
    Auth::Reject {
        proceed_with_methods: None,
        partial_success: false,
    }
}

impl russh::server::Handler for Ssh {
    type Error = russh::Error;

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        match self.bridge.login(user, password, self.peer).await {
            Ok(s) => {
                self.session = Some(s);
                Ok(Auth::Accept)
            }
            Err(_) => Ok(reject()),
        }
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        reply: ChannelOpenHandle,
        _session: &mut SshSession,
    ) -> Result<(), Self::Error> {
        self.channels.lock().await.insert(channel.id(), channel);
        reply.accept().await;
        Ok(())
    }

    async fn channel_eof(
        &mut self,
        channel: ChannelId,
        session: &mut SshSession,
    ) -> Result<(), Self::Error> {
        session.close(channel)?;
        Ok(())
    }

    async fn subsystem_request(
        &mut self,
        channel_id: ChannelId,
        name: &str,
        session: &mut SshSession,
    ) -> Result<(), Self::Error> {
        let (Some(s), true) = (self.session.clone(), name == "sftp") else {
            session.channel_failure(channel_id)?;
            return Ok(());
        };
        let Some(channel) = self.channels.lock().await.remove(&channel_id) else {
            session.channel_failure(channel_id)?;
            return Ok(());
        };
        session.channel_success(channel_id)?;
        let fs = Sftp {
            s,
            handles: HashMap::new(),
            next: 0,
        };
        russh_sftp::server::run(channel.into_stream(), fs).await;
        Ok(())
    }
}

enum Open {
    Read {
        bucket: String,
        key: String,
        size: u64,
        cache_at: u64,
        cache: Bytes,
    },
    Write {
        upload: Upload,
        pending: BTreeMap<u64, Vec<u8>>,
        held: usize,
        failed: bool,
    },
    Dir {
        entries: Vec<Entry>,
        at: usize,
    },
}

struct Sftp {
    s: bridge::Session,
    handles: HashMap<String, Open>,
    next: u64,
}

fn code(e: &FsError) -> StatusCode {
    match e {
        FsError::NotFound => StatusCode::NoSuchFile,
        FsError::Denied => StatusCode::PermissionDenied,
        FsError::Unsupported(_) => StatusCode::OpUnsupported,
        _ => StatusCode::Failure,
    }
}

fn ok(id: u32) -> Status {
    Status {
        id,
        status_code: StatusCode::Ok,
        error_message: "Ok".into(),
        language_tag: "en-US".into(),
    }
}

fn attrs(e: &Entry) -> FileAttributes {
    let mut a = FileAttributes {
        size: Some(e.size),
        uid: Some(0),
        gid: Some(0),
        user: None,
        group: None,
        permissions: Some(if e.dir { 0o755 } else { 0o644 }),
        atime: Some(u32::try_from(e.mtime).unwrap_or(u32::MAX)),
        mtime: Some(u32::try_from(e.mtime).unwrap_or(u32::MAX)),
    };
    if e.dir {
        a.set_dir(true);
    } else {
        a.set_regular(true);
    }
    a
}

impl Sftp {
    fn loc(path: &SftpString) -> Loc {
        bridge::resolve("/", path)
    }

    fn add(&mut self, o: Open) -> String {
        self.next += 1;
        let h = self.next.to_string();
        self.handles.insert(h.clone(), o);
        h
    }

    fn handle(h: &SftpHandle) -> String {
        String::from_utf8_lossy(h.as_bytes()).into_owned()
    }

    async fn stat_path(&self, id: u32, path: &SftpString) -> Result<Attrs, StatusCode> {
        let e = self.s.stat(&Self::loc(path)).await.map_err(|e| code(&e))?;
        Ok(Attrs {
            id,
            attrs: attrs(&e),
        })
    }
}

impl russh_sftp::server::Handler for Sftp {
    type Error = StatusCode;

    fn unimplemented(&self) -> Self::Error {
        StatusCode::OpUnsupported
    }

    async fn init(
        &mut self,
        _version: u32,
        _extensions: HashMap<String, String>,
    ) -> Result<Version, Self::Error> {
        Ok(Version::new())
    }

    async fn realpath(&mut self, id: u32, path: SftpString) -> Result<Name, Self::Error> {
        Ok(Name {
            id,
            files: vec![File::dummy(Self::loc(&path).path())],
        })
    }

    async fn stat(&mut self, id: u32, path: SftpString) -> Result<Attrs, Self::Error> {
        self.stat_path(id, &path).await
    }

    async fn lstat(&mut self, id: u32, path: SftpString) -> Result<Attrs, Self::Error> {
        self.stat_path(id, &path).await
    }

    async fn fstat(&mut self, id: u32, handle: SftpHandle) -> Result<Attrs, Self::Error> {
        let e = match self.handles.get(&Self::handle(&handle)) {
            Some(Open::Read { key, size, .. }) => Entry {
                name: key.clone(),
                dir: false,
                size: *size,
                mtime: 0,
            },
            Some(Open::Write { upload, .. }) => Entry {
                name: String::new(),
                dir: false,
                size: upload.len(),
                mtime: 0,
            },
            Some(Open::Dir { .. }) => Entry {
                name: String::new(),
                dir: true,
                size: 0,
                mtime: 0,
            },
            None => return Err(StatusCode::Failure),
        };
        Ok(Attrs {
            id,
            attrs: attrs(&e),
        })
    }

    // Times and modes are not kept; accepting them lets `scp -p`,
    // `put -p` and rsync-style clients finish.
    async fn setstat(
        &mut self,
        id: u32,
        _path: SftpString,
        _attrs: FileAttributes,
    ) -> Result<Status, Self::Error> {
        Ok(ok(id))
    }

    async fn fsetstat(
        &mut self,
        id: u32,
        _handle: SftpHandle,
        _attrs: FileAttributes,
    ) -> Result<Status, Self::Error> {
        Ok(ok(id))
    }

    async fn opendir(&mut self, id: u32, path: SftpString) -> Result<Handle, Self::Error> {
        let mut entries = self.s.list(&Self::loc(&path)).await.map_err(|e| code(&e))?;
        let dot = Entry {
            name: ".".into(),
            dir: true,
            size: 0,
            mtime: 0,
        };
        entries.insert(
            0,
            Entry {
                name: "..".into(),
                ..dot.clone()
            },
        );
        entries.insert(0, dot);
        let h = self.add(Open::Dir { entries, at: 0 });
        Ok(Handle {
            id,
            handle: SftpHandle::from(h),
        })
    }

    async fn readdir(&mut self, id: u32, handle: SftpHandle) -> Result<Name, Self::Error> {
        let Some(Open::Dir { entries, at }) = self.handles.get_mut(&Self::handle(&handle)) else {
            return Err(StatusCode::Failure);
        };
        if *at >= entries.len() {
            return Err(StatusCode::Eof);
        }
        let end = (*at + DIR_BATCH).min(entries.len());
        let files = entries[*at..end]
            .iter()
            .map(|e| File::new(e.name.as_str(), attrs(e)))
            .collect();
        *at = end;
        Ok(Name { id, files })
    }

    async fn open(
        &mut self,
        id: u32,
        filename: SftpString,
        pflags: OpenFlags,
        _attrs: FileAttributes,
    ) -> Result<Handle, Self::Error> {
        let loc = Self::loc(&filename);
        let Loc::Key(bucket, key) = &loc else {
            return Err(StatusCode::PermissionDenied);
        };
        let open = if pflags.contains(OpenFlags::WRITE) {
            if pflags.contains(OpenFlags::APPEND) {
                return Err(StatusCode::OpUnsupported);
            }
            if pflags.contains(OpenFlags::EXCLUDE) && self.s.stat(&loc).await.is_ok() {
                return Err(StatusCode::Failure);
            }
            let mut upload = Upload::new(bucket, key);
            upload.begin(&self.s).await.map_err(|e| code(&e))?;
            Open::Write {
                upload,
                pending: BTreeMap::new(),
                held: 0,
                failed: false,
            }
        } else {
            let e = self.s.stat(&loc).await.map_err(|e| code(&e))?;
            if e.dir {
                return Err(StatusCode::Failure);
            }
            Open::Read {
                bucket: bucket.clone(),
                key: key.clone(),
                size: e.size,
                cache_at: 0,
                cache: Bytes::new(),
            }
        };
        let h = self.add(open);
        Ok(Handle {
            id,
            handle: SftpHandle::from(h),
        })
    }

    async fn read(
        &mut self,
        id: u32,
        handle: SftpHandle,
        offset: u64,
        len: u32,
    ) -> Result<Data, Self::Error> {
        let s = self.s.clone();
        let Some(Open::Read {
            bucket,
            key,
            size,
            cache_at,
            cache,
        }) = self.handles.get_mut(&Self::handle(&handle))
        else {
            return Err(StatusCode::Failure);
        };
        if offset >= *size {
            return Err(StatusCode::Eof);
        }
        let len = u64::from(len).min(*size - offset);
        let end = offset + len;
        if offset < *cache_at || end > *cache_at + cache.len() as u64 {
            let want = len.max(READ_AHEAD).min(*size - offset);
            *cache = s
                .read(bucket, key, offset, want)
                .await
                .map_err(|e| code(&e))?;
            *cache_at = offset;
            if cache.is_empty() {
                return Err(StatusCode::Eof);
            }
        }
        let from = usize::try_from(offset - *cache_at).unwrap_or(usize::MAX);
        let to = usize::try_from(end - *cache_at)
            .unwrap_or(usize::MAX)
            .min(cache.len());
        Ok(Data {
            id,
            data: cache[from..to].to_vec(),
        })
    }

    async fn write(
        &mut self,
        id: u32,
        handle: SftpHandle,
        offset: u64,
        data: Vec<u8>,
    ) -> Result<Status, Self::Error> {
        let s = self.s.clone();
        let Some(Open::Write {
            upload,
            pending,
            held,
            failed,
        }) = self.handles.get_mut(&Self::handle(&handle))
        else {
            return Err(StatusCode::Failure);
        };
        if *failed {
            return Err(StatusCode::Failure);
        }
        // Writes come in order, or a few ahead (pipelining clients); a
        // write behind what was sent would be a rewrite, which S3 cannot do.
        if offset < upload.len() {
            *failed = true;
            return Err(StatusCode::OpUnsupported);
        }
        if offset > upload.len() {
            *held += data.len();
            pending.insert(offset, data);
            if *held > MAX_PENDING {
                *failed = true;
                return Err(StatusCode::Failure);
            }
            return Ok(ok(id));
        }
        let mut result = upload.write(&s, &data).await;
        while result.is_ok() {
            let Some(next) = pending.remove(&upload.len()) else {
                break;
            };
            *held -= next.len();
            result = upload.write(&s, &next).await;
        }
        if let Err(e) = result {
            *failed = true;
            upload.abort(&s).await;
            return Err(code(&e));
        }
        Ok(ok(id))
    }

    async fn close(&mut self, id: u32, handle: SftpHandle) -> Result<Status, Self::Error> {
        match self.handles.remove(&Self::handle(&handle)) {
            Some(Open::Write {
                mut upload,
                pending,
                failed,
                ..
            }) => {
                if failed || !pending.is_empty() {
                    upload.abort(&self.s).await;
                    return Err(StatusCode::Failure);
                }
                upload.finish(&self.s).await.map_err(|e| code(&e))?;
                Ok(ok(id))
            }
            Some(_) => Ok(ok(id)),
            None => Err(StatusCode::Failure),
        }
    }

    async fn remove(&mut self, id: u32, filename: SftpString) -> Result<Status, Self::Error> {
        self.s
            .remove(&Self::loc(&filename))
            .await
            .map_err(|e| code(&e))?;
        Ok(ok(id))
    }

    async fn mkdir(
        &mut self,
        id: u32,
        path: SftpString,
        _attrs: FileAttributes,
    ) -> Result<Status, Self::Error> {
        self.s
            .mkdir(&Self::loc(&path))
            .await
            .map_err(|e| code(&e))?;
        Ok(ok(id))
    }

    async fn rmdir(&mut self, id: u32, path: SftpString) -> Result<Status, Self::Error> {
        self.s
            .rmdir(&Self::loc(&path))
            .await
            .map_err(|e| code(&e))?;
        Ok(ok(id))
    }

    async fn rename(
        &mut self,
        id: u32,
        oldpath: SftpString,
        newpath: SftpString,
    ) -> Result<Status, Self::Error> {
        self.s
            .rename(&Self::loc(&oldpath), &Self::loc(&newpath))
            .await
            .map_err(|e| code(&e))?;
        Ok(ok(id))
    }
}
