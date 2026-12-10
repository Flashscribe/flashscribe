//! FTP server mode (RFC 959 with passive mode, EPSV, MLSD/MLST, SIZE, MDTM,
//! REST and explicit TLS, RFC 4217). Logins are an access key and secret
//! key, or an LDAP user name and password; every operation goes through
//! [`crate::bridge`] as an authorized S3 request.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use crate::bridge::{self, Bridge, Entry, FsError, Loc, Upload};

const IDLE: Duration = Duration::from_secs(600);
const DATA_WAIT: Duration = Duration::from_secs(30);
const CHUNK: u64 = 4 * 1024 * 1024;
const MAX_LINE: usize = 4096;

/// FTP options.
#[derive(Clone, Debug, Default)]
pub struct FtpOpts {
    /// Passive data ports (inclusive), or any free port.
    pub passive: Option<(u16, u16)>,
    /// Refuse logins before AUTH TLS.
    pub force_tls: bool,
    /// The address announced for passive connections (else the control
    /// connection's local address).
    pub public_ip: Option<IpAddr>,
}

/// Parses `30000-40000`.
pub fn port_range(s: &str) -> Result<(u16, u16), String> {
    let (a, b) = s
        .split_once('-')
        .ok_or_else(|| format!("passive port range {s}: expected FROM-TO"))?;
    let a: u16 = a.trim().parse().map_err(|_| format!("bad port in {s}"))?;
    let b: u16 = b.trim().parse().map_err(|_| format!("bad port in {s}"))?;
    if a == 0 || a > b {
        return Err(format!("bad passive port range {s}"));
    }
    Ok((a, b))
}

trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}

/// Serves FTP on `listener` until the process ends.
pub async fn serve(
    listener: TcpListener,
    tls: Option<tokio_rustls::TlsAcceptor>,
    opts: FtpOpts,
    bridge: Arc<Bridge>,
) {
    let opts = Arc::new(opts);
    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(v) => v,
            Err(e) => {
                eprintln!("ftp accept: {e}");
                continue;
            }
        };
        let (tls, opts, bridge) = (tls.clone(), opts.clone(), bridge.clone());
        tokio::spawn(async move {
            let _ = stream.set_nodelay(true);
            let local = stream.local_addr().ok();
            let mut c = Conn {
                ctrl: Ctrl::Plain(stream),
                inbuf: Vec::new(),
                tls,
                opts,
                bridge,
                peer,
                local_ip: local.map(|a| a.ip()),
                user: None,
                session: None,
                cwd: "/".into(),
                passive: None,
                protect: false,
                rest: 0,
                rename_from: None,
            };
            if let Err(e) = c.run().await
                && e.kind() != std::io::ErrorKind::UnexpectedEof
            {
                eprintln!("ftp {peer}: {e}");
            }
        });
    }
}

enum Ctrl {
    Plain(TcpStream),
    Tls(Box<tokio_rustls::server::TlsStream<TcpStream>>),
    Gone,
}

struct Conn {
    ctrl: Ctrl,
    inbuf: Vec<u8>,
    tls: Option<tokio_rustls::TlsAcceptor>,
    opts: Arc<FtpOpts>,
    bridge: Arc<Bridge>,
    peer: SocketAddr,
    local_ip: Option<IpAddr>,
    user: Option<String>,
    session: Option<bridge::Session>,
    cwd: String,
    passive: Option<TcpListener>,
    protect: bool,
    rest: u64,
    rename_from: Option<Loc>,
}

fn io_err(m: impl Into<String>) -> std::io::Error {
    std::io::Error::other(m.into())
}

fn reply_for(e: &FsError) -> String {
    match e {
        FsError::NotFound => "550 No such file or directory.".into(),
        FsError::Denied => "550 Permission denied.".into(),
        FsError::Exists => "550 Already exists.".into(),
        FsError::NotEmpty => "550 Directory not empty.".into(),
        FsError::Unsupported(m) => format!("502 {m}."),
        FsError::Other(m) => format!("451 {}", m.replace(['\r', '\n'], " ")),
    }
}

/// `YYYYMMDDHHMMSS` (UTC).
fn mdtm(secs: u64) -> String {
    let days = i64::try_from(secs / 86_400).unwrap_or(0);
    let (y, m, d) = fs_s3::time::civil_from_days(days);
    let s = secs % 86_400;
    format!(
        "{y:04}{m:02}{d:02}{:02}{:02}{:02}",
        s / 3600,
        s / 60 % 60,
        s % 60
    )
}

/// One `ls -l` style line (the time of day for the last six months, else the year).
fn list_line(e: &Entry, now: u64) -> String {
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let days = i64::try_from(e.mtime / 86_400).unwrap_or(0);
    let (y, m, d) = fs_s3::time::civil_from_days(days);
    let s = e.mtime % 86_400;
    let month = MONTHS[(m as usize).saturating_sub(1).min(11)];
    let when = if e.mtime + 15_778_476 > now && e.mtime <= now + 3600 {
        format!("{:02}:{:02}", s / 3600, s / 60 % 60)
    } else {
        format!("{y:>5}")
    };
    format!(
        "{} 1 owner group {:>12} {month} {d:>2} {when} {}\r\n",
        if e.dir { "drwxr-xr-x" } else { "-rw-r--r--" },
        e.size,
        e.name
    )
}

/// One MLSD/MLST fact line (without the leading space MLST adds).
fn facts(e: &Entry) -> String {
    let mut f = format!("type={};", if e.dir { "dir" } else { "file" });
    if !e.dir {
        f.push_str(&format!("size={};", e.size));
    }
    if e.mtime > 0 {
        f.push_str(&format!("modify={};", mdtm(e.mtime)));
    }
    f.push_str(if e.dir { "perm=elcmp;" } else { "perm=rdfw;" });
    format!("{f} {}", e.name)
}

impl Conn {
    async fn send(&mut self, line: &str) -> std::io::Result<()> {
        let data = format!("{line}\r\n");
        match &mut self.ctrl {
            Ctrl::Plain(s) => s.write_all(data.as_bytes()).await,
            Ctrl::Tls(s) => {
                s.write_all(data.as_bytes()).await?;
                s.flush().await
            }
            Ctrl::Gone => Err(io_err("closed")),
        }
    }

    async fn read_line(&mut self) -> std::io::Result<String> {
        loop {
            if let Some(i) = self.inbuf.iter().position(|b| *b == b'\n') {
                let line: Vec<u8> = self.inbuf.drain(..=i).collect();
                return Ok(String::from_utf8_lossy(&line)
                    .trim_end_matches(['\r', '\n'])
                    .to_string());
            }
            if self.inbuf.len() > MAX_LINE {
                return Err(io_err("command line too long"));
            }
            let mut buf = [0u8; 1024];
            let read = async {
                match &mut self.ctrl {
                    Ctrl::Plain(s) => s.read(&mut buf).await,
                    Ctrl::Tls(s) => s.read(&mut buf).await,
                    Ctrl::Gone => Err(io_err("closed")),
                }
            };
            let n = tokio::time::timeout(IDLE, read)
                .await
                .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "idle"))??;
            if n == 0 {
                return Err(std::io::ErrorKind::UnexpectedEof.into());
            }
            self.inbuf.extend_from_slice(&buf[..n]);
        }
    }

    async fn run(&mut self) -> std::io::Result<()> {
        self.send("220 flashscribe FTP ready.").await?;
        loop {
            let line = self.read_line().await?;
            let (cmd, arg) = match line.split_once(' ') {
                Some((c, a)) => (c.to_ascii_uppercase(), a.to_string()),
                None => (line.to_ascii_uppercase(), String::new()),
            };
            if cmd == "QUIT" {
                self.send("221 Bye.").await?;
                return Ok(());
            }
            self.command(&cmd, &arg).await?;
        }
    }

    fn loc(&self, arg: &str) -> Loc {
        bridge::resolve(&self.cwd, arg)
    }

    #[allow(clippy::too_many_lines)]
    async fn command(&mut self, cmd: &str, arg: &str) -> std::io::Result<()> {
        // Commands before a login.
        match cmd {
            "AUTH" => {
                let Some(acceptor) = self.tls.clone() else {
                    return self.send("502 TLS is not configured.").await;
                };
                if !matches!(arg.to_ascii_uppercase().as_str(), "TLS" | "TLS-C" | "SSL") {
                    return self.send("504 Only AUTH TLS.").await;
                }
                let Ctrl::Plain(_) = &self.ctrl else {
                    return self.send("503 Already using TLS.").await;
                };
                self.send("234 Proceed with TLS.").await?;
                let Ctrl::Plain(tcp) = std::mem::replace(&mut self.ctrl, Ctrl::Gone) else {
                    return Ok(());
                };
                let tls = acceptor.accept(tcp).await?;
                self.ctrl = Ctrl::Tls(Box::new(tls));
                self.inbuf.clear();
                return Ok(());
            }
            "PBSZ" => return self.send("200 PBSZ=0").await,
            "PROT" => {
                return match arg.to_ascii_uppercase().as_str() {
                    "P" if matches!(self.ctrl, Ctrl::Tls(_)) => {
                        self.protect = true;
                        self.send("200 Data connections are protected.").await
                    }
                    "C" if !self.opts.force_tls => {
                        self.protect = false;
                        self.send("200 Data connections are clear.").await
                    }
                    _ => self.send("536 Protection level not supported.").await,
                };
            }
            "USER" => {
                if self.opts.force_tls && !matches!(self.ctrl, Ctrl::Tls(_)) {
                    return self.send("530 Use AUTH TLS first.").await;
                }
                self.user = Some(arg.to_string());
                self.session = None;
                return self.send("331 Password required.").await;
            }
            "PASS" => {
                let Some(user) = self.user.clone() else {
                    return self.send("503 Login with USER first.").await;
                };
                return match self.bridge.login(&user, arg, self.peer).await {
                    Ok(s) => {
                        self.session = Some(s);
                        self.cwd = "/".into();
                        self.send("230 Logged in.").await
                    }
                    Err(_) => {
                        tokio::time::sleep(Duration::from_secs(1)).await;
                        self.send("530 Login incorrect.").await
                    }
                };
            }
            "SYST" => return self.send("215 UNIX Type: L8").await,
            "NOOP" => return self.send("200 OK.").await,
            "FEAT" => {
                let mut f = String::from("211-Features:\r\n");
                for x in [
                    "EPSV",
                    "PASV",
                    "SIZE",
                    "MDTM",
                    "REST STREAM",
                    "UTF8",
                    "MLST type*;size*;modify*;perm*;",
                    "TVFS",
                ] {
                    f.push_str(&format!(" {x}\r\n"));
                }
                if self.tls.is_some() {
                    f.push_str(" AUTH TLS\r\n PBSZ\r\n PROT\r\n");
                }
                f.push_str("211 End");
                return self.send(&f).await;
            }
            "OPTS" => {
                return if arg.to_ascii_uppercase().starts_with("UTF8") {
                    self.send("200 UTF8 is always on.").await
                } else {
                    self.send("501 Option not understood.").await
                };
            }
            _ => {}
        }
        let Some(s) = self.session.clone() else {
            return self.send("530 Please login with USER and PASS.").await;
        };
        if cmd != "RNTO" {
            // A rename is RNFR immediately followed by RNTO.
            if cmd != "RNFR" {
                self.rename_from = None;
            }
        }
        match cmd {
            "PWD" | "XPWD" => {
                let p = self.cwd.replace('"', "\"\"");
                self.send(&format!("257 \"{p}\" is the current directory."))
                    .await
            }
            "CWD" | "XCWD" | "CDUP" | "XCUP" => {
                let loc = self.loc(if cmd.starts_with('C') && cmd.len() == 3 {
                    arg
                } else {
                    ".."
                });
                match s.stat(&loc).await {
                    // A user who may read objects but not list them can
                    // still go there (LIST then says what is denied).
                    Ok(Entry { dir: true, .. }) | Err(FsError::Denied) => {
                        self.cwd = loc.path();
                        self.send("250 Directory changed.").await
                    }
                    Ok(_) => self.send("550 Not a directory.").await,
                    Err(e) => self.send(&reply_for(&e)).await,
                }
            }
            "TYPE" => match arg.to_ascii_uppercase().chars().next() {
                Some('A' | 'I' | 'L') => self.send("200 Type set.").await,
                _ => self.send("504 Type not supported.").await,
            },
            "MODE" => match arg.to_ascii_uppercase().as_str() {
                "S" => self.send("200 Mode S.").await,
                _ => self.send("504 Only stream mode.").await,
            },
            "STRU" => match arg.to_ascii_uppercase().as_str() {
                "F" => self.send("200 Structure F.").await,
                _ => self.send("504 Only file structure.").await,
            },
            "PASV" | "EPSV" => self.passive_mode(cmd == "EPSV").await,
            "PORT" | "EPRT" => {
                self.send("502 Active mode is not supported; use PASV.")
                    .await
            }
            "REST" => match arg.trim().parse::<u64>() {
                Ok(n) => {
                    self.rest = n;
                    self.send(&format!("350 Restarting at {n}.")).await
                }
                Err(_) => self.send("501 Bad offset.").await,
            },
            "SIZE" => match s.stat(&self.loc(arg)).await {
                Ok(e) if !e.dir => self.send(&format!("213 {}", e.size)).await,
                Ok(_) => self.send("550 Not a file.").await,
                Err(e) => self.send(&reply_for(&e)).await,
            },
            "MDTM" => match s.stat(&self.loc(arg)).await {
                Ok(e) => self.send(&format!("213 {}", mdtm(e.mtime))).await,
                Err(e) => self.send(&reply_for(&e)).await,
            },
            "MLST" => {
                let loc = self.loc(arg);
                match s.stat(&loc).await {
                    Ok(mut e) => {
                        e.name = loc.path();
                        self.send(&format!("250-Listing\r\n {}\r\n250 End", facts(&e)))
                            .await
                    }
                    Err(e) => self.send(&reply_for(&e)).await,
                }
            }
            "LIST" | "NLST" | "MLSD" => {
                // Flags (`LIST -la`) are ignored.
                let path: Vec<&str> = arg
                    .split_whitespace()
                    .filter(|a| !a.starts_with('-'))
                    .collect();
                let loc = self.loc(&path.join(" "));
                let entries = match s.stat(&loc).await {
                    Ok(e) if !e.dir && cmd != "MLSD" => Ok(vec![e]),
                    Ok(e) if !e.dir => Err(FsError::Other("not a directory".into())),
                    Ok(_) => s.list(&loc).await,
                    Err(e) => Err(e),
                };
                let entries = match entries {
                    Ok(v) => v,
                    Err(e) => return self.send(&reply_for(&e)).await,
                };
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_or(0, |d| d.as_secs());
                let text: String = entries
                    .iter()
                    .map(|e| match cmd {
                        "LIST" => list_line(e, now),
                        "NLST" => format!("{}\r\n", e.name),
                        _ => format!("{}\r\n", facts(e)),
                    })
                    .collect();
                self.transfer_out(text.into_bytes()).await
            }
            "RETR" => self.retrieve(&s, arg).await,
            "STOR" => self.store(&s, arg).await,
            "APPE" => self.send("502 Appending is not supported.").await,
            "DELE" => match s.remove(&self.loc(arg)).await {
                Ok(()) => self.send("250 Deleted.").await,
                Err(e) => self.send(&reply_for(&e)).await,
            },
            "MKD" | "XMKD" => {
                let loc = self.loc(arg);
                match s.mkdir(&loc).await {
                    Ok(()) => {
                        let p = loc.path().replace('"', "\"\"");
                        self.send(&format!("257 \"{p}\" created.")).await
                    }
                    Err(e) => self.send(&reply_for(&e)).await,
                }
            }
            "RMD" | "XRMD" => match s.rmdir(&self.loc(arg)).await {
                Ok(()) => self.send("250 Removed.").await,
                Err(e) => self.send(&reply_for(&e)).await,
            },
            "RNFR" => {
                let loc = self.loc(arg);
                match s.stat(&loc).await {
                    Ok(_) => {
                        self.rename_from = Some(loc);
                        self.send("350 Ready for RNTO.").await
                    }
                    Err(e) => self.send(&reply_for(&e)).await,
                }
            }
            "RNTO" => {
                let Some(from) = self.rename_from.take() else {
                    return self.send("503 RNFR first.").await;
                };
                match s.rename(&from, &self.loc(arg)).await {
                    Ok(()) => self.send("250 Renamed.").await,
                    Err(e) => self.send(&reply_for(&e)).await,
                }
            }
            "ABOR" => {
                self.passive = None;
                self.send("226 No transfer to abort.").await
            }
            _ => self.send("502 Command not implemented.").await,
        }
    }

    async fn passive_mode(&mut self, extended: bool) -> std::io::Result<()> {
        let ip = self
            .opts
            .public_ip
            .or(self.local_ip)
            .unwrap_or(IpAddr::from([127, 0, 0, 1]));
        let bind_ip = self.local_ip.unwrap_or(ip);
        let listener = match self.opts.passive {
            None => TcpListener::bind((bind_ip, 0)).await.ok(),
            Some((a, b)) => {
                // Start somewhere in the range so concurrent sessions spread.
                let span = u32::from(b - a) + 1;
                let start = u32::from(self.peer.port()) % span;
                let mut found = None;
                for i in 0..span {
                    let port = a + u16::try_from((start + i) % span).unwrap_or(0);
                    if let Ok(l) = TcpListener::bind((bind_ip, port)).await {
                        found = Some(l);
                        break;
                    }
                }
                found
            }
        };
        let Some(listener) = listener else {
            return self.send("425 No passive port is free.").await;
        };
        let port = listener.local_addr()?.port();
        self.passive = Some(listener);
        if extended {
            return self
                .send(&format!("229 Entering Extended Passive Mode (|||{port}|)"))
                .await;
        }
        let IpAddr::V4(v4) = ip else {
            self.passive = None;
            return self.send("522 Use EPSV over IPv6.").await;
        };
        let o = v4.octets();
        self.send(&format!(
            "227 Entering Passive Mode ({},{},{},{},{},{}).",
            o[0],
            o[1],
            o[2],
            o[3],
            port >> 8,
            port & 0xff
        ))
        .await
    }

    /// Accepts the data connection (from the control connection's peer).
    async fn data(&mut self) -> Result<Box<dyn Io>, String> {
        let listener = self.passive.take().ok_or("use PASV or EPSV first")?;
        let (stream, from) = tokio::time::timeout(DATA_WAIT, listener.accept())
            .await
            .map_err(|_| "no data connection".to_string())?
            .map_err(|e| e.to_string())?;
        if from.ip() != self.peer.ip() {
            return Err("data connection from another address".into());
        }
        let _ = stream.set_nodelay(true);
        if self.protect
            && let Some(a) = &self.tls
        {
            let tls = a.accept(stream).await.map_err(|e| e.to_string())?;
            return Ok(Box::new(tls));
        }
        Ok(Box::new(stream))
    }

    async fn open_data(&mut self) -> std::io::Result<Option<Box<dyn Io>>> {
        if self.passive.is_none() {
            self.send("425 Use PASV or EPSV first.").await?;
            return Ok(None);
        }
        self.send("150 Opening data connection.").await?;
        match self.data().await {
            Ok(d) => Ok(Some(d)),
            Err(e) => {
                self.send(&format!("425 {e}.")).await?;
                Ok(None)
            }
        }
    }

    async fn transfer_out(&mut self, data: Vec<u8>) -> std::io::Result<()> {
        let Some(mut d) = self.open_data().await? else {
            return Ok(());
        };
        let r = async {
            d.write_all(&data).await?;
            d.shutdown().await
        }
        .await;
        match r {
            Ok(()) => self.send("226 Transfer complete.").await,
            Err(e) => self.send(&format!("426 {e}.")).await,
        }
    }

    async fn retrieve(&mut self, s: &bridge::Session, arg: &str) -> std::io::Result<()> {
        let from = std::mem::take(&mut self.rest);
        let loc = self.loc(arg);
        let Loc::Key(bucket, key) = &loc else {
            return self.send("550 Not a file.").await;
        };
        let size = match s.stat(&loc).await {
            Ok(e) if !e.dir => e.size,
            Ok(_) => return self.send("550 Not a file.").await,
            Err(e) => return self.send(&reply_for(&e)).await,
        };
        let Some(mut d) = self.open_data().await? else {
            return Ok(());
        };
        let mut at = from;
        let result: Result<(), String> = async {
            while at < size {
                let chunk = s
                    .read(bucket, key, at, CHUNK.min(size - at))
                    .await
                    .map_err(|e| e.to_string())?;
                if chunk.is_empty() {
                    break;
                }
                d.write_all(&chunk).await.map_err(|e| e.to_string())?;
                at += chunk.len() as u64;
            }
            d.shutdown().await.map_err(|e| e.to_string())
        }
        .await;
        match result {
            Ok(()) => self.send("226 Transfer complete.").await,
            Err(e) => {
                self.send(&format!("426 {}", e.replace(['\r', '\n'], " ")))
                    .await
            }
        }
    }

    async fn store(&mut self, s: &bridge::Session, arg: &str) -> std::io::Result<()> {
        if std::mem::take(&mut self.rest) != 0 {
            return self.send("550 Resuming uploads is not supported.").await;
        }
        let loc = self.loc(arg);
        let Loc::Key(bucket, key) = &loc else {
            return self.send("553 Files go inside a bucket.").await;
        };
        if matches!(s.stat(&loc).await, Ok(e) if e.dir) {
            return self.send("553 That is a directory.").await;
        }
        let mut up = Upload::new(bucket, key);
        if let Err(e) = up.begin(s).await {
            self.passive = None;
            return self.send(&reply_for(&e)).await;
        }
        let Some(mut d) = self.open_data().await? else {
            up.abort(s).await;
            return Ok(());
        };
        let result: Result<(), String> = async {
            let mut buf = vec![0u8; 256 * 1024];
            loop {
                let n = tokio::time::timeout(IDLE, d.read(&mut buf))
                    .await
                    .map_err(|_| "data connection idle".to_string())?
                    .map_err(|e| e.to_string())?;
                if n == 0 {
                    break;
                }
                up.write(s, &buf[..n]).await.map_err(|e| e.to_string())?;
            }
            // A TLS client waits for our close_notify.
            let _ = d.shutdown().await;
            Ok(())
        }
        .await;
        match result {
            Ok(()) => match up.finish(s).await {
                Ok(()) => self.send("226 Transfer complete.").await,
                Err(e) => self.send(&reply_for(&e)).await,
            },
            Err(e) => {
                up.abort(s).await;
                self.send(&format!("426 {}", e.replace(['\r', '\n'], " ")))
                    .await
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats() {
        assert_eq!(mdtm(0), "19700101000000");
        assert_eq!(mdtm(1_700_000_000), "20231114221320");
        let e = Entry {
            name: "a b".into(),
            dir: false,
            size: 5,
            mtime: 1_700_000_000,
        };
        assert_eq!(
            facts(&e),
            "type=file;size=5;modify=20231114221320;perm=rdfw; a b"
        );
        assert_eq!(
            list_line(&e, 1_700_000_100),
            "-rw-r--r-- 1 owner group            5 Nov 14 22:13 a b\r\n"
        );
        assert_eq!(
            list_line(&e, 1_800_000_000),
            "-rw-r--r-- 1 owner group            5 Nov 14  2023 a b\r\n"
        );
        assert_eq!(port_range("30000-30010"), Ok((30000, 30010)));
        assert!(port_range("10-5").is_err());
    }
}
