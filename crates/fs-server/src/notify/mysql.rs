//! MySQL and MariaDB targets (client/server protocol over TCP).
//!
//! Authentication: `mysql_native_password` and `caching_sha2_password`,
//! both its fast path (the server has the account's hash cached) and its
//! full exchange: over TLS the password is sent as is; without TLS it is
//! encrypted with the server's RSA public key (RSA-OAEP with SHA-1, as the
//! server expects). `mysql_clear_password` is accepted over TLS only.
//!
//! TLS: the DSN's `tls` parameter as in Go's MySQL driver (`true`:
//! required and verified; `skip-verify`: required, not verified;
//! `preferred`: used when the server offers it, not verified; `false`:
//! off), or `TLS=on` with `TLS_SKIP_VERIFY`, `CA_FILE` and
//! `CLIENT_CERT`/`CLIENT_KEY`. The connection is upgraded after the
//! server's greeting with the protocol's SSL request.
//!
//! The table is created when missing; values go through prepared
//! statements.
//! `namespace`: `(key_name VARCHAR(2048) PRIMARY KEY, value JSON)`;
//! `access`: `(event_time DATETIME NOT NULL, event_data JSON)`.

use std::io::{self, Read};
use std::sync::{Arc, Mutex};

use sha1::Sha1;
use sha2::{Digest, Sha256};

use super::tls::{Stream, Tls, TlsOpts, host_of, on, open};
use super::{Event, Fields, Sink, write_all};

pub const FIELDS: &[&str] = &[
    "DSN_STRING",
    "TABLE",
    "FORMAT",
    "HOST",
    "PORT",
    "USERNAME",
    "PASSWORD",
    "DATABASE",
    "QUEUE_DIR",
    "QUEUE_LIMIT",
    "MAX_OPEN_CONNECTIONS",
    "TLS",
    "TLS_SKIP_VERIFY",
    "CA_FILE",
    "CLIENT_CERT",
    "CLIENT_KEY",
];

const CLIENT_LONG_PASSWORD: u32 = 1;
const CLIENT_CONNECT_WITH_DB: u32 = 8;
const CLIENT_PROTOCOL_41: u32 = 0x200;
const CLIENT_SSL: u32 = 0x800;
const CLIENT_TRANSACTIONS: u32 = 0x2000;
const CLIENT_SECURE_CONNECTION: u32 = 0x8000;
const CLIENT_MULTI_RESULTS: u32 = 0x2_0000;
const CLIENT_PLUGIN_AUTH: u32 = 0x8_0000;

#[derive(Debug)]
struct Session {
    s: Stream,
    seq: u8,
}

/// Whether and how to use TLS.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TlsMode {
    Off,
    /// When the server offers it.
    Preferred,
    Required,
}

#[derive(Debug)]
pub struct Mysql {
    addr: String,
    user: String,
    password: String,
    database: String,
    table: String,
    access: bool,
    tls_mode: TlsMode,
    tls: Option<Tls>,
    session: Mutex<Option<Session>>,
}

/// `(user, password, host:port, database)` of a Go-style DSN
/// `user:pass@tcp(host:port)/db?params`.
pub(crate) fn parse_dsn(dsn: &str) -> Result<(String, String, String, String), String> {
    let (auth, rest) = dsn.rsplit_once('@').unwrap_or(("", dsn));
    let (user, pass) = auth.split_once(':').unwrap_or((auth, ""));
    let (net, db) = rest.split_once('/').unwrap_or((rest, ""));
    let addr = match net.strip_prefix("tcp(").and_then(|a| a.strip_suffix(')')) {
        Some(a) => a,
        None if net.is_empty() => "127.0.0.1:3306",
        None if net.starts_with("unix(") => {
            return Err("unix sockets are not supported (use tcp(host:port))".into());
        }
        None => net,
    };
    let db = db.split('?').next().unwrap_or("");
    Ok((
        user.to_string(),
        pass.to_string(),
        super::host_port(addr, 3306),
        db.to_string(),
    ))
}

pub fn make(f: &Fields) -> Result<Option<Arc<dyn Sink>>, String> {
    let dsn = f.get("DSN_STRING");
    if dsn.is_none() && f.get("HOST").is_none() {
        return Ok(None);
    }
    let (mut user, mut password, mut addr, mut database) = match dsn {
        Some(d) => parse_dsn(d)?,
        None => (String::new(), String::new(), String::new(), String::new()),
    };
    if let Some(h) = f.get("HOST") {
        addr = format!("{h}:{}", f.or("PORT", "3306"));
    }
    for (dst, name) in [
        (&mut user, "USERNAME"),
        (&mut password, "PASSWORD"),
        (&mut database, "DATABASE"),
    ] {
        if let Some(v) = f.get(name) {
            *dst = v.to_string();
        }
    }
    if user.is_empty() || database.is_empty() {
        return Err("a user name and a database are required".into());
    }
    let table = f.get("TABLE").ok_or("TABLE is required")?;
    if !super::postgresql::valid_table(table) {
        return Err(format!("invalid TABLE {table}"));
    }
    let access = match f.or("FORMAT", "namespace") {
        "namespace" => false,
        "access" => true,
        other => return Err(format!("unknown format {other}")),
    };
    // The DSN's `tls` parameter, then the separate fields.
    let dsn_tls = dsn
        .and_then(|d| d.split_once('?'))
        .and_then(|(_, q)| q.split('&').find_map(|kv| kv.strip_prefix("tls=")))
        .unwrap_or("false");
    let (mut tls_mode, mut skip) = match dsn_tls {
        "false" => (TlsMode::Off, false),
        "true" => (TlsMode::Required, false),
        "skip-verify" => (TlsMode::Required, true),
        "preferred" => (TlsMode::Preferred, true),
        other => return Err(format!("unsupported tls={other} in DSN_STRING")),
    };
    if on(f, "TLS") {
        tls_mode = TlsMode::Required;
    }
    if on(f, "TLS_SKIP_VERIFY") {
        skip = true;
    }
    let tls = if tls_mode == TlsMode::Off {
        None
    } else {
        Some(Tls::new(&TlsOpts {
            ca_file: f.get("CA_FILE").map(str::to_string),
            skip_verify: skip,
            client_cert: f.get("CLIENT_CERT").map(str::to_string),
            client_key: f.get("CLIENT_KEY").map(str::to_string),
        })?)
    };
    Ok(Some(Arc::new(Mysql {
        addr,
        user,
        password,
        database,
        table: table.to_string(),
        access,
        tls_mode,
        tls,
        session: Mutex::new(None),
    })))
}

fn xor(a: &[u8], b: &[u8]) -> Vec<u8> {
    a.iter().zip(b.iter()).map(|(x, y)| x ^ y).collect()
}

/// `mysql_native_password`: SHA1(pw) ^ SHA1(scramble + SHA1(SHA1(pw))).
pub(crate) fn native_password(password: &str, scramble: &[u8]) -> Vec<u8> {
    if password.is_empty() {
        return Vec::new();
    }
    let h1 = Sha1::digest(password.as_bytes());
    let h2 = Sha1::digest(h1);
    let mut h = Sha1::new();
    h.update(scramble);
    h.update(h2);
    xor(&h1, &h.finalize())
}

/// `caching_sha2_password`: SHA256(pw) ^ SHA256(SHA256(SHA256(pw)) + scramble).
pub(crate) fn caching_sha2(password: &str, scramble: &[u8]) -> Vec<u8> {
    if password.is_empty() {
        return Vec::new();
    }
    let h1 = Sha256::digest(password.as_bytes());
    let h2 = Sha256::digest(h1);
    let mut h = Sha256::new();
    h.update(h2);
    h.update(scramble);
    xor(&h1, &h.finalize())
}

/// The password, NUL-terminated (sent as is over TLS).
fn cleartext(password: &str) -> Vec<u8> {
    let mut p = password.as_bytes().to_vec();
    p.push(0);
    p
}

/// The operating system's random numbers, for RSA-OAEP padding.
struct OsRng;

impl rsa::rand_core::TryRng for OsRng {
    type Error = std::convert::Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        let mut b = [0u8; 4];
        self.try_fill_bytes(&mut b)?;
        Ok(u32::from_le_bytes(b))
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let mut b = [0u8; 8];
        self.try_fill_bytes(&mut b)?;
        Ok(u64::from_le_bytes(b))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        fs_core_io::EntropyExt::fill_bytes(&fs_core_io::real::OsEntropy::new(), dst);
        Ok(())
    }
}

impl rsa::rand_core::TryCryptoRng for OsRng {}

/// `caching_sha2_password`'s full authentication without TLS: the
/// NUL-terminated password XOR the scramble (repeated), encrypted with the
/// server's public key (PEM) using RSA-OAEP with SHA-1.
///
/// Only encryption happens here: the timing side channel of the `rsa`
/// crate's decryption (RUSTSEC-2023-0071, "Marvin") does not apply.
pub(crate) fn rsa_password(pem: &str, password: &str, scramble: &[u8]) -> io::Result<Vec<u8>> {
    use rsa::pkcs8::DecodePublicKey;
    if scramble.is_empty() {
        return Err(io::Error::other("empty scramble"));
    }
    let key = rsa::PublicKey::from_public_key_pem(pem.trim_matches(char::from(0)).trim())
        .map_err(|e| io::Error::other(format!("server public key: {e}")))?;
    let mut msg = cleartext(password);
    for (i, b) in msg.iter_mut().enumerate() {
        *b ^= scramble[i % scramble.len()];
    }
    key.encrypt(&mut OsRng, rsa::Oaep::<Sha1>::new(), &msg)
        .map_err(|e| io::Error::other(format!("RSA encryption: {e}")))
}

fn auth_response(plugin: &str, password: &str, scramble: &[u8], tls: bool) -> io::Result<Vec<u8>> {
    match plugin {
        "mysql_native_password" | "" => Ok(native_password(password, scramble)),
        "caching_sha2_password" => Ok(caching_sha2(password, scramble)),
        "mysql_clear_password" if tls => Ok(cleartext(password)),
        "mysql_clear_password" => Err(io::Error::other(
            "the server asks for a cleartext password, which is refused without TLS",
        )),
        other => Err(io::Error::other(format!(
            "unsupported authentication plugin {other}"
        ))),
    }
}

impl Session {
    fn write(&mut self, payload: &[u8]) -> io::Result<()> {
        let n = u32::try_from(payload.len()).unwrap_or(u32::MAX);
        if n >= 0xff_ffff {
            return Err(io::Error::other("MySQL packet too large"));
        }
        let mut p = n.to_le_bytes()[..3].to_vec();
        p.push(self.seq);
        p.extend_from_slice(payload);
        self.seq = self.seq.wrapping_add(1);
        write_all(&mut self.s, &p)
    }

    fn read(&mut self) -> io::Result<Vec<u8>> {
        let mut h = [0u8; 4];
        self.s.read_exact(&mut h)?;
        let n = u32::from_le_bytes([h[0], h[1], h[2], 0]);
        self.seq = h[3].wrapping_add(1);
        let mut p = vec![0u8; usize::try_from(n).unwrap_or(0)];
        self.s.read_exact(&mut p)?;
        Ok(p)
    }

    /// A command: resets the sequence number.
    fn command(&mut self, payload: &[u8]) -> io::Result<Vec<u8>> {
        self.seq = 0;
        self.write(payload)?;
        let p = self.read()?;
        check(&p)?;
        Ok(p)
    }
}

/// An ERR packet becomes an error.
fn check(p: &[u8]) -> io::Result<()> {
    if p.first() == Some(&0xff) {
        let code = p.get(1..3).map_or(0, |c| u16::from_le_bytes([c[0], c[1]]));
        let text = if p.get(3) == Some(&b'#') {
            p.get(9..).unwrap_or_default()
        } else {
            p.get(3..).unwrap_or_default()
        };
        return Err(io::Error::other(format!(
            "MySQL error {code}: {}",
            String::from_utf8_lossy(text)
        )));
    }
    Ok(())
}

fn lenenc(out: &mut Vec<u8>, b: &[u8]) {
    let n = b.len();
    if n < 251 {
        out.push(u8::try_from(n).unwrap_or(0));
    } else if n < 1 << 16 {
        out.push(0xfc);
        out.extend_from_slice(&u16::try_from(n).unwrap_or(0).to_le_bytes());
    } else if n < 1 << 24 {
        out.push(0xfd);
        out.extend_from_slice(&u32::try_from(n).unwrap_or(0).to_le_bytes()[..3]);
    } else {
        out.push(0xfe);
        out.extend_from_slice(&(n as u64).to_le_bytes());
    }
    out.extend_from_slice(b);
}

impl Mysql {
    fn open(&self) -> io::Result<Session> {
        let mut sess = Session {
            s: open(&self.addr, None)?,
            seq: 0,
        };
        let hs = sess.read()?;
        check(&hs)?;
        if hs.first() != Some(&10) {
            return Err(io::Error::other("unsupported MySQL handshake version"));
        }
        let mut i = 1;
        let nul = |from: usize| hs[from..].iter().position(|b| *b == 0).map(|p| from + p);
        let end = nul(i).ok_or_else(|| io::Error::other("bad handshake"))?;
        i = end + 1 + 4; // server version, connection id
        let mut scramble = hs.get(i..i + 8).unwrap_or_default().to_vec();
        let u16_at = |at: usize| {
            hs.get(at..at + 2)
                .map_or(0, |b| u32::from(u16::from_le_bytes([b[0], b[1]])))
        };
        let server_caps = u16_at(i + 9) | (u16_at(i + 14) << 16);
        i += 8 + 1 + 2 + 1 + 2 + 2; // filler, caps low, charset, status, caps high
        let data_len = usize::from(*hs.get(i).unwrap_or(&0));
        i += 1 + 10;
        let part2 = data_len.saturating_sub(8).max(13);
        if let Some(p) = hs.get(i..(i + part2).min(hs.len())) {
            scramble.extend_from_slice(p);
        }
        i += part2;
        while scramble.last() == Some(&0) {
            scramble.pop();
        }
        let plugin = hs
            .get(i..)
            .map(|r| {
                String::from_utf8_lossy(r.split(|b| *b == 0).next().unwrap_or_default())
                    .into_owned()
            })
            .unwrap_or_default();

        let mut caps = CLIENT_LONG_PASSWORD
            | CLIENT_CONNECT_WITH_DB
            | CLIENT_PROTOCOL_41
            | CLIENT_TRANSACTIONS
            | CLIENT_SECURE_CONNECTION
            | CLIENT_MULTI_RESULTS
            | CLIENT_PLUGIN_AUTH;
        let head = |caps: u32| {
            let mut r = caps.to_le_bytes().to_vec();
            r.extend_from_slice(&(16u32 << 20).to_le_bytes());
            r.push(45); // utf8mb4_general_ci
            r.extend_from_slice(&[0u8; 23]);
            r
        };
        if let Some(t) = &self.tls {
            if server_caps & CLIENT_SSL != 0 {
                // SSL request: the response's first 32 bytes, then TLS.
                caps |= CLIENT_SSL;
                sess.write(&head(caps))?;
                let Session { s, seq } = sess;
                sess = Session {
                    s: s.upgrade(t, host_of(&self.addr))?,
                    seq,
                };
            } else if self.tls_mode == TlsMode::Required {
                return Err(io::Error::other(
                    "the MySQL server does not offer TLS (tls is required)",
                ));
            }
        }
        let secure = sess.s.is_tls();
        let auth = auth_response(&plugin, &self.password, &scramble, secure)?;
        let mut r = head(caps);
        r.extend_from_slice(self.user.as_bytes());
        r.push(0);
        r.push(u8::try_from(auth.len()).unwrap_or(0));
        r.extend_from_slice(&auth);
        r.extend_from_slice(self.database.as_bytes());
        r.push(0);
        r.extend_from_slice(if plugin.is_empty() {
            b"mysql_native_password"
        } else {
            plugin.as_bytes()
        });
        r.push(0);
        sess.write(&r)?;
        let mut plugin = plugin;
        loop {
            let p = sess.read()?;
            check(&p)?;
            match p.first() {
                Some(0x00) => break,
                Some(0xfe) => {
                    // AuthSwitchRequest: plugin name, then new scramble.
                    let mut parts = p[1..].splitn(2, |b| *b == 0);
                    plugin = String::from_utf8_lossy(parts.next().unwrap_or_default()).into_owned();
                    let mut data = parts.next().unwrap_or_default().to_vec();
                    while data.last() == Some(&0) {
                        data.pop();
                    }
                    scramble = data;
                    let a = auth_response(&plugin, &self.password, &scramble, secure)?;
                    sess.write(&a)?;
                }
                Some(0x01) if plugin == "caching_sha2_password" => match p.get(1) {
                    Some(3) => {} // fast auth succeeded; OK follows
                    Some(4) if secure => sess.write(&cleartext(&self.password))?,
                    Some(4) => {
                        // Ask for the server's public key, then encrypt.
                        sess.write(&[0x02])?;
                        let key = sess.read()?;
                        check(&key)?;
                        if key.first() != Some(&0x01) {
                            return Err(io::Error::other("expected the server's public key"));
                        }
                        let pem = String::from_utf8_lossy(&key[1..]).into_owned();
                        let enc = rsa_password(&pem, &self.password, &scramble)?;
                        sess.write(&enc)?;
                    }
                    _ => return Err(io::Error::other("unexpected caching_sha2 message")),
                },
                _ => return Err(io::Error::other("unexpected authentication reply")),
            }
        }
        let create = if self.access {
            format!(
                "CREATE TABLE IF NOT EXISTS {} (event_time DATETIME NOT NULL, event_data JSON)",
                self.table
            )
        } else {
            format!(
                "CREATE TABLE IF NOT EXISTS {} (key_name VARCHAR(2048) PRIMARY KEY, value JSON)",
                self.table
            )
        };
        let mut q = vec![0x03];
        q.extend_from_slice(create.as_bytes());
        sess.command(&q)?;
        Ok(sess)
    }

    /// Prepares, executes (string parameters) and closes a statement.
    fn execute(sess: &mut Session, sql: &str, params: &[&str]) -> io::Result<()> {
        let mut prep = vec![0x16];
        prep.extend_from_slice(sql.as_bytes());
        let ok = sess.command(&prep)?;
        if ok.len() < 9 || ok[0] != 0 {
            return Err(io::Error::other("bad prepare response"));
        }
        let id = [ok[1], ok[2], ok[3], ok[4]];
        let cols = u16::from_le_bytes([ok[5], ok[6]]);
        let nparams = u16::from_le_bytes([ok[7], ok[8]]);
        for n in [nparams, cols] {
            if n > 0 {
                for _ in 0..=n {
                    sess.read()?; // definitions, then EOF
                }
            }
        }
        if usize::from(nparams) != params.len() {
            return Err(io::Error::other("parameter count mismatch"));
        }
        let mut ex = vec![0x17];
        ex.extend_from_slice(&id);
        ex.push(0); // no cursor
        ex.extend_from_slice(&1u32.to_le_bytes());
        if !params.is_empty() {
            ex.extend(std::iter::repeat_n(0u8, params.len().div_ceil(8))); // no NULLs
            ex.push(1); // types follow
            for _ in params {
                ex.extend_from_slice(&[0xfe, 0x00]); // MYSQL_TYPE_STRING
            }
            for p in params {
                lenenc(&mut ex, p.as_bytes());
            }
        }
        let r = sess.command(&ex);
        let mut close = vec![0x19];
        close.extend_from_slice(&id);
        sess.seq = 0;
        sess.write(&close)?; // no reply
        r.map(|_| ())
    }
}

impl Sink for Mysql {
    fn send(&self, e: &Event) -> Result<(), String> {
        let t = &self.table;
        let (sql, params): (String, Vec<String>) = if self.access {
            let time = e.time().trim_end_matches('Z').replace('T', " ");
            (
                format!("INSERT INTO {t} (event_time, event_data) VALUES (?, ?)"),
                vec![time, e.log()],
            )
        } else if e.removes() {
            (
                format!("DELETE FROM {t} WHERE key_name = ?"),
                vec![e.key.clone()],
            )
        } else {
            (
                format!(
                    "INSERT INTO {t} (key_name, value) VALUES (?, ?) ON DUPLICATE KEY UPDATE value = VALUES(value)"
                ),
                vec![e.key.clone(), e.records()],
            )
        };
        let refs: Vec<&str> = params.iter().map(String::as_str).collect();
        let mut g = self
            .session
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if g.is_none() {
            *g = Some(self.open().map_err(|e| format!("connect: {e}"))?);
        }
        let Some(sess) = g.as_mut() else {
            return Err("no connection".into());
        };
        Self::execute(sess, &sql, &refs).map_err(|err| {
            *g = None;
            err.to_string()
        })
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use super::super::testing::{event, serve};
    use super::*;

    fn packet(seq: u8, payload: &[u8]) -> Vec<u8> {
        let mut p = u32::try_from(payload.len()).expect("len").to_le_bytes()[..3].to_vec();
        p.push(seq);
        p.extend_from_slice(payload);
        p
    }

    fn read_packet(s: &mut impl Read) -> (u8, Vec<u8>) {
        let mut h = [0u8; 4];
        s.read_exact(&mut h).expect("header");
        let mut p = vec![0u8; u32::from_le_bytes([h[0], h[1], h[2], 0]) as usize];
        s.read_exact(&mut p).expect("payload");
        (h[3], p)
    }

    const OK: &[u8] = &[0, 0, 0, 2, 0, 0, 0];

    #[test]
    fn dsns() {
        assert_eq!(
            parse_dsn("fs:p@ss@tcp(db:3307)/events?parseTime=true").expect("dsn"),
            (
                "fs".into(),
                "p@ss".into(),
                "db:3307".into(),
                "events".into()
            )
        );
        assert!(parse_dsn("u@unix(/tmp/s)/d").is_err());
    }

    #[test]
    fn native_login_create_and_prepared_upsert() {
        let scramble: Vec<u8> = (1..=20).collect();
        let s2 = scramble.clone();
        let (addr, h) = serve(move |mut s| {
            let mut hs = vec![10];
            hs.extend_from_slice(b"10.11.14-MariaDB\0");
            hs.extend_from_slice(&7u32.to_le_bytes());
            hs.extend_from_slice(&s2[..8]);
            hs.push(0);
            hs.extend_from_slice(&0xf7ffu16.to_le_bytes());
            hs.push(45);
            hs.extend_from_slice(&2u16.to_le_bytes());
            hs.extend_from_slice(&0x81bfu16.to_le_bytes());
            hs.push(21);
            hs.extend_from_slice(&[0; 10]);
            hs.extend_from_slice(&s2[8..]);
            hs.push(0);
            hs.extend_from_slice(b"mysql_native_password\0");
            s.write_all(&packet(0, &hs)).expect("handshake");
            let (seq, login) = read_packet(&mut s);
            assert_eq!(seq, 1);
            s.write_all(&packet(2, OK)).expect("ok");
            let (_, create) = read_packet(&mut s);
            s.write_all(&packet(1, OK)).expect("ok");
            let (_, prepare) = read_packet(&mut s);
            let mut pok = vec![0, 9, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0];
            pok.truncate(12);
            s.write_all(&packet(1, &pok)).expect("prepare ok");
            s.write_all(&packet(2, b"\x03def")).expect("param 1");
            s.write_all(&packet(3, b"\x03def")).expect("param 2");
            s.write_all(&packet(4, &[0xfe, 0, 0, 2, 0])).expect("eof");
            let (_, exec) = read_packet(&mut s);
            s.write_all(&packet(1, OK)).expect("exec ok");
            let (_, close) = read_packet(&mut s);
            (login, create, prepare, exec, close)
        });
        let t = make(&Fields::from(&[
            ("DSN_STRING", &format!("fs:secret@tcp({addr})/events")),
            ("TABLE", "bucketevents"),
        ]))
        .expect("make")
        .expect("target");
        t.send(&event("s3:ObjectCreated:Put")).expect("send");
        let (login, create, prepare, exec, close) = h.join().expect("server");
        let want = native_password("secret", &scramble);
        let at = login.windows(3).position(|w| w == b"fs\0").expect("user") + 3;
        assert_eq!(usize::from(login[at]), 20);
        assert_eq!(&login[at + 1..at + 21], &want[..]);
        assert!(String::from_utf8_lossy(&login).contains("events\0mysql_native_password\0"));
        assert_eq!(create[0], 0x03);
        assert!(String::from_utf8_lossy(&create).contains("key_name VARCHAR(2048) PRIMARY KEY"));
        assert_eq!(prepare[0], 0x16);
        assert!(String::from_utf8_lossy(&prepare).contains("ON DUPLICATE KEY UPDATE"));
        assert_eq!(&exec[..5], &[0x17, 9, 0, 0, 0]);
        assert!(
            String::from_utf8_lossy(&exec).contains("bkt/obj.txt"),
            "{exec:?}"
        );
        assert_eq!(close, [0x19, 9, 0, 0, 0]);
    }

    /// A greeting offering `plugin` with a fixed scramble.
    fn greeting(caps_low: u16, plugin: &str) -> (Vec<u8>, Vec<u8>) {
        let scramble: Vec<u8> = (1..=20).collect();
        let mut hs = vec![10];
        hs.extend_from_slice(b"8.4.0\0");
        hs.extend_from_slice(&1u32.to_le_bytes());
        hs.extend_from_slice(&scramble[..8]);
        hs.push(0);
        hs.extend_from_slice(&caps_low.to_le_bytes());
        hs.push(255);
        hs.extend_from_slice(&2u16.to_le_bytes());
        hs.extend_from_slice(&0xdfffu16.to_le_bytes());
        hs.push(21);
        hs.extend_from_slice(&[0; 10]);
        hs.extend_from_slice(&scramble[8..]);
        hs.push(0);
        hs.extend_from_slice(plugin.as_bytes());
        hs.push(0);
        (hs, scramble)
    }

    fn target(addr: &str, extra: &[(&str, &str)]) -> Arc<dyn Sink> {
        let (host, port) = addr.rsplit_once(':').expect("addr");
        let mut f = vec![
            ("HOST", host),
            ("PORT", port),
            ("USERNAME", "fs"),
            ("PASSWORD", "pw"),
            ("DATABASE", "d"),
            ("TABLE", "t"),
            ("FORMAT", "access"),
        ];
        f.extend_from_slice(extra);
        make(&Fields::from(&f)).expect("make").expect("target")
    }

    #[test]
    fn full_caching_sha2_over_rsa_without_tls() {
        let key = rsa::PrivateKey::new(&mut OsRng, 2048).expect("key");
        let pem = {
            use rsa::pkcs8::EncodePublicKey;
            key.to_public_key()
                .to_public_key_pem(rsa::pkcs8::LineEnding::LF)
                .expect("pem")
        };
        let (addr, h) = serve(move |mut s| {
            let (hs, scramble) = greeting(0xf7ff, "caching_sha2_password");
            s.write_all(&packet(0, &hs)).expect("handshake");
            let (_, login) = read_packet(&mut s);
            s.write_all(&packet(2, &[0x01, 0x04])).expect("full auth");
            let (_, ask) = read_packet(&mut s);
            assert_eq!(ask, [0x02], "public key request");
            let mut k = vec![0x01];
            k.extend_from_slice(pem.as_bytes());
            s.write_all(&packet(4, &k)).expect("key");
            let (_, enc) = read_packet(&mut s);
            s.write_all(&packet(
                6,
                &[0xff, 0x15, 0x04, b'#', b'2', b'8', b'0', b'0', b'0', b'x'],
            ))
            .expect("stop here");
            (login, enc, scramble)
        });
        let t = target(&addr, &[]);
        let e = t.send(&event("s3:ObjectCreated:Put")).expect_err("stopped");
        assert!(e.contains("MySQL error 1045"), "{e}");
        let (login, enc, scramble) = h.join().expect("server");
        assert_eq!(login[1] & 0x08, 0, "no CLIENT_SSL without TLS");
        let plain = key
            .decrypt(rsa::Oaep::<Sha1>::new(), &enc)
            .expect("decrypt");
        let recovered: Vec<u8> = plain
            .iter()
            .enumerate()
            .map(|(i, b)| b ^ scramble[i % scramble.len()])
            .collect();
        assert_eq!(recovered, b"pw\0");
    }

    #[test]
    fn tls_upgrade_then_full_auth_in_cleartext() {
        let (ca, cfg) = super::super::tls::testing::server("mysql");
        let (addr, h) = serve(move |mut s| {
            let (hs, _) = greeting(0xffff, "caching_sha2_password");
            s.write_all(&packet(0, &hs)).expect("handshake");
            let (seq, ssl) = read_packet(&mut s);
            assert_eq!((seq, ssl.len()), (1, 32), "SSL request");
            let mut t = super::super::tls::testing::accept(&cfg, s);
            let (seq, login) = read_packet(&mut t);
            assert_eq!(seq, 2);
            t.write_all(&packet(3, &[0x01, 0x04])).expect("full auth");
            let (_, pw) = read_packet(&mut t);
            t.write_all(&packet(5, OK)).expect("ok");
            let (_, create) = read_packet(&mut t);
            t.write_all(&packet(1, OK)).expect("created");
            t.flush().expect("flush");
            (ssl, login, pw, create)
        });
        let t = target(
            &addr.replace("127.0.0.1", "localhost"),
            &[("TLS", "on"), ("CA_FILE", &ca)],
        );
        let e = t
            .send(&event("s3:ObjectCreated:Put"))
            .expect_err("the fake stops after CREATE");
        assert!(!e.starts_with("connect:"), "logged in: {e}");
        let (ssl, login, pw, create) = h.join().expect("server");
        let caps = |p: &[u8]| u32::from_le_bytes([p[0], p[1], p[2], p[3]]);
        assert_ne!(caps(&ssl) & CLIENT_SSL, 0);
        assert_ne!(caps(&login) & CLIENT_SSL, 0);
        assert_eq!(pw, b"pw\0", "cleartext over TLS");
        assert!(String::from_utf8_lossy(&create).contains("CREATE TABLE IF NOT EXISTS t"));
    }

    #[test]
    fn required_tls_is_refused_by_a_server_without_it() {
        let (addr, h) = serve(|mut s| {
            let (hs, _) = greeting(0xf7ff, "mysql_native_password");
            s.write_all(&packet(0, &hs)).expect("handshake");
        });
        let t = target(&addr, &[("TLS", "on")]);
        let e = t.send(&event("s3:ObjectCreated:Put")).expect_err("no TLS");
        assert!(e.contains("does not offer TLS"), "{e}");
        h.join().expect("server");
        // An unknown tls value is refused.
        let e = make(&Fields::from(&[
            ("DSN_STRING", "u:p@tcp(h:1)/d?tls=bogus"),
            ("TABLE", "t"),
        ]))
        .expect_err("bad tls value");
        assert!(e.contains("tls=bogus"), "{e}");
    }
}
