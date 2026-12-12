//! PostgreSQL targets (frontend/backend protocol v3 over TCP).
//!
//! Authentication: trust, cleartext, MD5 and SCRAM-SHA-256 (no channel
//! binding).
//!
//! TLS follows libpq's `sslmode` in the connection string: `disable` and
//! `allow` connect in plain text; `prefer` (the default) asks for TLS and
//! falls back to plain text if the server declines; `require` insists on
//! TLS; `verify-ca` and `verify-full` also verify the server certificate
//! (against `sslrootcert`, else the public roots). As in libpq, `prefer`
//! and `require` verify only when `sslrootcert` is given. `verify-ca` also
//! checks the host name here (stricter than libpq). `sslcert`/`sslkey`
//! present a client certificate.
//! The table is created when missing. `namespace`: `(key VARCHAR PRIMARY
//! KEY, value JSONB)`, upserted per object and deleted with it; `access`:
//! `(event_time TIMESTAMPTZ NOT NULL, event_data JSONB)`, one row per
//! event. Values are sent as bound parameters.

use std::io::{self, Read};
use std::sync::{Arc, Mutex};

use md5::{Digest, Md5};

use super::scram::{self, Hash};
use super::tls::{Tls, TlsOpts, host_of, open};

use super::{Event, Fields, Sink, write_all};

pub const FIELDS: &[&str] = &[
    "CONNECTION_STRING",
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
];

#[derive(Debug)]
pub struct Postgres {
    addr: String,
    user: String,
    password: String,
    database: String,
    table: String,
    access: bool,
    ssl: SslMode,
    tls: Option<Tls>,
    conn: Mutex<Option<super::tls::Stream>>,
}

/// libpq's `sslmode`, reduced to what the client does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SslMode {
    /// Plain text only.
    Off,
    /// TLS if the server agrees, else plain text.
    Prefer,
    /// TLS or nothing.
    Require,
}

/// Whether `t` is a plain SQL identifier (optionally `schema.table`).
pub(crate) fn valid_table(t: &str) -> bool {
    t.split('.').count() <= 2
        && t.split('.').all(|p| {
            !p.is_empty()
                && p.len() <= 63
                && p.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
                && p.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        })
}

/// `key=value` pairs of a libpq connection string (values may be quoted).
fn conninfo(s: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut it = s.chars().peekable();
    loop {
        while it.peek().is_some_and(|c| c.is_whitespace()) {
            it.next();
        }
        let key: String = it.by_ref().take_while(|c| *c != '=').collect();
        if key.is_empty() {
            return out;
        }
        while it.peek().is_some_and(|c| c.is_whitespace()) {
            it.next();
        }
        let mut val = String::new();
        if it.peek() == Some(&'\'') {
            it.next();
            while let Some(c) = it.next() {
                match c {
                    '\\' => val.extend(it.next()),
                    '\'' => break,
                    c => val.push(c),
                }
            }
        } else {
            while let Some(c) = it.peek().copied() {
                if c.is_whitespace() {
                    break;
                }
                val.push(c);
                it.next();
            }
        }
        out.push((key.trim().to_string(), val));
    }
}

pub fn make(f: &Fields) -> Result<Option<Arc<dyn Sink>>, String> {
    let cs = f.get("CONNECTION_STRING");
    if cs.is_none() && f.get("HOST").is_none() {
        return Ok(None);
    }
    let (mut host, mut port) = ("localhost".to_string(), "5432".to_string());
    let (mut user, mut password, mut database) = (String::new(), String::new(), String::new());
    let mut sslmode = "prefer".to_string();
    let mut tls_opts = TlsOpts::default();
    for (k, v) in conninfo(cs.unwrap_or("")) {
        match k.as_str() {
            "host" => host = v,
            "port" => port = v,
            "user" => user = v,
            "password" => password = v,
            "dbname" => database = v,
            "sslmode" => sslmode = v,
            "sslrootcert" => tls_opts.ca_file = Some(v),
            "sslcert" => tls_opts.client_cert = Some(v),
            "sslkey" => tls_opts.client_key = Some(v),
            _ => {}
        }
    }
    let (ssl, verify) = match sslmode.as_str() {
        "disable" | "allow" => (SslMode::Off, false),
        "prefer" => (SslMode::Prefer, tls_opts.ca_file.is_some()),
        "require" => (SslMode::Require, tls_opts.ca_file.is_some()),
        "verify-ca" | "verify-full" => (SslMode::Require, true),
        m => return Err(format!("unknown sslmode {m}")),
    };
    tls_opts.skip_verify = !verify;
    let tls = if ssl == SslMode::Off {
        None
    } else {
        Some(Tls::new(&tls_opts)?)
    };
    let set = |dst: &mut String, name: &str| {
        if let Some(v) = f.get(name) {
            *dst = v.to_string();
        }
    };
    set(&mut host, "HOST");
    set(&mut port, "PORT");
    set(&mut user, "USERNAME");
    set(&mut password, "PASSWORD");
    set(&mut database, "DATABASE");
    if user.is_empty() {
        return Err("a user name is required".into());
    }
    if database.is_empty() {
        database = user.clone();
    }
    let table = f.get("TABLE").ok_or("TABLE is required")?;
    if !valid_table(table) {
        return Err(format!("invalid TABLE {table}"));
    }
    let access = match f.or("FORMAT", "namespace") {
        "namespace" => false,
        "access" => true,
        other => return Err(format!("unknown format {other}")),
    };
    let port: u16 = port.parse().map_err(|_| format!("invalid port {port}"))?;
    Ok(Some(Arc::new(Postgres {
        addr: format!("{host}:{port}"),
        user,
        password,
        database,
        table: table.to_string(),
        access,
        ssl,
        tls,
        conn: Mutex::new(None),
    })))
}

/// A frontend message: type byte, length, body.
pub(crate) fn msg(kind: u8, body: &[u8]) -> Vec<u8> {
    let mut m = vec![kind];
    m.extend_from_slice(
        &u32::try_from(body.len() + 4)
            .unwrap_or(u32::MAX)
            .to_be_bytes(),
    );
    m.extend_from_slice(body);
    m
}

fn cstr(out: &mut Vec<u8>, s: &str) {
    out.extend_from_slice(s.as_bytes());
    out.push(0);
}

/// One backend message.
pub(crate) fn read_msg(s: &mut impl Read) -> io::Result<(u8, Vec<u8>)> {
    let mut h = [0u8; 5];
    s.read_exact(&mut h)?;
    let n = u32::from_be_bytes([h[1], h[2], h[3], h[4]]);
    if !(4..=64 << 20).contains(&n) {
        return Err(io::Error::other("bad PostgreSQL message length"));
    }
    let mut body = vec![0u8; usize::try_from(n - 4).unwrap_or(0)];
    s.read_exact(&mut body)?;
    Ok((h[0], body))
}

/// The message of an ErrorResponse.
fn error_text(body: &[u8]) -> String {
    let mut code = String::new();
    let mut text = String::new();
    for field in body.split(|b| *b == 0) {
        match field.first() {
            Some(b'C') => code = String::from_utf8_lossy(&field[1..]).into_owned(),
            Some(b'M') => text = String::from_utf8_lossy(&field[1..]).into_owned(),
            _ => {}
        }
    }
    format!("{text} ({code})")
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

impl Postgres {
    fn open(&self) -> io::Result<super::tls::Stream> {
        let mut s = open(&self.addr, None)?;
        if let Some(t) = &self.tls {
            // SSLRequest: length 8, code 80877103; the server answers one byte.
            let mut req = 8u32.to_be_bytes().to_vec();
            req.extend_from_slice(&80_877_103u32.to_be_bytes());
            write_all(&mut s, &req)?;
            let mut answer = [0u8; 1];
            s.read_exact(&mut answer)?;
            match answer[0] {
                b'S' => s = s.upgrade(t, host_of(&self.addr))?,
                b'N' if self.ssl == SslMode::Prefer => {}
                b'N' => {
                    return Err(io::Error::other(
                        "the server does not accept TLS (sslmode requires it)",
                    ));
                }
                b => {
                    return Err(io::Error::other(format!(
                        "unexpected answer {b} to the TLS request"
                    )));
                }
            }
        }
        let mut body = 196_608u32.to_be_bytes().to_vec(); // protocol 3.0
        cstr(&mut body, "user");
        cstr(&mut body, &self.user);
        cstr(&mut body, "database");
        cstr(&mut body, &self.database);
        cstr(&mut body, "client_encoding");
        cstr(&mut body, "UTF8");
        body.push(0);
        let mut startup = u32::try_from(body.len() + 4)
            .unwrap_or(0)
            .to_be_bytes()
            .to_vec();
        startup.extend(body);
        write_all(&mut s, &startup)?;
        let mut sasl: Option<scram::Client> = None;
        loop {
            let (kind, body) = read_msg(&mut s)?;
            match kind {
                b'R' => {
                    let code = body
                        .get(..4)
                        .map_or(0, |c| u32::from_be_bytes([c[0], c[1], c[2], c[3]]));
                    match code {
                        0 => {}
                        3 => {
                            let mut p = Vec::new();
                            cstr(&mut p, &self.password);
                            write_all(&mut s, &msg(b'p', &p))?;
                        }
                        5 => {
                            let salt = body
                                .get(4..8)
                                .ok_or_else(|| io::Error::other("short MD5 salt"))?;
                            let inner =
                                hex(&Md5::digest(format!("{}{}", self.password, self.user)));
                            let mut h = Md5::new();
                            h.update(inner.as_bytes());
                            h.update(salt);
                            let mut p = Vec::new();
                            cstr(&mut p, &format!("md5{}", hex(&h.finalize())));
                            write_all(&mut s, &msg(b'p', &p))?;
                        }
                        10 => {
                            let mechs = String::from_utf8_lossy(&body[4..]);
                            if !mechs.split('\0').any(|m| m == "SCRAM-SHA-256") {
                                return Err(io::Error::other(format!(
                                    "no supported SASL mechanism in {mechs:?}"
                                )));
                            }
                            // PostgreSQL takes the user from the startup message.
                            let (client, first) =
                                scram::Client::start(Hash::Sha256, "", &self.password);
                            let mut p = Vec::new();
                            cstr(&mut p, "SCRAM-SHA-256");
                            p.extend_from_slice(
                                &u32::try_from(first.len()).unwrap_or(0).to_be_bytes(),
                            );
                            p.extend_from_slice(first.as_bytes());
                            write_all(&mut s, &msg(b'p', &p))?;
                            sasl = Some(client);
                        }
                        11 => {
                            let Some(client) = sasl.as_mut() else {
                                return Err(io::Error::other("unexpected SASL continue"));
                            };
                            let server_first = String::from_utf8_lossy(&body[4..]).into_owned();
                            let fin = client.finish(&server_first)?;
                            write_all(&mut s, &msg(b'p', fin.as_bytes()))?;
                        }
                        12 => {
                            let Some(client) = sasl.as_ref() else {
                                return Err(io::Error::other("unexpected SASL final"));
                            };
                            client.verify(&String::from_utf8_lossy(&body[4..]))?;
                        }
                        c => {
                            return Err(io::Error::other(format!(
                                "unsupported authentication method {c}"
                            )));
                        }
                    }
                }
                b'E' => return Err(io::Error::other(error_text(&body))),
                b'Z' => break,
                _ => {} // ParameterStatus, BackendKeyData, notices
            }
        }
        let create = if self.access {
            format!(
                "CREATE TABLE IF NOT EXISTS {} (event_time TIMESTAMP WITH TIME ZONE NOT NULL, event_data JSONB)",
                self.table
            )
        } else {
            format!(
                "CREATE TABLE IF NOT EXISTS {} (key VARCHAR PRIMARY KEY, value JSONB)",
                self.table
            )
        };
        let mut q = Vec::new();
        cstr(&mut q, &create);
        write_all(&mut s, &msg(b'Q', &q))?;
        wait_ready(&mut s)?;
        Ok(s)
    }
}

/// Reads until ReadyForQuery; the first error is returned.
fn wait_ready(s: &mut super::tls::Stream) -> io::Result<()> {
    let mut err = None;
    loop {
        let (kind, body) = read_msg(s)?;
        match kind {
            b'E' => {
                err.get_or_insert_with(|| error_text(&body));
            }
            b'Z' => {
                return match err {
                    Some(e) => Err(io::Error::other(e)),
                    None => Ok(()),
                };
            }
            _ => {}
        }
    }
}

/// Parse + Bind + Execute + Sync of an unnamed statement with text
/// parameters.
pub(crate) fn extended_query(sql: &str, params: &[&str]) -> Vec<u8> {
    let mut parse = Vec::new();
    cstr(&mut parse, "");
    cstr(&mut parse, sql);
    parse.extend_from_slice(&0u16.to_be_bytes());
    let mut bind = Vec::new();
    cstr(&mut bind, "");
    cstr(&mut bind, "");
    bind.extend_from_slice(&0u16.to_be_bytes()); // all parameters text
    bind.extend_from_slice(&u16::try_from(params.len()).unwrap_or(0).to_be_bytes());
    for p in params {
        bind.extend_from_slice(&u32::try_from(p.len()).unwrap_or(0).to_be_bytes());
        bind.extend_from_slice(p.as_bytes());
    }
    bind.extend_from_slice(&0u16.to_be_bytes()); // results text
    let mut exec = Vec::new();
    cstr(&mut exec, "");
    exec.extend_from_slice(&0u32.to_be_bytes());
    let mut out = msg(b'P', &parse);
    out.extend(msg(b'B', &bind));
    out.extend(msg(b'E', &exec));
    out.extend(msg(b'S', &[]));
    out
}

impl Sink for Postgres {
    fn send(&self, e: &Event) -> Result<(), String> {
        let t = &self.table;
        let (sql, params): (String, Vec<String>) = if self.access {
            (
                format!(
                    "INSERT INTO {t} (event_time, event_data) VALUES ($1::timestamptz, $2::jsonb)"
                ),
                vec![e.time().to_string(), e.log()],
            )
        } else if e.removes() {
            (
                format!("DELETE FROM {t} WHERE key = $1"),
                vec![e.key.clone()],
            )
        } else {
            (
                format!(
                    "INSERT INTO {t} (key, value) VALUES ($1, $2::jsonb) ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value"
                ),
                vec![e.key.clone(), e.records()],
            )
        };
        let refs: Vec<&str> = params.iter().map(String::as_str).collect();
        let q = extended_query(&sql, &refs);
        let mut g = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if g.is_none() {
            *g = Some(self.open().map_err(|e| format!("connect: {e}"))?);
        }
        let Some(s) = g.as_mut() else {
            return Err("no connection".into());
        };
        let r = write_all(s, &q).and_then(|()| wait_ready(s));
        r.map_err(|err| {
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

    fn backend(kind: u8, body: &[u8]) -> Vec<u8> {
        msg(kind, body)
    }

    #[test]
    fn identifiers_and_conninfo() {
        assert!(valid_table("events"));
        assert!(valid_table("public.bucket_events"));
        assert!(!valid_table("x; drop table y"));
        assert!(!valid_table("1abc"));
        let c = conninfo("host=db port=5433 password='a b\\'c' dbname=x");
        assert_eq!(c[2], ("password".into(), "a b'c".into()));
        assert_eq!(c[3], ("dbname".into(), "x".into()));
    }

    #[test]
    fn md5_login_creates_the_table_and_upserts() {
        let (addr, h) = serve(|mut s| {
            let mut len = [0u8; 4];
            s.read_exact(&mut len).expect("len");
            let mut startup = vec![0u8; u32::from_be_bytes(len) as usize - 4];
            s.read_exact(&mut startup).expect("startup");
            let mut auth = 5u32.to_be_bytes().to_vec();
            auth.extend_from_slice(b"salt");
            s.write_all(&backend(b'R', &auth)).expect("md5");
            let (k, pw) = read_msg(&mut s).expect("password");
            assert_eq!(k, b'p');
            s.write_all(&backend(b'R', &0u32.to_be_bytes()))
                .expect("ok");
            s.write_all(&backend(b'Z', b"I")).expect("ready");
            let (k, create) = read_msg(&mut s).expect("create");
            assert_eq!(k, b'Q');
            s.write_all(&backend(b'C', b"CREATE TABLE\0"))
                .expect("done");
            s.write_all(&backend(b'Z', b"I")).expect("ready");
            let mut ext = Vec::new();
            for _ in 0..4 {
                ext.push(read_msg(&mut s).expect("ext"));
            }
            s.write_all(&backend(b'1', b"")).expect("parse ok");
            s.write_all(&backend(b'Z', b"I")).expect("ready");
            (startup, pw, create, ext)
        });
        let t = make(&Fields::from(&[
            (
                "CONNECTION_STRING",
                &format!(
                    "host=127.0.0.1 port={} user=fs password=pw dbname=ev sslmode=disable",
                    addr.rsplit(':').next().expect("port")
                ),
            ),
            ("TABLE", "bucketevents"),
        ]))
        .expect("make")
        .expect("target");
        t.send(&event("s3:ObjectCreated:Put")).expect("send");
        let (startup, pw, create, ext) = h.join().expect("server");
        assert!(String::from_utf8_lossy(&startup).contains("user\0fs\0database\0ev\0"));
        let inner = hex(&Md5::digest("pwfs"));
        let mut m = Md5::new();
        m.update(inner.as_bytes());
        m.update(b"salt");
        assert_eq!(pw, format!("md5{}\0", hex(&m.finalize())).into_bytes());
        assert!(String::from_utf8_lossy(&create).contains(
            "CREATE TABLE IF NOT EXISTS bucketevents (key VARCHAR PRIMARY KEY, value JSONB)"
        ));
        let kinds: Vec<u8> = ext.iter().map(|(k, _)| *k).collect();
        assert_eq!(kinds, b"PBES");
        assert!(String::from_utf8_lossy(&ext[0].1).contains("ON CONFLICT (key)"));
        assert!(String::from_utf8_lossy(&ext[1].1).contains("bkt/obj.txt"));
    }

    #[test]
    fn server_errors_are_reported() {
        let (addr, h) = serve(|mut s| {
            // sslmode=prefer (the default): decline TLS, then plain text.
            let mut req = [0u8; 8];
            s.read_exact(&mut req).expect("ssl request");
            assert_eq!(req[4..], 80_877_103u32.to_be_bytes());
            s.write_all(b"N").expect("no TLS");
            let mut len = [0u8; 4];
            s.read_exact(&mut len).expect("len");
            let mut startup = vec![0u8; u32::from_be_bytes(len) as usize - 4];
            s.read_exact(&mut startup).expect("startup");
            s.write_all(&backend(
                b'E',
                b"SFATAL\0C28P01\0Mpassword authentication failed\0\0",
            ))
            .expect("error");
        });
        let port = addr.rsplit(':').next().expect("port").to_string();
        let t = make(&Fields::from(&[
            ("HOST", "127.0.0.1"),
            ("PORT", &port),
            ("USERNAME", "fs"),
            ("TABLE", "t"),
            ("FORMAT", "access"),
        ]))
        .expect("make")
        .expect("target");
        let e = t.send(&event("s3:ObjectCreated:Put")).expect_err("auth");
        assert!(e.contains("28P01"), "{e}");
        h.join().expect("server");
    }

    #[test]
    fn verify_full_upgrades_and_logs_in_with_scram() {
        let (ca, cfg) = super::super::tls::testing::server("pg");
        let (addr, h) = serve(move |mut s| {
            let mut req = [0u8; 8];
            s.read_exact(&mut req).expect("ssl request");
            s.write_all(b"S").expect("yes");
            let mut s = super::super::tls::testing::accept(&cfg, s);
            let mut len = [0u8; 4];
            s.read_exact(&mut len).expect("len");
            let mut startup = vec![0u8; u32::from_be_bytes(len) as usize - 4];
            s.read_exact(&mut startup).expect("startup");
            let mut sasl = 10u32.to_be_bytes().to_vec();
            sasl.extend_from_slice(b"SCRAM-SHA-256\0\0");
            s.write_all(&backend(b'R', &sasl)).expect("sasl");
            let (_, init) = read_msg(&mut s).expect("initial");
            let at = init.iter().position(|b| *b == 0).expect("mech") + 1 + 4;
            let first = String::from_utf8_lossy(&init[at..]).into_owned();
            let (srv, server_first) = scram::Server::start(Hash::Sha256, "pw", &first);
            let mut cont = 11u32.to_be_bytes().to_vec();
            cont.extend_from_slice(server_first.as_bytes());
            s.write_all(&backend(b'R', &cont)).expect("continue");
            let (_, fin) = read_msg(&mut s).expect("final");
            let server_final = srv
                .finish(&String::from_utf8_lossy(&fin))
                .expect("client proof");
            let mut done = 12u32.to_be_bytes().to_vec();
            done.extend_from_slice(server_final.as_bytes());
            s.write_all(&backend(b'R', &done)).expect("final");
            s.write_all(&backend(b'R', &0u32.to_be_bytes()))
                .expect("ok");
            s.write_all(&backend(b'Z', b"I")).expect("ready");
            let (_, create) = read_msg(&mut s).expect("create");
            s.write_all(&backend(b'Z', b"I")).expect("ready");
            for _ in 0..4 {
                read_msg(&mut s).expect("ext");
            }
            s.write_all(&backend(b'Z', b"I")).expect("ready");
            s.flush().expect("flush");
            (first, create)
        });
        let port = addr.rsplit(':').next().expect("port").to_string();
        let t = make(&Fields::from(&[
            (
                "CONNECTION_STRING",
                &format!(
                    "host=localhost port={port} user=fs password=pw dbname=ev sslmode=verify-full sslrootcert={ca}"
                ),
            ),
            ("TABLE", "events"),
        ]))
        .expect("make")
        .expect("target");
        t.send(&event("s3:ObjectCreated:Put")).expect("send");
        let (first, create) = h.join().expect("server");
        assert!(first.starts_with("n,,n=,r="), "{first}");
        assert!(String::from_utf8_lossy(&create).contains("CREATE TABLE IF NOT EXISTS events"));
        // The certificate is checked: without the CA, verify-full fails.
        let (_, cfg) = super::super::tls::testing::server("pg2");
        let (addr, h) = serve(move |mut s| {
            let mut req = [0u8; 8];
            s.read_exact(&mut req).expect("ssl request");
            s.write_all(b"S").expect("yes");
            let mut t = super::super::tls::testing::accept(&cfg, s);
            let _ = t.read(&mut [0u8; 1]);
        });
        let port = addr.rsplit(':').next().expect("port").to_string();
        let t = make(&Fields::from(&[
            (
                "CONNECTION_STRING",
                &format!("host=localhost port={port} user=fs dbname=ev sslmode=verify-full"),
            ),
            ("TABLE", "events"),
        ]))
        .expect("make")
        .expect("target");
        let e = t
            .send(&event("s3:ObjectCreated:Put"))
            .expect_err("untrusted");
        assert!(e.contains("TLS handshake"), "{e}");
        h.join().expect("server");
        // require refuses a server that declines TLS.
        let (addr, h) = serve(|mut s| {
            let mut req = [0u8; 8];
            s.read_exact(&mut req).expect("ssl request");
            s.write_all(b"N").expect("no");
        });
        let port = addr.rsplit(':').next().expect("port").to_string();
        let t = make(&Fields::from(&[
            (
                "CONNECTION_STRING",
                &format!("host=127.0.0.1 port={port} user=fs dbname=ev sslmode=require"),
            ),
            ("TABLE", "events"),
        ]))
        .expect("make")
        .expect("target");
        let e = t
            .send(&event("s3:ObjectCreated:Put"))
            .expect_err("declined");
        assert!(e.contains("does not accept TLS"), "{e}");
        h.join().expect("server");
    }
}
