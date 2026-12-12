//! Redis targets (RESP over TCP).
//!
//! `namespace`: `HSET <key> <bucket/object> {"Records":[...]}`, `HDEL` when
//! the object is removed. `access`: `RPUSH <key> {"Event":[...],
//! "EventTime":...}`.
//!
//! TLS: a `rediss://` address or `TLS=on`; `TLS_SKIP_VERIFY`, `CA_FILE`,
//! `CLIENT_CERT`/`CLIENT_KEY`.

use std::io::{self, Read};
use std::sync::Arc;

use super::tls::{Tls, on, open};
use super::{Conn, Event, Fields, Sink, host_port, read_line, write_all};

pub const FIELDS: &[&str] = &[
    "ADDRESS",
    "KEY",
    "FORMAT",
    "USER",
    "PASSWORD",
    "QUEUE_DIR",
    "TLS",
    "TLS_SKIP_VERIFY",
    "CA_FILE",
    "CLIENT_CERT",
    "CLIENT_KEY",
];

#[derive(Debug)]
pub struct Redis {
    addr: String,
    key: String,
    access: bool,
    user: Option<String>,
    password: Option<String>,
    tls: Option<Tls>,
    conn: Conn,
}

pub fn make(f: &Fields) -> Result<Option<Arc<dyn Sink>>, String> {
    let Some(addr) = f.get("ADDRESS") else {
        return Ok(None);
    };
    let access = match f.or("FORMAT", "namespace") {
        "namespace" => false,
        "access" => true,
        other => return Err(format!("unknown format {other}")),
    };
    Ok(Some(Arc::new(Redis {
        addr: host_port(addr, 6379),
        key: f.or("KEY", "flashscribe_events").to_string(),
        access,
        user: f.get("USER").map(str::to_string),
        password: f.get("PASSWORD").map(str::to_string),
        tls: Tls::from_fields(
            f,
            addr.starts_with("rediss://") || on(f, "TLS"),
            ["CA_FILE", "TLS_SKIP_VERIFY", "CLIENT_CERT", "CLIENT_KEY"],
        )?,
        conn: Conn::default(),
    })))
}

/// Encodes a command as a RESP array of bulk strings.
fn command(args: &[&[u8]]) -> Vec<u8> {
    let mut out = format!("*{}\r\n", args.len()).into_bytes();
    for a in args {
        out.extend_from_slice(format!("${}\r\n", a.len()).as_bytes());
        out.extend_from_slice(a);
        out.extend_from_slice(b"\r\n");
    }
    out
}

/// Reads one reply; errors (`-ERR ...`) become `Err`.
fn reply(s: &mut impl Read) -> io::Result<()> {
    let line = read_line(s)?;
    match line.as_bytes().first() {
        Some(b'+' | b':') => Ok(()),
        Some(b'-') => Err(io::Error::other(line[1..].to_string())),
        Some(b'$') => {
            let n: i64 = line[1..].parse().map_err(io::Error::other)?;
            if n >= 0 {
                let mut buf = vec![0u8; usize::try_from(n).unwrap_or(0) + 2];
                s.read_exact(&mut buf)?;
            }
            Ok(())
        }
        Some(b'*') => {
            let n: i64 = line[1..].parse().map_err(io::Error::other)?;
            for _ in 0..n.max(0) {
                reply(s)?;
            }
            Ok(())
        }
        _ => Err(io::Error::other(format!("unexpected reply {line:?}"))),
    }
}

impl Redis {
    fn open(&self) -> io::Result<super::tls::Stream> {
        let mut s = open(&self.addr, self.tls.as_ref())?;
        if let Some(p) = &self.password {
            let cmd = match &self.user {
                Some(u) => command(&[b"AUTH", u.as_bytes(), p.as_bytes()]),
                None => command(&[b"AUTH", p.as_bytes()]),
            };
            write_all(&mut s, &cmd)?;
            reply(&mut s)?;
        }
        Ok(s)
    }
}

impl Sink for Redis {
    fn send(&self, e: &Event) -> Result<(), String> {
        let cmd = if self.access {
            let v = serde_json::json!({"Event": [e.record], "EventTime": e.time()}).to_string();
            command(&[b"RPUSH", self.key.as_bytes(), v.as_bytes()])
        } else if e.removes() {
            command(&[b"HDEL", self.key.as_bytes(), e.key.as_bytes()])
        } else {
            command(&[
                b"HSET",
                self.key.as_bytes(),
                e.key.as_bytes(),
                e.records().as_bytes(),
            ])
        };
        self.conn.with(
            || self.open(),
            |s| {
                write_all(s, &cmd)?;
                reply(s)
            },
        )
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use super::super::testing::{event, serve};
    use super::*;

    /// Reads one RESP command array as strings.
    fn read_command(s: &mut impl Read) -> Vec<String> {
        let head = read_line(s).expect("head");
        let n: usize = head[1..].parse().expect("n");
        (0..n)
            .map(|_| {
                let len: usize = read_line(s).expect("len")[1..].parse().expect("len");
                let mut b = vec![0u8; len + 2];
                s.read_exact(&mut b).expect("arg");
                String::from_utf8_lossy(&b[..len]).into_owned()
            })
            .collect()
    }

    #[test]
    fn namespace_sets_and_deletes() {
        let (addr, h) = serve(|mut s| {
            let mut got = Vec::new();
            for _ in 0..3 {
                got.push(read_command(&mut s));
                s.write_all(b":1\r\n").expect("reply");
            }
            got
        });
        let f = Fields::from(&[("ADDRESS", &addr), ("KEY", "ev"), ("PASSWORD", "pw")]);
        let r = make(&f).expect("make").expect("target");
        r.send(&event("s3:ObjectCreated:Put")).expect("put");
        r.send(&event("s3:ObjectRemoved:Delete")).expect("delete");
        let got = h.join().expect("server");
        assert_eq!(got[0], ["AUTH", "pw"]);
        assert_eq!(got[1][..3], ["HSET", "ev", "bkt/obj.txt"]);
        assert!(got[1][3].contains("\"Records\""));
        assert_eq!(got[2], ["HDEL", "ev", "bkt/obj.txt"]);
    }

    #[test]
    fn errors_are_reported() {
        let (addr, h) = serve(|mut s| {
            let _ = read_command(&mut s);
            s.write_all(b"-WRONGTYPE nope\r\n").expect("reply");
        });
        let f = Fields::from(&[("ADDRESS", &addr), ("FORMAT", "access")]);
        let r = make(&f).expect("make").expect("target");
        let e = r.send(&event("s3:ObjectCreated:Put")).expect_err("error");
        assert!(e.contains("WRONGTYPE"), "{e}");
        h.join().expect("server");
    }

    #[test]
    fn rediss_connects_over_tls() {
        let (ca, cfg) = super::super::tls::testing::server("redis");
        let (addr, h) = serve(move |s| {
            let mut t = super::super::tls::testing::accept(&cfg, s);
            let got = read_command(&mut t);
            t.write_all(b":1\r\n").expect("reply");
            t.flush().expect("flush");
            got
        });
        let f = Fields::from(&[
            (
                "ADDRESS",
                &format!("rediss://{}", addr.replace("127.0.0.1", "localhost")),
            ),
            ("KEY", "ev"),
            ("CA_FILE", &ca),
        ]);
        let r = make(&f).expect("make").expect("target");
        r.send(&event("s3:ObjectCreated:Put")).expect("put");
        assert_eq!(
            h.join().expect("server")[..3],
            ["HSET", "ev", "bkt/obj.txt"]
        );
    }
}
