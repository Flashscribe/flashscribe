//! NATS targets (core NATS text protocol over TCP).
//!
//! Each event is published to the subject, followed by a `PING`; the
//! server's `PONG` confirms the publish was processed in order.
//!
//! TLS (`TLS=on`, `TLS_SKIP_VERIFY`, `CERT_AUTHORITY`, `CLIENT_CERT`,
//! `CLIENT_KEY`, MinIO's names): the server's `INFO` arrives in plain text,
//! then the connection is upgraded before `CONNECT`. A server that
//! requires TLS while it is off is refused with a clear error.

use std::io;
use std::sync::Arc;

use super::tls::{Tls, host_of, on, open};
use super::{Conn, Event, Fields, Sink, host_port, read_line, write_all};

pub const FIELDS: &[&str] = &[
    "ADDRESS",
    "SUBJECT",
    "USERNAME",
    "PASSWORD",
    "TOKEN",
    "QUEUE_DIR",
    "TLS",
    "TLS_SKIP_VERIFY",
    "CERT_AUTHORITY",
    "CLIENT_CERT",
    "CLIENT_KEY",
];

#[derive(Debug)]
pub struct Nats {
    addr: String,
    subject: String,
    user: Option<String>,
    password: Option<String>,
    token: Option<String>,
    tls: Option<Tls>,
    conn: Conn,
}

pub fn make(f: &Fields) -> Result<Option<Arc<dyn Sink>>, String> {
    let Some(addr) = f.get("ADDRESS") else {
        return Ok(None);
    };
    let subject = f.get("SUBJECT").ok_or("SUBJECT is required")?;
    if subject.contains(char::is_whitespace) {
        return Err("SUBJECT must not contain spaces".into());
    }
    Ok(Some(Arc::new(Nats {
        addr: host_port(addr, 4222),
        subject: subject.to_string(),
        user: f.get("USERNAME").map(str::to_string),
        password: f.get("PASSWORD").map(str::to_string),
        token: f.get("TOKEN").map(str::to_string),
        tls: Tls::from_fields(
            f,
            addr.starts_with("tls://") || on(f, "TLS"),
            [
                "CERT_AUTHORITY",
                "TLS_SKIP_VERIFY",
                "CLIENT_CERT",
                "CLIENT_KEY",
            ],
        )?,
        conn: Conn::default(),
    })))
}

/// Waits for `PONG`, answering server `PING`s; `-ERR` fails.
fn await_pong(s: &mut super::tls::Stream) -> io::Result<()> {
    loop {
        let line = read_line(s)?;
        if line.starts_with("PONG") {
            return Ok(());
        } else if line.starts_with("PING") {
            write_all(s, b"PONG\r\n")?;
        } else if line.starts_with("-ERR") {
            return Err(io::Error::other(line));
        }
        // +OK, INFO updates: ignore.
    }
}

impl Nats {
    fn open(&self) -> io::Result<super::tls::Stream> {
        let mut s = open(&self.addr, None)?;
        let info = read_line(&mut s)?;
        let Some(json) = info.strip_prefix("INFO") else {
            return Err(io::Error::other(format!("not a NATS server: {info}")));
        };
        let info: serde_json::Value = serde_json::from_str(json.trim()).unwrap_or_default();
        match &self.tls {
            Some(t) => s = s.upgrade(t, host_of(&self.addr))?,
            None if info["tls_required"].as_bool() == Some(true) => {
                return Err(io::Error::other(
                    "the NATS server requires TLS (set TLS=on, and CERT_AUTHORITY if its certificate is not publicly trusted)",
                ));
            }
            None => {}
        }
        let mut c = serde_json::json!({
            "verbose": false, "pedantic": false, "name": "flashscribe",
            "lang": "rust", "version": env!("CARGO_PKG_VERSION"), "protocol": 1,
        });
        if let Some(u) = &self.user {
            c["user"] = u.clone().into();
        }
        if let Some(p) = &self.password {
            c["pass"] = p.clone().into();
        }
        if let Some(t) = &self.token {
            c["auth_token"] = t.clone().into();
        }
        write_all(&mut s, format!("CONNECT {c}\r\nPING\r\n").as_bytes())?;
        await_pong(&mut s)?;
        Ok(s)
    }
}

impl Sink for Nats {
    fn send(&self, e: &Event) -> Result<(), String> {
        let body = e.log();
        let mut msg = format!("PUB {} {}\r\n", self.subject, body.len()).into_bytes();
        msg.extend_from_slice(body.as_bytes());
        msg.extend_from_slice(b"\r\nPING\r\n");
        self.conn.with(
            || self.open(),
            |s| {
                write_all(s, &msg)?;
                await_pong(s)
            },
        )
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};

    use super::super::testing::{event, serve};
    use super::*;

    #[test]
    fn publishes_after_connect() {
        let (addr, h) = serve(|mut s| {
            s.write_all(b"INFO {\"server_id\":\"x\"}\r\n")
                .expect("info");
            let connect = read_line(&mut s).expect("connect");
            assert_eq!(read_line(&mut s).expect("ping"), "PING");
            s.write_all(b"PONG\r\n").expect("pong");
            let pubh = read_line(&mut s).expect("pub");
            let n: usize = pubh.rsplit(' ').next().expect("n").parse().expect("n");
            let mut body = vec![0u8; n + 2];
            s.read_exact(&mut body).expect("body");
            assert_eq!(read_line(&mut s).expect("ping"), "PING");
            s.write_all(b"PONG\r\n").expect("pong");
            (
                connect,
                pubh,
                String::from_utf8_lossy(&body[..n]).into_owned(),
            )
        });
        let f = Fields::from(&[
            ("ADDRESS", &addr),
            ("SUBJECT", "bucketevents"),
            ("TOKEN", "tk"),
        ]);
        let n = make(&f).expect("make").expect("target");
        n.send(&event("s3:ObjectCreated:Put")).expect("send");
        let (connect, pubh, body) = h.join().expect("server");
        assert!(connect.contains("\"auth_token\":\"tk\""), "{connect}");
        assert!(pubh.starts_with("PUB bucketevents "));
        assert!(body.contains("\"EventName\":\"s3:ObjectCreated:Put\""));
    }

    #[test]
    fn upgrades_after_info_and_refuses_plain_when_tls_is_required() {
        let (ca, cfg) = super::super::tls::testing::server("nats");
        let (addr, h) = serve(move |mut s| {
            s.write_all(b"INFO {\"tls_required\":true}\r\n")
                .expect("info");
            let mut t = super::super::tls::testing::accept(&cfg, s);
            let connect = read_line(&mut t).expect("connect");
            assert_eq!(read_line(&mut t).expect("ping"), "PING");
            t.write_all(b"PONG\r\n").expect("pong");
            let pubh = read_line(&mut t).expect("pub");
            let n: usize = pubh.rsplit(' ').next().expect("n").parse().expect("n");
            let mut body = vec![0u8; n + 2];
            t.read_exact(&mut body).expect("body");
            assert_eq!(read_line(&mut t).expect("ping"), "PING");
            t.write_all(b"PONG\r\n").expect("pong");
            t.flush().expect("flush");
            (connect, pubh)
        });
        let f = Fields::from(&[
            ("ADDRESS", &addr.replace("127.0.0.1", "localhost")),
            ("SUBJECT", "events"),
            ("TLS", "on"),
            ("CERT_AUTHORITY", &ca),
        ]);
        let n = make(&f).expect("make").expect("target");
        n.send(&event("s3:ObjectCreated:Put")).expect("send");
        let (connect, pubh) = h.join().expect("server");
        assert!(connect.starts_with("CONNECT "));
        assert!(pubh.starts_with("PUB events "));

        let (addr, h) = serve(|mut s| {
            s.write_all(b"INFO {\"tls_required\":true}\r\n")
                .expect("info");
        });
        let n = make(&Fields::from(&[("ADDRESS", &addr), ("SUBJECT", "events")]))
            .expect("make")
            .expect("target");
        let e = n.send(&event("s3:ObjectCreated:Put")).expect_err("plain");
        assert!(e.contains("requires TLS"), "{e}");
        h.join().expect("server");
    }
}
