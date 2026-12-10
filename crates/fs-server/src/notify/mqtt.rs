//! MQTT targets (MQTT 3.1.1 over TCP), QoS 0 or 1. With QoS 1 an event
//! counts as delivered once the broker's `PUBACK` arrives.
//!
//! TLS: an `ssl://`, `tls://`, `tcps://` or `mqtts://` broker (default
//! port 8883); `CA_FILE`, `TLS_SKIP_VERIFY`, `CLIENT_CERT`/`CLIENT_KEY`.

use std::io::{self, Read};
use std::sync::Arc;
use std::sync::atomic::{AtomicU16, Ordering};

use super::tls::{Tls, open};
use super::{Conn, Event, Fields, Sink, host_port, write_all};

pub const FIELDS: &[&str] = &[
    "BROKER",
    "TOPIC",
    "QOS",
    "USERNAME",
    "PASSWORD",
    "KEEP_ALIVE_INTERVAL",
    "RECONNECT_INTERVAL",
    "QUEUE_DIR",
    "TLS_SKIP_VERIFY",
    "CA_FILE",
    "CLIENT_CERT",
    "CLIENT_KEY",
];

#[derive(Debug)]
pub struct Mqtt {
    addr: String,
    topic: String,
    qos: u8,
    user: Option<String>,
    password: Option<String>,
    next_id: AtomicU16,
    tls: Option<Tls>,
    conn: Conn,
}

pub fn make(f: &Fields) -> Result<Option<Arc<dyn Sink>>, String> {
    let Some(broker) = f.get("BROKER") else {
        return Ok(None);
    };
    let scheme = broker.split_once("://").map_or("tcp", |(s, _)| s);
    let secure = match scheme {
        "tcp" | "mqtt" => false,
        "ssl" | "tls" | "tcps" | "mqtts" => true,
        _ => {
            return Err(format!(
                "{scheme}:// brokers are not supported (use tcp:// or ssl://)"
            ));
        }
    };
    let topic = f.get("TOPIC").ok_or("TOPIC is required")?;
    let qos = match f.or("QOS", "0") {
        "0" => 0,
        // QoS 2 is delivered as QoS 1 (at least once, like every target).
        "1" | "2" => 1,
        q => return Err(format!("invalid QOS {q}")),
    };
    Ok(Some(Arc::new(Mqtt {
        addr: host_port(broker, if secure { 8883 } else { 1883 }),
        tls: Tls::from_fields(
            f,
            secure,
            ["CA_FILE", "TLS_SKIP_VERIFY", "CLIENT_CERT", "CLIENT_KEY"],
        )?,
        topic: topic.to_string(),
        qos,
        user: f.get("USERNAME").map(str::to_string),
        password: f.get("PASSWORD").map(str::to_string),
        next_id: AtomicU16::new(1),
        conn: Conn::default(),
    })))
}

/// The MQTT "remaining length" encoding.
fn varint(mut n: usize, out: &mut Vec<u8>) {
    loop {
        let mut b = u8::try_from(n % 128).unwrap_or(0);
        n /= 128;
        if n > 0 {
            b |= 0x80;
        }
        out.push(b);
        if n == 0 {
            break;
        }
    }
}

fn string(s: &[u8], out: &mut Vec<u8>) {
    out.extend_from_slice(&u16::try_from(s.len()).unwrap_or(u16::MAX).to_be_bytes());
    out.extend_from_slice(s);
}

fn packet(kind: u8, body: &[u8]) -> Vec<u8> {
    let mut p = vec![kind];
    varint(body.len(), &mut p);
    p.extend_from_slice(body);
    p
}

/// Reads one packet: `(type and flags, body)`.
fn read_packet(s: &mut impl Read) -> io::Result<(u8, Vec<u8>)> {
    let mut b = [0u8; 1];
    s.read_exact(&mut b)?;
    let kind = b[0];
    let (mut len, mut mult) = (0usize, 1usize);
    loop {
        s.read_exact(&mut b)?;
        len += usize::from(b[0] & 0x7f) * mult;
        if b[0] & 0x80 == 0 {
            break;
        }
        mult *= 128;
        if mult > 128 * 128 * 128 {
            return Err(io::Error::other("bad packet length"));
        }
    }
    let mut body = vec![0u8; len];
    s.read_exact(&mut body)?;
    Ok((kind, body))
}

impl Mqtt {
    fn open(&self) -> io::Result<super::tls::Stream> {
        let mut s = open(&self.addr, self.tls.as_ref())?;
        let mut v = Vec::new();
        string(b"MQTT", &mut v);
        v.push(4); // protocol level 3.1.1
        let mut flags = 0x02; // clean session
        if self.user.is_some() {
            flags |= 0x80;
        }
        if self.password.is_some() {
            flags |= 0x40;
        }
        v.push(flags);
        v.extend_from_slice(&60u16.to_be_bytes()); // keep-alive seconds
        let id = format!("flashscribe-{:08x}", std::process::id());
        string(id.as_bytes(), &mut v);
        if let Some(u) = &self.user {
            string(u.as_bytes(), &mut v);
        }
        if let Some(p) = &self.password {
            string(p.as_bytes(), &mut v);
        }
        write_all(&mut s, &packet(0x10, &v))?;
        let (kind, body) = read_packet(&mut s)?;
        if kind != 0x20 || body.len() < 2 {
            return Err(io::Error::other("expected CONNACK"));
        }
        if body[1] != 0 {
            return Err(io::Error::other(format!(
                "broker refused the connection (code {})",
                body[1]
            )));
        }
        Ok(s)
    }
}

impl Sink for Mqtt {
    fn send(&self, e: &Event) -> Result<(), String> {
        let id = match self.next_id.fetch_add(1, Ordering::Relaxed) {
            0 => self.next_id.fetch_add(1, Ordering::Relaxed),
            n => n,
        };
        let mut v = Vec::new();
        string(self.topic.as_bytes(), &mut v);
        if self.qos > 0 {
            v.extend_from_slice(&id.to_be_bytes());
        }
        v.extend_from_slice(e.log().as_bytes());
        let p = packet(0x30 | (self.qos << 1), &v);
        self.conn.with(
            || self.open(),
            |s| {
                write_all(s, &p)?;
                if self.qos == 0 {
                    return Ok(());
                }
                loop {
                    let (kind, body) = read_packet(s)?;
                    if kind >> 4 == 4 && body.get(..2) == Some(&id.to_be_bytes()[..]) {
                        return Ok(());
                    }
                }
            },
        )
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use super::super::testing::{event, serve};
    use super::*;

    #[test]
    fn qos1_waits_for_puback() {
        let (addr, h) = serve(|mut s| {
            let (k, connect) = read_packet(&mut s).expect("connect");
            assert_eq!(k, 0x10);
            s.write_all(&[0x20, 0x02, 0x00, 0x00]).expect("connack");
            let (k, publish) = read_packet(&mut s).expect("publish");
            assert_eq!(k, 0x32, "QoS 1 publish");
            let tlen = usize::from(u16::from_be_bytes([publish[0], publish[1]]));
            let topic = String::from_utf8_lossy(&publish[2..2 + tlen]).into_owned();
            let id = [publish[2 + tlen], publish[3 + tlen]];
            s.write_all(&[0x40, 0x02, id[0], id[1]]).expect("puback");
            (connect, topic, publish[4 + tlen..].to_vec())
        });
        let f = Fields::from(&[
            ("BROKER", &format!("tcp://{addr}")),
            ("TOPIC", "minio"),
            ("QOS", "1"),
            ("USERNAME", "u"),
            ("PASSWORD", "p"),
        ]);
        let m = make(&f).expect("make").expect("target");
        m.send(&event("s3:ObjectCreated:Put")).expect("send");
        let (connect, topic, payload) = h.join().expect("server");
        assert_eq!(&connect[2..6], b"MQTT");
        assert_eq!(connect[7] & 0xc0, 0xc0, "username and password flags");
        assert_eq!(topic, "minio");
        assert!(String::from_utf8_lossy(&payload).contains("ObjectCreated"));
    }

    #[test]
    fn refused_connection_is_an_error() {
        let (addr, h) = serve(|mut s| {
            let _ = read_packet(&mut s).expect("connect");
            s.write_all(&[0x20, 0x02, 0x00, 0x05]).expect("connack");
        });
        let f = Fields::from(&[("BROKER", &addr), ("TOPIC", "t")]);
        let m = make(&f).expect("make").expect("target");
        let e = m.send(&event("s3:ObjectCreated:Put")).expect_err("refused");
        assert!(e.contains("code 5"), "{e}");
        h.join().expect("server");
    }

    #[test]
    fn ssl_brokers_connect_over_tls() {
        let (ca, cfg) = super::super::tls::testing::server("mqtt");
        let (addr, h) = serve(move |s| {
            let mut t = super::super::tls::testing::accept(&cfg, s);
            let (k, _) = read_packet(&mut t).expect("connect");
            assert_eq!(k, 0x10);
            t.write_all(&[0x20, 0x02, 0x00, 0x00]).expect("connack");
            t.flush().expect("flush");
            let (k, publish) = read_packet(&mut t).expect("publish");
            (k, publish)
        });
        let f = Fields::from(&[
            (
                "BROKER",
                &format!("ssl://{}", addr.replace("127.0.0.1", "localhost")),
            ),
            ("TOPIC", "minio"),
            ("CA_FILE", &ca),
        ]);
        let m = make(&f).expect("make").expect("target");
        m.send(&event("s3:ObjectCreated:Put")).expect("send");
        let (k, publish) = h.join().expect("server");
        assert_eq!(k, 0x30, "QoS 0 publish");
        assert!(String::from_utf8_lossy(&publish).contains("ObjectCreated"));
        assert!(make(&Fields::from(&[("BROKER", "ws://b"), ("TOPIC", "t")])).is_err());
    }
}
