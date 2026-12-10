//! NSQ targets (nsqd TCP protocol V2): `PUB <topic>`, acknowledged by an
//! `OK` response frame.
//!
//! TLS (`TLS=on`, `TLS_SKIP_VERIFY`, MinIO's names, plus `CA_FILE`,
//! `CLIENT_CERT`/`CLIENT_KEY`): after the magic, `IDENTIFY` asks for
//! `tls_v1`; once nsqd agrees, the connection is upgraded and nsqd confirms
//! with `OK` over TLS.

use std::io::{self, Read};
use std::sync::Arc;

use super::tls::{Tls, host_of, on, open};
use super::{Conn, Event, Fields, Sink, host_port, write_all};

pub const FIELDS: &[&str] = &[
    "NSQD_ADDRESS",
    "TOPIC",
    "QUEUE_DIR",
    "TLS",
    "TLS_SKIP_VERIFY",
    "CA_FILE",
    "CLIENT_CERT",
    "CLIENT_KEY",
];

#[derive(Debug)]
pub struct Nsq {
    addr: String,
    topic: String,
    tls: Option<Tls>,
    conn: Conn,
}

pub fn make(f: &Fields) -> Result<Option<Arc<dyn Sink>>, String> {
    let Some(addr) = f.get("NSQD_ADDRESS") else {
        return Ok(None);
    };
    let topic = f.get("TOPIC").ok_or("TOPIC is required")?;
    let valid = (1..=64).contains(&topic.len())
        && topic
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "._-#".contains(c));
    if !valid {
        return Err(format!("invalid TOPIC {topic}"));
    }
    Ok(Some(Arc::new(Nsq {
        addr: host_port(addr, 4150),
        topic: topic.to_string(),
        tls: Tls::from_fields(
            f,
            on(f, "TLS"),
            ["CA_FILE", "TLS_SKIP_VERIFY", "CLIENT_CERT", "CLIENT_KEY"],
        )?,
        conn: Conn::default(),
    })))
}

const FRAME_RESPONSE: u32 = 0;
const FRAME_ERROR: u32 = 1;

/// Reads frames until an `OK` response; answers heartbeats.
fn await_ok(s: &mut super::tls::Stream) -> io::Result<()> {
    let r = await_response(s)?;
    if r == b"OK" {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "unexpected response {}",
            String::from_utf8_lossy(&r)
        )))
    }
}

/// Reads frames until a (non-heartbeat) response and returns its data.
fn await_response(s: &mut super::tls::Stream) -> io::Result<Vec<u8>> {
    loop {
        let mut head = [0u8; 8];
        s.read_exact(&mut head)?;
        let size = u32::from_be_bytes([head[0], head[1], head[2], head[3]]);
        let kind = u32::from_be_bytes([head[4], head[5], head[6], head[7]]);
        let mut data = vec![0u8; usize::try_from(size.saturating_sub(4)).unwrap_or(0)];
        s.read_exact(&mut data)?;
        match kind {
            FRAME_RESPONSE if data == b"_heartbeat_" => write_all(s, b"NOP\n")?,
            FRAME_RESPONSE => return Ok(data),
            FRAME_ERROR => {
                return Err(io::Error::other(
                    String::from_utf8_lossy(&data).into_owned(),
                ));
            }
            _ => {}
        }
    }
}

impl Sink for Nsq {
    fn send(&self, e: &Event) -> Result<(), String> {
        let body = e.log();
        let mut msg = format!("PUB {}\n", self.topic).into_bytes();
        msg.extend_from_slice(&u32::try_from(body.len()).unwrap_or(u32::MAX).to_be_bytes());
        msg.extend_from_slice(body.as_bytes());
        self.conn.with(
            || {
                let mut s = open(&self.addr, None)?;
                write_all(&mut s, b"  V2")?;
                if let Some(t) = &self.tls {
                    let id = serde_json::json!({
                        "client_id": "flashscribe",
                        "hostname": "flashscribe",
                        "user_agent": concat!("flashscribe/", env!("CARGO_PKG_VERSION")),
                        "feature_negotiation": true,
                        "tls_v1": true,
                    })
                    .to_string();
                    let mut cmd = b"IDENTIFY\n".to_vec();
                    cmd.extend_from_slice(&u32::try_from(id.len()).unwrap_or(0).to_be_bytes());
                    cmd.extend_from_slice(id.as_bytes());
                    write_all(&mut s, &cmd)?;
                    let r = await_response(&mut s)?;
                    let agreed: serde_json::Value = serde_json::from_slice(&r).unwrap_or_default();
                    if agreed["tls_v1"].as_bool() != Some(true) {
                        return Err(io::Error::other(
                            "nsqd did not agree to TLS (start it with --tls-cert and --tls-key)",
                        ));
                    }
                    s = s.upgrade(t, host_of(&self.addr))?;
                    await_ok(&mut s)?;
                }
                Ok(s)
            },
            |s| {
                write_all(s, &msg)?;
                await_ok(s)
            },
        )
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use super::super::read_line;
    use super::super::testing::{event, serve};
    use super::*;

    fn frame(kind: u32, data: &[u8]) -> Vec<u8> {
        let mut f = (u32::try_from(data.len()).expect("len") + 4)
            .to_be_bytes()
            .to_vec();
        f.extend_from_slice(&kind.to_be_bytes());
        f.extend_from_slice(data);
        f
    }

    #[test]
    fn publishes_and_survives_heartbeats() {
        let (addr, h) = serve(|mut s| {
            let mut magic = [0u8; 4];
            s.read_exact(&mut magic).expect("magic");
            let cmd = read_line(&mut s).expect("cmd");
            let mut len = [0u8; 4];
            s.read_exact(&mut len).expect("len");
            let mut body = vec![0u8; u32::from_be_bytes(len) as usize];
            s.read_exact(&mut body).expect("body");
            s.write_all(&frame(FRAME_RESPONSE, b"_heartbeat_"))
                .expect("hb");
            assert_eq!(read_line(&mut s).expect("nop"), "NOP");
            s.write_all(&frame(FRAME_RESPONSE, b"OK")).expect("ok");
            (magic, cmd, String::from_utf8_lossy(&body).into_owned())
        });
        let f = Fields::from(&[("NSQD_ADDRESS", &addr), ("TOPIC", "events")]);
        let n = make(&f).expect("make").expect("target");
        n.send(&event("s3:ObjectCreated:Put")).expect("send");
        let (magic, cmd, body) = h.join().expect("server");
        assert_eq!(&magic, b"  V2");
        assert_eq!(cmd, "PUB events");
        assert!(body.contains("\"Key\":\"bkt/obj.txt\""));
    }

    #[test]
    fn identify_negotiates_tls_then_publishes() {
        let (ca, cfg) = super::super::tls::testing::server("nsq");
        let (addr, h) = serve(move |mut s| {
            let mut magic = [0u8; 4];
            s.read_exact(&mut magic).expect("magic");
            assert_eq!(read_line(&mut s).expect("cmd"), "IDENTIFY");
            let mut len = [0u8; 4];
            s.read_exact(&mut len).expect("len");
            let mut id = vec![0u8; u32::from_be_bytes(len) as usize];
            s.read_exact(&mut id).expect("identify");
            s.write_all(&frame(
                FRAME_RESPONSE,
                br#"{"tls_v1":true,"max_rdy_count":2500}"#,
            ))
            .expect("features");
            let mut t = super::super::tls::testing::accept(&cfg, s);
            t.write_all(&frame(FRAME_RESPONSE, b"OK")).expect("tls ok");
            let cmd = read_line(&mut t).expect("pub");
            t.read_exact(&mut len).expect("len");
            let mut body = vec![0u8; u32::from_be_bytes(len) as usize];
            t.read_exact(&mut body).expect("body");
            t.write_all(&frame(FRAME_RESPONSE, b"OK")).expect("ok");
            t.flush().expect("flush");
            (String::from_utf8_lossy(&id).into_owned(), cmd)
        });
        let f = Fields::from(&[
            ("NSQD_ADDRESS", &addr.replace("127.0.0.1", "localhost")),
            ("TOPIC", "events"),
            ("TLS", "on"),
            ("CA_FILE", &ca),
        ]);
        let n = make(&f).expect("make").expect("target");
        n.send(&event("s3:ObjectCreated:Put")).expect("send");
        let (id, cmd) = h.join().expect("server");
        assert!(id.contains("\"tls_v1\":true"), "{id}");
        assert_eq!(cmd, "PUB events");
    }
}
