//! AMQP targets (AMQP 0-9-1 over TCP, e.g. RabbitMQ).
//!
//! Events are published to `EXCHANGE` (the default exchange when unset)
//! with `ROUTING_KEY`. With publisher confirms (on unless
//! `PUBLISHER_CONFIRMS=off`) an event counts as delivered once the broker
//! acknowledges it; with `MANDATORY=on` an unroutable event is an error
//! (and is retried). `DELIVERY_MODE=2` (or `DURABLE=on`) makes messages
//! persistent.
//!
//! TLS: an `amqps://` URL (default port 5671); `TLS_SKIP_VERIFY`, `CA_FILE`,
//! `CLIENT_CERT`/`CLIENT_KEY`.

use std::io::{self, Read};
use std::sync::{Arc, Mutex};

use super::tls::{Tls, open};
use super::{Event, Fields, Sink, write_all};

pub const FIELDS: &[&str] = &[
    "URL",
    "EXCHANGE",
    "EXCHANGE_TYPE",
    "ROUTING_KEY",
    "MANDATORY",
    "DURABLE",
    "NO_WAIT",
    "INTERNAL",
    "AUTO_DELETED",
    "DELIVERY_MODE",
    "PUBLISHER_CONFIRMS",
    "QUEUE_DIR",
    "QUEUE_LIMIT",
    "TLS_SKIP_VERIFY",
    "CA_FILE",
    "CLIENT_CERT",
    "CLIENT_KEY",
];

const FRAME_METHOD: u8 = 1;
const FRAME_HEADER: u8 = 2;
const FRAME_BODY: u8 = 3;
const FRAME_HEARTBEAT: u8 = 8;
const FRAME_END: u8 = 0xCE;

#[derive(Debug)]
struct Session {
    s: super::tls::Stream,
    frame_max: usize,
    /// Delivery tag of the next publish (confirm mode).
    next_tag: u64,
}

#[derive(Debug)]
pub struct Amqp {
    addr: String,
    user: String,
    password: String,
    vhost: String,
    exchange: String,
    exchange_type: String,
    routing_key: String,
    mandatory: bool,
    durable: bool,
    persistent: bool,
    confirms: bool,
    tls: Option<Tls>,
    session: Mutex<Option<Session>>,
}

fn on(f: &Fields, name: &str, default: bool) -> bool {
    f.get(name).map_or(default, |v| {
        matches!(v.to_ascii_lowercase().as_str(), "on" | "true" | "1" | "yes")
    })
}

fn decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%'
            && i + 3 <= b.len()
            && let Some(v) = std::str::from_utf8(&b[i + 1..i + 3])
                .ok()
                .and_then(|h| u8::from_str_radix(h, 16).ok())
        {
            out.push(v);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// `(host:port, user, password, vhost)` from `amqp://user:pass@host:port/vhost`.
pub(crate) fn parse_url(url: &str) -> Result<(String, String, String, String), String> {
    let (rest, port) = match url.split_once("://") {
        Some(("amqp", r)) => (r, 5672),
        Some(("amqps", r)) => (r, 5671),
        Some((scheme, _)) => {
            return Err(format!(
                "{scheme}:// URLs are not supported (use amqp:// or amqps://)"
            ));
        }
        None => return Err("URL must start with amqp:// or amqps://".into()),
    };
    let (auth_host, vhost) = rest.split_once('/').unwrap_or((rest, ""));
    let (auth, host) = match auth_host.rsplit_once('@') {
        Some((a, h)) => (Some(a), h),
        None => (None, auth_host),
    };
    let (user, pass) = match auth {
        Some(a) => {
            let (u, p) = a.split_once(':').unwrap_or((a, ""));
            (decode(u), decode(p))
        }
        None => ("guest".into(), "guest".into()),
    };
    let vhost = if vhost.is_empty() {
        "/".to_string()
    } else {
        decode(vhost)
    };
    Ok((super::host_port(host, port), user, pass, vhost))
}

pub fn make(f: &Fields) -> Result<Option<Arc<dyn Sink>>, String> {
    let Some(url) = f.get("URL") else {
        return Ok(None);
    };
    let (addr, user, password, vhost) = parse_url(url)?;
    let persistent = f.get("DELIVERY_MODE") == Some("2") || on(f, "DURABLE", false);
    Ok(Some(Arc::new(Amqp {
        addr,
        user,
        password,
        vhost,
        exchange: f.or("EXCHANGE", "").to_string(),
        exchange_type: f.or("EXCHANGE_TYPE", "direct").to_string(),
        routing_key: f.or("ROUTING_KEY", "").to_string(),
        mandatory: on(f, "MANDATORY", false),
        durable: on(f, "DURABLE", false),
        persistent,
        confirms: on(f, "PUBLISHER_CONFIRMS", true),
        tls: Tls::from_fields(
            f,
            url.starts_with("amqps://"),
            ["CA_FILE", "TLS_SKIP_VERIFY", "CLIENT_CERT", "CLIENT_KEY"],
        )?,
        session: Mutex::new(None),
    })))
}

/// AMQP field encoding.
#[derive(Debug, Default)]
pub(crate) struct Buf(pub Vec<u8>);

impl Buf {
    pub fn u8(&mut self, v: u8) -> &mut Self {
        self.0.push(v);
        self
    }
    pub fn u16(&mut self, v: u16) -> &mut Self {
        self.0.extend_from_slice(&v.to_be_bytes());
        self
    }
    pub fn u32(&mut self, v: u32) -> &mut Self {
        self.0.extend_from_slice(&v.to_be_bytes());
        self
    }
    pub fn u64(&mut self, v: u64) -> &mut Self {
        self.0.extend_from_slice(&v.to_be_bytes());
        self
    }
    pub fn short(&mut self, s: &str) -> &mut Self {
        let b = &s.as_bytes()[..s.len().min(255)];
        self.u8(u8::try_from(b.len()).unwrap_or(255));
        self.0.extend_from_slice(b);
        self
    }
    pub fn long(&mut self, b: &[u8]) -> &mut Self {
        self.u32(u32::try_from(b.len()).unwrap_or(u32::MAX));
        self.0.extend_from_slice(b);
        self
    }
    /// A field table of string values.
    pub fn table(&mut self, entries: &[(&str, &str)]) -> &mut Self {
        let mut t = Buf::default();
        for (k, v) in entries {
            t.short(k).u8(b'S').long(v.as_bytes());
        }
        self.long(&t.0)
    }
}

pub(crate) fn frame(kind: u8, channel: u16, payload: &[u8]) -> Vec<u8> {
    let mut f = Buf::default();
    f.u8(kind).u16(channel).long(payload).u8(FRAME_END);
    f.0
}

pub(crate) fn method(class: u16, id: u16, args: &[u8]) -> Vec<u8> {
    let mut m = Buf::default();
    m.u16(class).u16(id);
    m.0.extend_from_slice(args);
    m.0
}

/// One frame: `(type, channel, payload)`.
pub(crate) fn read_frame(s: &mut impl Read) -> io::Result<(u8, u16, Vec<u8>)> {
    let mut h = [0u8; 7];
    s.read_exact(&mut h)?;
    let size = u32::from_be_bytes([h[3], h[4], h[5], h[6]]);
    if size > 16 << 20 {
        return Err(io::Error::other("oversized AMQP frame"));
    }
    let mut p = vec![0u8; usize::try_from(size).unwrap_or(0) + 1];
    s.read_exact(&mut p)?;
    if p.pop() != Some(FRAME_END) {
        return Err(io::Error::other("bad AMQP frame end"));
    }
    Ok((h[0], u16::from_be_bytes([h[1], h[2]]), p))
}

/// `(class, method, args)` of a method frame.
fn split_method(p: &[u8]) -> io::Result<(u16, u16, &[u8])> {
    if p.len() < 4 {
        return Err(io::Error::other("short AMQP method frame"));
    }
    Ok((
        u16::from_be_bytes([p[0], p[1]]),
        u16::from_be_bytes([p[2], p[3]]),
        &p[4..],
    ))
}

/// The reply text of a Connection.Close or Channel.Close.
fn close_reason(args: &[u8]) -> String {
    if args.len() < 3 {
        return "closed".into();
    }
    let code = u16::from_be_bytes([args[0], args[1]]);
    let n = usize::from(args[2]);
    let text = args
        .get(3..3 + n)
        .map(String::from_utf8_lossy)
        .unwrap_or_default();
    format!("{code} {text}")
}

/// Waits for method `(class, id)`, skipping heartbeats; a close from the
/// broker is an error.
fn expect(s: &mut super::tls::Stream, class: u16, id: u16) -> io::Result<Vec<u8>> {
    loop {
        let (kind, _, p) = read_frame(s)?;
        if kind == FRAME_HEARTBEAT {
            continue;
        }
        if kind != FRAME_METHOD {
            continue;
        }
        let (c, m, args) = split_method(&p)?;
        if (c, m) == (class, id) {
            return Ok(args.to_vec());
        }
        if (c, m) == (10, 50) || (c, m) == (20, 40) {
            return Err(io::Error::other(format!(
                "broker closed the {}: {}",
                if c == 10 { "connection" } else { "channel" },
                close_reason(args)
            )));
        }
    }
}

impl Amqp {
    fn open(&self) -> io::Result<Session> {
        let mut s = open(&self.addr, self.tls.as_ref())?;
        write_all(&mut s, b"AMQP\x00\x00\x09\x01")?;
        expect(&mut s, 10, 10)?; // Connection.Start
        let mut a = Buf::default();
        a.table(&[
            ("product", "flashscribe"),
            ("version", env!("CARGO_PKG_VERSION")),
        ])
        .short("PLAIN")
        .long(format!("\0{}\0{}", self.user, self.password).as_bytes())
        .short("en_US");
        write_all(&mut s, &frame(FRAME_METHOD, 0, &method(10, 11, &a.0)))?;
        let tune = expect(&mut s, 10, 30)?; // Connection.Tune
        if tune.len() < 8 {
            return Err(io::Error::other("short Connection.Tune"));
        }
        let channel_max = u16::from_be_bytes([tune[0], tune[1]]);
        let frame_max = u32::from_be_bytes([tune[2], tune[3], tune[4], tune[5]]);
        let frame_max = if frame_max == 0 {
            131_072
        } else {
            frame_max.min(131_072)
        };
        let mut t = Buf::default();
        t.u16(if channel_max == 0 {
            1
        } else {
            channel_max.min(1)
        })
        .u32(frame_max)
        .u16(0); // no heartbeats
        write_all(&mut s, &frame(FRAME_METHOD, 0, &method(10, 31, &t.0)))?;
        let mut o = Buf::default();
        o.short(&self.vhost).short("").u8(0);
        write_all(&mut s, &frame(FRAME_METHOD, 0, &method(10, 40, &o.0)))?;
        expect(&mut s, 10, 41)?; // Connection.OpenOk
        let mut c = Buf::default();
        c.short("");
        write_all(&mut s, &frame(FRAME_METHOD, 1, &method(20, 10, &c.0)))?;
        expect(&mut s, 20, 11)?; // Channel.OpenOk
        if !self.exchange.is_empty() {
            let mut d = Buf::default();
            d.u16(0)
                .short(&self.exchange)
                .short(&self.exchange_type)
                .u8(if self.durable { 0x02 } else { 0 })
                .u32(0); // no arguments
            write_all(&mut s, &frame(FRAME_METHOD, 1, &method(40, 10, &d.0)))?;
            expect(&mut s, 40, 11)?; // Exchange.DeclareOk
        }
        if self.confirms {
            write_all(&mut s, &frame(FRAME_METHOD, 1, &method(85, 10, &[0])))?;
            expect(&mut s, 85, 11)?; // Confirm.SelectOk
        }
        Ok(Session {
            s,
            frame_max: usize::try_from(frame_max).unwrap_or(131_072),
            next_tag: 1,
        })
    }

    fn publish(&self, sess: &mut Session, body: &[u8]) -> io::Result<()> {
        let mut p = Buf::default();
        p.u16(0)
            .short(&self.exchange)
            .short(&self.routing_key)
            .u8(u8::from(self.mandatory));
        let mut out = frame(FRAME_METHOD, 1, &method(60, 40, &p.0));
        let mut h = Buf::default();
        let flags: u16 = 0x8000 | if self.persistent { 0x1000 } else { 0 };
        h.u16(60)
            .u16(0)
            .u64(body.len() as u64)
            .u16(flags)
            .short("application/json");
        if self.persistent {
            h.u8(2);
        }
        out.extend(frame(FRAME_HEADER, 1, &h.0));
        for chunk in body.chunks(sess.frame_max.saturating_sub(8).max(1)) {
            out.extend(frame(FRAME_BODY, 1, chunk));
        }
        write_all(&mut sess.s, &out)?;
        let tag = sess.next_tag;
        if !self.confirms {
            return Ok(());
        }
        sess.next_tag += 1;
        let mut returned = None;
        loop {
            let (kind, _, p) = read_frame(&mut sess.s)?;
            if kind != FRAME_METHOD {
                continue; // heartbeats, a returned message's header and body
            }
            let (c, m, args) = split_method(&p)?;
            match (c, m) {
                (60, 50) => returned = Some(close_reason(args)), // Basic.Return
                (60, 80) | (60, 120) => {
                    let mut t = [0u8; 8];
                    t.copy_from_slice(args.get(..8).unwrap_or(&[0; 8]));
                    let acked = u64::from_be_bytes(t);
                    let multiple = args.get(8).is_some_and(|b| b & 1 == 1);
                    if acked != tag && !(multiple && acked >= tag) {
                        continue;
                    }
                    if m == 120 {
                        return Err(io::Error::other("broker rejected the event (nack)"));
                    }
                    return match returned {
                        Some(r) => Err(io::Error::other(format!("unroutable event: {r}"))),
                        None => Ok(()),
                    };
                }
                (10, 50) | (20, 40) => {
                    return Err(io::Error::other(format!(
                        "broker closed the channel: {}",
                        close_reason(args)
                    )));
                }
                _ => {}
            }
        }
    }
}

impl Sink for Amqp {
    fn send(&self, e: &Event) -> Result<(), String> {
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
        self.publish(sess, e.log().as_bytes()).map_err(|err| {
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

    fn send_method(s: &mut impl Write, ch: u16, class: u16, id: u16, args: &[u8]) {
        s.write_all(&frame(FRAME_METHOD, ch, &method(class, id, args)))
            .expect("write");
    }

    fn read_method(s: &mut impl Read) -> (u16, u16, Vec<u8>) {
        let (kind, _, p) = read_frame(s).expect("frame");
        assert_eq!(kind, FRAME_METHOD);
        let (c, m, a) = split_method(&p).expect("method");
        (c, m, a.to_vec())
    }

    #[test]
    fn urls() {
        assert_eq!(
            parse_url("amqp://u%40x:p%2F@broker/my%2Fvhost").expect("url"),
            (
                "broker:5672".into(),
                "u@x".into(),
                "p/".into(),
                "my/vhost".into()
            )
        );
        assert_eq!(parse_url("amqp://h:1").expect("url").3, "/");
        assert_eq!(parse_url("amqps://h").expect("url").0, "h:5671");
        assert!(parse_url("http://h").is_err());
    }

    type Seen = (Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>);

    /// A broker that takes one confirmed publish to a declared exchange.
    fn broker(mut s: impl Read + Write) -> Seen {
        {
            let mut hdr = [0u8; 8];
            s.read_exact(&mut hdr).expect("header");
            assert_eq!(&hdr, b"AMQP\x00\x00\x09\x01");
            let mut start = Buf::default();
            start
                .u8(0)
                .u8(9)
                .table(&[])
                .long(b"PLAIN AMQPLAIN")
                .long(b"en_US");
            send_method(&mut s, 0, 10, 10, &start.0);
            let (c, m, ok) = read_method(&mut s);
            assert_eq!((c, m), (10, 11));
            let mut tune = Buf::default();
            tune.u16(2047).u32(131_072).u16(60);
            send_method(&mut s, 0, 10, 30, &tune.0);
            assert_eq!(read_method(&mut s).1, 31);
            let (_, m, open) = read_method(&mut s);
            assert_eq!(m, 40);
            send_method(&mut s, 0, 10, 41, &[0]);
            assert_eq!(read_method(&mut s).0, 20);
            send_method(&mut s, 1, 20, 11, &[0, 0, 0, 0]);
            let (c, m, _) = read_method(&mut s);
            assert_eq!((c, m), (40, 10), "exchange declare");
            send_method(&mut s, 1, 40, 11, &[]);
            assert_eq!(read_method(&mut s).0, 85, "confirm select");
            send_method(&mut s, 1, 85, 11, &[]);
            let (c, m, publish) = read_method(&mut s);
            assert_eq!((c, m), (60, 40));
            let (kind, _, header) = read_frame(&mut s).expect("header");
            assert_eq!(kind, FRAME_HEADER);
            let (kind, _, body) = read_frame(&mut s).expect("body");
            assert_eq!(kind, FRAME_BODY);
            let mut ack = Buf::default();
            ack.u64(1).u8(0);
            send_method(&mut s, 1, 60, 80, &ack.0);
            (ok, open, publish, header, body)
        }
    }

    #[test]
    fn amqps_publishes_over_tls() {
        let (ca, cfg) = super::super::tls::testing::server("amqp");
        let (addr, h) = serve(move |s| broker(super::super::tls::testing::accept(&cfg, s)));
        let t = make(&Fields::from(&[
            ("URL", &format!("amqps://user:secret@{addr}/prod")),
            ("EXCHANGE", "bucketevents"),
            ("CA_FILE", &ca),
        ]))
        .expect("make")
        .expect("target");
        t.send(&event("s3:ObjectCreated:Put")).expect("send");
        let (ok, _, _, _, body) = h.join().expect("server");
        assert!(String::from_utf8_lossy(&ok).contains("\0user\0secret"));
        assert!(String::from_utf8_lossy(&body).contains("ObjectCreated"));
    }

    #[test]
    fn handshake_declare_confirm_and_publish() {
        let (addr, h) = serve(broker);
        let t = make(&Fields::from(&[
            ("URL", &format!("amqp://user:secret@{addr}/prod")),
            ("EXCHANGE", "bucketevents"),
            ("ROUTING_KEY", "bucketlogs"),
            ("DELIVERY_MODE", "2"),
        ]))
        .expect("make")
        .expect("target");
        t.send(&event("s3:ObjectCreated:Put")).expect("send");
        let (ok, open, publish, header, body) = h.join().expect("server");
        let ok = String::from_utf8_lossy(&ok).into_owned();
        assert!(
            ok.contains("PLAIN") && ok.contains("\0user\0secret"),
            "{ok:?}"
        );
        assert_eq!(&open[1..5], b"prod");
        assert!(String::from_utf8_lossy(&publish).contains("bucketevents"));
        assert_eq!(header[12..14], [0x90, 0x00], "content type + delivery mode");
        assert_eq!(*header.last().expect("mode"), 2);
        assert!(String::from_utf8_lossy(&body).contains("ObjectCreated"));
    }

    #[test]
    fn nack_is_an_error() {
        let (addr, h) = serve(|mut s| {
            let mut hdr = [0u8; 8];
            s.read_exact(&mut hdr).expect("header");
            let mut start = Buf::default();
            start.u8(0).u8(9).table(&[]).long(b"PLAIN").long(b"en_US");
            send_method(&mut s, 0, 10, 10, &start.0);
            read_method(&mut s);
            let mut tune = Buf::default();
            tune.u16(0).u32(0).u16(0);
            send_method(&mut s, 0, 10, 30, &tune.0);
            read_method(&mut s);
            read_method(&mut s);
            send_method(&mut s, 0, 10, 41, &[0]);
            read_method(&mut s);
            send_method(&mut s, 1, 20, 11, &[0, 0, 0, 0]);
            read_method(&mut s);
            send_method(&mut s, 1, 85, 11, &[]);
            read_method(&mut s);
            read_frame(&mut s).expect("header");
            read_frame(&mut s).expect("body");
            let mut nack = Buf::default();
            nack.u64(1).u8(0);
            send_method(&mut s, 1, 60, 120, &nack.0);
        });
        let t = make(&Fields::from(&[("URL", &format!("amqp://{addr}"))]))
            .expect("make")
            .expect("target");
        let e = t.send(&event("s3:ObjectCreated:Put")).expect_err("nack");
        assert!(e.contains("nack"), "{e}");
        h.join().expect("server");
    }
}
