//! Kafka targets (the Kafka wire protocol over TCP).
//!
//! The client asks a bootstrap broker for the topic's partitions
//! (Metadata v4), picks a partition by a hash of `bucket/object` (so one
//! object's events stay in order), and sends each event to that
//! partition's leader as a one-record RecordBatch v2 with Produce v3 and
//! `acks=all`. An event counts as delivered once the leader acknowledges
//! it without error.
//!
//! SASL: `SASL_MECHANISM` `plain` (default), `sha256` or `sha512`
//! (SCRAM-SHA-256/512), MinIO's values. TLS (`TLS=on`) on every broker
//! connection, bootstrap and leaders: `TLS_SKIP_VERIFY`, `CLIENT_TLS_CERT`
//! and `CLIENT_TLS_KEY` (MinIO's names; `TLS_CLIENT_AUTH` is accepted and
//! has no effect: a client certificate is sent whenever one is configured),
//! and `CA_FILE` for a CA beyond the public roots (MinIO uses the system
//! pool instead).

use std::collections::BTreeMap;
use std::io::{self, Read};
use std::sync::atomic::{AtomicI32, Ordering};
use std::sync::{Arc, Mutex};

use super::scram::{self, Hash};
use super::tls::{Tls, on, open};
use super::{Event, Fields, Sink, host_port, write_all};

pub const FIELDS: &[&str] = &[
    "BROKERS",
    "TOPIC",
    "SASL_USERNAME",
    "SASL_PASSWORD",
    "SASL_MECHANISM",
    "SASL",
    "TLS",
    "TLS_SKIP_VERIFY",
    "TLS_CLIENT_AUTH",
    "CLIENT_TLS_CERT",
    "CLIENT_TLS_KEY",
    "CA_FILE",
    "VERSION",
    "QUEUE_DIR",
];

const API_PRODUCE: i16 = 0;
const API_METADATA: i16 = 3;
const API_SASL_HANDSHAKE: i16 = 17;
const API_SASL_AUTHENTICATE: i16 = 36;

#[derive(Debug, Default)]
struct State {
    /// Partition index -> leader node id.
    leaders: Vec<(i32, i32)>,
    /// Node id -> `host:port`.
    brokers: BTreeMap<i32, String>,
    /// Open connections by node id.
    conns: BTreeMap<i32, super::tls::Stream>,
}

#[derive(Debug)]
pub struct Kafka {
    bootstrap: Vec<String>,
    topic: String,
    sasl: Option<Sasl>,
    tls: Option<Tls>,
    correlation: AtomicI32,
    state: Mutex<State>,
}

pub fn make(f: &Fields) -> Result<Option<Arc<dyn Sink>>, String> {
    let Some(brokers) = f.get("BROKERS") else {
        return Ok(None);
    };
    let topic = f.get("TOPIC").ok_or("TOPIC is required")?;
    let mechanism = match f
        .or("SASL_MECHANISM", "plain")
        .to_ascii_lowercase()
        .as_str()
    {
        "plain" => Mechanism::Plain,
        "sha256" | "scram-sha-256" => Mechanism::Scram(Hash::Sha256),
        "sha512" | "scram-sha-512" => Mechanism::Scram(Hash::Sha512),
        m => {
            return Err(format!(
                "SASL mechanism {m} is not supported (plain, sha256, sha512)"
            ));
        }
    };
    let sasl = match f.get("SASL_USERNAME") {
        Some(u) if f.get("SASL").is_none_or(|s| !s.eq_ignore_ascii_case("off")) => Some(Sasl {
            mechanism,
            user: u.to_string(),
            password: f.or("SASL_PASSWORD", "").to_string(),
        }),
        _ => None,
    };
    let tls = Tls::from_fields(
        f,
        on(f, "TLS"),
        [
            "CA_FILE",
            "TLS_SKIP_VERIFY",
            "CLIENT_TLS_CERT",
            "CLIENT_TLS_KEY",
        ],
    )?;
    let bootstrap: Vec<String> = brokers
        .split(',')
        .map(str::trim)
        .filter(|b| !b.is_empty())
        .map(|b| host_port(b, 9092))
        .collect();
    if bootstrap.is_empty() {
        return Err("BROKERS is empty".into());
    }
    Ok(Some(Arc::new(Kafka {
        bootstrap,
        topic: topic.to_string(),
        sasl,
        tls,
        correlation: AtomicI32::new(1),
        state: Mutex::new(State::default()),
    })))
}

/// The SASL mechanism.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mechanism {
    Plain,
    Scram(Hash),
}

/// SASL credentials.
#[derive(Debug, Clone)]
struct Sasl {
    mechanism: Mechanism,
    user: String,
    password: String,
}

/// Big-endian request/response encoding.
#[derive(Debug, Default)]
pub(crate) struct Buf(pub Vec<u8>);

impl Buf {
    pub fn i8(&mut self, v: i8) -> &mut Self {
        self.0.extend_from_slice(&v.to_be_bytes());
        self
    }
    pub fn i16(&mut self, v: i16) -> &mut Self {
        self.0.extend_from_slice(&v.to_be_bytes());
        self
    }
    pub fn i32(&mut self, v: i32) -> &mut Self {
        self.0.extend_from_slice(&v.to_be_bytes());
        self
    }
    pub fn i64(&mut self, v: i64) -> &mut Self {
        self.0.extend_from_slice(&v.to_be_bytes());
        self
    }
    pub fn string(&mut self, s: &str) -> &mut Self {
        self.i16(i16::try_from(s.len()).unwrap_or(i16::MAX));
        self.0.extend_from_slice(s.as_bytes());
        self
    }
    pub fn bytes(&mut self, b: &[u8]) -> &mut Self {
        self.i32(i32::try_from(b.len()).unwrap_or(i32::MAX));
        self.0.extend_from_slice(b);
        self
    }
    /// A zigzag varint (record fields).
    pub fn varint(&mut self, v: i64) -> &mut Self {
        let mut z = ((v << 1) ^ (v >> 63)).cast_unsigned();
        loop {
            let b = u8::try_from(z & 0x7f).unwrap_or(0);
            z >>= 7;
            if z == 0 {
                self.0.push(b);
                return self;
            }
            self.0.push(b | 0x80);
        }
    }
}

/// Reads a response body.
#[derive(Debug)]
pub(crate) struct Rd<'a>(pub &'a [u8]);

impl Rd<'_> {
    fn take(&mut self, n: usize) -> io::Result<&[u8]> {
        if self.0.len() < n {
            return Err(io::Error::other("truncated Kafka response"));
        }
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Ok(a)
    }
    pub fn i8(&mut self) -> io::Result<i8> {
        Ok(i8::from_be_bytes([self.take(1)?[0]]))
    }
    pub fn i16(&mut self) -> io::Result<i16> {
        let b = self.take(2)?;
        Ok(i16::from_be_bytes([b[0], b[1]]))
    }
    pub fn i32(&mut self) -> io::Result<i32> {
        let b = self.take(4)?;
        Ok(i32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }
    pub fn i64(&mut self) -> io::Result<i64> {
        let b = self.take(8)?;
        let mut a = [0u8; 8];
        a.copy_from_slice(b);
        Ok(i64::from_be_bytes(a))
    }
    /// A string or nullable string.
    pub fn string(&mut self) -> io::Result<Option<String>> {
        let n = self.i16()?;
        if n < 0 {
            return Ok(None);
        }
        let b = self.take(usize::try_from(n).unwrap_or(0))?;
        Ok(Some(String::from_utf8_lossy(b).into_owned()))
    }
    pub fn bytes(&mut self) -> io::Result<Vec<u8>> {
        let n = self.i32()?;
        if n < 0 {
            return Ok(Vec::new());
        }
        Ok(self.take(usize::try_from(n).unwrap_or(0))?.to_vec())
    }
    fn count(&mut self) -> io::Result<usize> {
        Ok(usize::try_from(self.i32()?.max(0)).unwrap_or(0))
    }
}

/// A one-record RecordBatch v2.
pub(crate) fn record_batch(key: &[u8], value: &[u8], now_ms: i64) -> Vec<u8> {
    let mut rec = Buf::default();
    rec.i8(0) // attributes
        .varint(0) // timestamp delta
        .varint(0) // offset delta
        .varint(i64::try_from(key.len()).unwrap_or(0));
    rec.0.extend_from_slice(key);
    rec.varint(i64::try_from(value.len()).unwrap_or(0));
    rec.0.extend_from_slice(value);
    rec.varint(0); // headers
    let mut record = Buf::default();
    record.varint(i64::try_from(rec.0.len()).unwrap_or(0));
    record.0.extend_from_slice(&rec.0);

    // Everything the CRC covers: attributes .. records.
    let mut tail = Buf::default();
    tail.i16(0) // attributes: no compression, CreateTime
        .i32(0) // last offset delta
        .i64(now_ms)
        .i64(now_ms)
        .i64(-1) // producer id
        .i16(-1) // producer epoch
        .i32(-1) // base sequence
        .i32(1); // records
    tail.0.extend_from_slice(&record.0);
    let crc = crc32c::crc32c(&tail.0);

    let mut b = Buf::default();
    b.i64(0) // base offset
        .i32(i32::try_from(4 + 1 + 4 + tail.0.len()).unwrap_or(i32::MAX)) // batch length
        .i32(-1) // partition leader epoch
        .i8(2) // magic
        .i32(crc.cast_signed());
    b.0.extend_from_slice(&tail.0);
    b.0
}

/// FNV-1a: a stable partitioning hash.
fn hash(key: &str) -> u32 {
    key.bytes().fold(0x811c_9dc5u32, |h, b| {
        (h ^ u32::from(b)).wrapping_mul(0x0100_0193)
    })
}

impl Kafka {
    /// Sends one request and returns the response body (after the
    /// correlation id).
    fn call(
        &self,
        s: &mut super::tls::Stream,
        api: i16,
        version: i16,
        body: &[u8],
    ) -> io::Result<Vec<u8>> {
        let id = self.correlation.fetch_add(1, Ordering::Relaxed);
        let mut req = Buf::default();
        req.i16(api).i16(version).i32(id).string("flashscribe");
        req.0.extend_from_slice(body);
        let mut framed = Buf::default();
        framed.bytes(&req.0);
        write_all(s, &framed.0)?;
        let mut len = [0u8; 4];
        s.read_exact(&mut len)?;
        let n = usize::try_from(i32::from_be_bytes(len).max(0)).unwrap_or(0);
        if n > 64 << 20 {
            return Err(io::Error::other("oversized Kafka response"));
        }
        let mut resp = vec![0u8; n];
        s.read_exact(&mut resp)?;
        let mut r = Rd(&resp);
        if r.i32()? != id {
            return Err(io::Error::other("Kafka response out of order"));
        }
        Ok(r.0.to_vec())
    }

    fn open(&self, addr: &str) -> io::Result<super::tls::Stream> {
        let mut s = open(addr, self.tls.as_ref())?;
        if let Some(sasl) = &self.sasl {
            let name = match sasl.mechanism {
                Mechanism::Plain => "PLAIN",
                Mechanism::Scram(Hash::Sha256) => "SCRAM-SHA-256",
                Mechanism::Scram(Hash::Sha512) => "SCRAM-SHA-512",
            };
            let mut b = Buf::default();
            b.string(name);
            let resp = self.call(&mut s, API_SASL_HANDSHAKE, 1, &b.0)?;
            let code = Rd(&resp).i16()?;
            if code != 0 {
                return Err(io::Error::other(format!(
                    "broker does not accept SASL/{name} (error {code})"
                )));
            }
            match sasl.mechanism {
                Mechanism::Plain => {
                    self.authenticate(
                        &mut s,
                        format!("\0{}\0{}", sasl.user, sasl.password).as_bytes(),
                    )?;
                }
                Mechanism::Scram(h) => {
                    let (mut client, first) = scram::Client::start(h, &sasl.user, &sasl.password);
                    let server_first = self.authenticate(&mut s, first.as_bytes())?;
                    let fin = client.finish(&String::from_utf8_lossy(&server_first))?;
                    let server_final = self.authenticate(&mut s, fin.as_bytes())?;
                    client.verify(&String::from_utf8_lossy(&server_final))?;
                }
            }
        }
        Ok(s)
    }

    /// One SaslAuthenticate (v0) round; returns the server's bytes.
    fn authenticate(&self, s: &mut super::tls::Stream, data: &[u8]) -> io::Result<Vec<u8>> {
        let mut b = Buf::default();
        b.bytes(data);
        let resp = self.call(s, API_SASL_AUTHENTICATE, 0, &b.0)?;
        let mut r = Rd(&resp);
        let code = r.i16()?;
        let msg = r.string()?.unwrap_or_default();
        if code != 0 {
            return Err(io::Error::other(format!(
                "SASL authentication failed (error {code}): {msg}"
            )));
        }
        r.bytes()
    }

    /// Refreshes the topic's partition leaders from any bootstrap broker.
    fn refresh(&self, st: &mut State) -> io::Result<()> {
        let mut last = io::Error::other("no broker reachable");
        for addr in &self.bootstrap {
            let mut s = match self.open(addr) {
                Ok(s) => s,
                Err(e) => {
                    last = e;
                    continue;
                }
            };
            let mut b = Buf::default();
            b.i32(1).string(&self.topic).i8(1); // allow auto topic creation
            let resp = match self.call(&mut s, API_METADATA, 4, &b.0) {
                Ok(r) => r,
                Err(e) => {
                    last = e;
                    continue;
                }
            };
            let (brokers, leaders) = parse_metadata(&resp, &self.topic)?;
            st.brokers = brokers;
            st.leaders = leaders;
            return Ok(());
        }
        Err(last)
    }

    fn produce(&self, st: &mut State, e: &Event) -> io::Result<()> {
        if st.leaders.is_empty() {
            self.refresh(st)?;
        }
        if st.leaders.is_empty() {
            return Err(io::Error::other(format!(
                "topic {} has no available partitions",
                self.topic
            )));
        }
        let n = u32::try_from(st.leaders.len()).unwrap_or(1);
        let (partition, leader) = st.leaders[usize::try_from(hash(&e.key) % n).unwrap_or(0)];
        let addr = st
            .brokers
            .get(&leader)
            .cloned()
            .ok_or_else(|| io::Error::other(format!("leader {leader} is unknown")))?;
        if let std::collections::btree_map::Entry::Vacant(v) = st.conns.entry(leader) {
            v.insert(self.open(&addr)?);
        }
        let now = i64::try_from(
            fs_core_io::Clock::wall_unix_nanos(&fs_core_io::real::RealClock::new()) / 1_000_000,
        )
        .unwrap_or(0);
        let batch = record_batch(e.key.as_bytes(), e.log().as_bytes(), now);
        let mut b = Buf::default();
        b.i16(-1) // transactional id: null
            .i16(-1) // acks: all in-sync replicas
            .i32(30_000)
            .i32(1)
            .string(&self.topic)
            .i32(1)
            .i32(partition)
            .bytes(&batch);
        let s = st
            .conns
            .get_mut(&leader)
            .ok_or_else(|| io::Error::other("no connection"))?;
        let resp = self.call(s, API_PRODUCE, 3, &b.0)?;
        let code = parse_produce(&resp)?;
        if code != 0 {
            return Err(io::Error::other(format!(
                "produce to {}/{partition} failed: Kafka error {code}",
                self.topic
            )));
        }
        Ok(())
    }
}

/// Broker addresses by node id, and `(partition, leader)` pairs.
pub(crate) type Metadata = (BTreeMap<i32, String>, Vec<(i32, i32)>);

/// `(brokers, [(partition, leader)])` of `topic` from a Metadata v4
/// response.
pub(crate) fn parse_metadata(resp: &[u8], topic: &str) -> io::Result<Metadata> {
    let mut r = Rd(resp);
    r.i32()?; // throttle
    let mut brokers = BTreeMap::new();
    for _ in 0..r.count()? {
        let id = r.i32()?;
        let host = r.string()?.unwrap_or_default();
        let port = r.i32()?;
        r.string()?; // rack
        brokers.insert(id, format!("{host}:{port}"));
    }
    r.string()?; // cluster id
    r.i32()?; // controller
    let mut leaders = Vec::new();
    for _ in 0..r.count()? {
        let code = r.i16()?;
        let name = r.string()?.unwrap_or_default();
        r.i8()?; // internal
        let parts = r.count()?;
        let mut these = Vec::new();
        for _ in 0..parts {
            let pcode = r.i16()?;
            let index = r.i32()?;
            let leader = r.i32()?;
            for _ in 0..2 {
                // replicas, isr
                for _ in 0..r.count()? {
                    r.i32()?;
                }
            }
            if pcode == 0 && leader >= 0 {
                these.push((index, leader));
            }
        }
        if name == topic {
            if code != 0 {
                return Err(io::Error::other(format!(
                    "topic {topic}: Kafka error {code}"
                )));
            }
            leaders = these;
        }
    }
    leaders.sort_unstable();
    Ok((brokers, leaders))
}

/// The partition error code of a single-partition Produce v3 response.
pub(crate) fn parse_produce(resp: &[u8]) -> io::Result<i16> {
    let mut r = Rd(resp);
    let topics = r.count()?;
    let mut code = 0;
    for _ in 0..topics {
        r.string()?;
        for _ in 0..r.count()? {
            r.i32()?;
            let c = r.i16()?;
            r.i64()?;
            r.i64()?;
            if c != 0 {
                code = c;
            }
        }
    }
    if topics == 0 {
        return Err(io::Error::other("empty produce response"));
    }
    Ok(code)
}

impl Sink for Kafka {
    fn send(&self, e: &Event) -> Result<(), String> {
        let mut st = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.produce(&mut st, e).map_err(|err| {
            // Leadership may have moved or a connection died: start over.
            *st = State::default();
            err.to_string()
        })
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use super::super::testing::event;
    use super::*;

    fn read_request(s: &mut impl Read) -> (i16, i16, i32, Vec<u8>) {
        let mut len = [0u8; 4];
        s.read_exact(&mut len).expect("len");
        let mut req = vec![0u8; i32::from_be_bytes(len) as usize];
        s.read_exact(&mut req).expect("req");
        let mut r = Rd(&req);
        let (api, ver, id) = (
            r.i16().expect("api"),
            r.i16().expect("ver"),
            r.i32().expect("id"),
        );
        r.string().expect("client");
        (api, ver, id, r.0.to_vec())
    }

    fn respond(s: &mut impl Write, id: i32, body: &[u8]) {
        let mut b = Buf::default();
        b.i32(id);
        b.0.extend_from_slice(body);
        let mut f = Buf::default();
        f.bytes(&b.0);
        s.write_all(&f.0).expect("respond");
    }

    #[test]
    fn record_batches_carry_a_valid_crc() {
        let b = record_batch(b"k", b"value", 1_700_000_000_000);
        let mut r = Rd(&b);
        assert_eq!(r.i64().expect("offset"), 0);
        let len = r.i32().expect("len") as usize;
        assert_eq!(len, b.len() - 12);
        r.i32().expect("epoch");
        assert_eq!(r.i8().expect("magic"), 2);
        let crc = r.i32().expect("crc").cast_unsigned();
        assert_eq!(crc, crc32c::crc32c(r.0));
    }

    #[test]
    fn produce_round_trip_and_error_codes() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = l.local_addr().expect("addr").port();
        let h = std::thread::spawn(move || {
            let mut seen = Vec::new();
            for conn in 0..2 {
                let (mut s, _) = l.accept().expect("accept");
                s.set_read_timeout(Some(std::time::Duration::from_secs(5)))
                    .expect("timeout");
                if conn == 0 {
                    let (api, _, id, _) = read_request(&mut s);
                    assert_eq!(api, API_METADATA);
                    let mut m = Buf::default();
                    m.i32(0)
                        .i32(1)
                        .i32(3)
                        .string("127.0.0.1")
                        .i32(i32::from(port))
                        .i16(-1);
                    m.i16(-1).i32(3).i32(1);
                    m.i16(0).string("events").i8(0).i32(2);
                    for p in 0..2 {
                        m.i16(0).i32(p).i32(3).i32(1).i32(3).i32(1).i32(3);
                    }
                    respond(&mut s, id, &m.0);
                } else {
                    for code in [0i16, 6] {
                        let (api, ver, id, body) = read_request(&mut s);
                        assert_eq!((api, ver), (API_PRODUCE, 3));
                        let mut r = Rd(&body);
                        assert_eq!(r.i16().expect("txn"), -1);
                        assert_eq!(r.i16().expect("acks"), -1);
                        r.i32().expect("timeout");
                        r.i32().expect("topics");
                        r.string().expect("topic");
                        r.i32().expect("parts");
                        let part = r.i32().expect("partition");
                        let batch = r.bytes().expect("batch");
                        seen.push((part, batch));
                        let mut p = Buf::default();
                        p.i32(1)
                            .string("events")
                            .i32(1)
                            .i32(part)
                            .i16(code)
                            .i64(0)
                            .i64(-1);
                        p.i32(0);
                        respond(&mut s, id, &p.0);
                    }
                }
            }
            seen
        });
        let k = make(&Fields::from(&[
            ("BROKERS", &format!("127.0.0.1:{port}")),
            ("TOPIC", "events"),
        ]))
        .expect("make")
        .expect("target");
        k.send(&event("s3:ObjectCreated:Put")).expect("produce");
        let err = k.send(&event("s3:ObjectCreated:Put")).expect_err("error 6");
        assert!(err.contains("error 6"), "{err}");
        let seen = h.join().expect("server");
        assert_eq!(seen[0].0, seen[1].0, "same key, same partition");
        let batch = &seen[0].1;
        assert!(String::from_utf8_lossy(batch).contains("\"EventName\":\"s3:ObjectCreated:Put\""));
    }

    /// Answers the SASL handshake and SCRAM rounds of one connection.
    fn scram_login(s: &mut (impl Read + Write), hash: scram::Hash, mech: &str) {
        let (api, _, id, body) = read_request(s);
        assert_eq!(api, API_SASL_HANDSHAKE);
        assert_eq!(Rd(&body).string().expect("mech").as_deref(), Some(mech));
        let mut b = Buf::default();
        b.i16(0).i32(1).string(mech);
        respond(s, id, &b.0);
        let (api, _, id, body) = read_request(s);
        assert_eq!(api, API_SASL_AUTHENTICATE);
        let first = String::from_utf8(Rd(&body).bytes().expect("first")).expect("utf8");
        assert!(first.starts_with("n,,n=fs,r="), "{first}");
        let (srv, server_first) = scram::Server::start(hash, "pw", &first);
        let mut b = Buf::default();
        b.i16(0).i16(-1).bytes(server_first.as_bytes());
        respond(s, id, &b.0);
        let (_, _, id, body) = read_request(s);
        let fin = String::from_utf8(Rd(&body).bytes().expect("final")).expect("utf8");
        let server_final = srv.finish(&fin).expect("client proof");
        let mut b = Buf::default();
        b.i16(0).i16(-1).bytes(server_final.as_bytes());
        respond(s, id, &b.0);
    }

    #[test]
    fn tls_and_scram_on_every_broker_connection() {
        let (ca, cfg) = super::super::tls::testing::server("kafka");
        let l = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = l.local_addr().expect("addr").port();
        let h = std::thread::spawn(move || {
            let mut topics = Vec::new();
            for conn in 0..2 {
                let (s, _) = l.accept().expect("accept");
                s.set_read_timeout(Some(std::time::Duration::from_secs(5)))
                    .expect("timeout");
                let mut s = super::super::tls::testing::accept(&cfg, s);
                scram_login(&mut s, scram::Hash::Sha512, "SCRAM-SHA-512");
                let (api, _, id, body) = read_request(&mut s);
                if conn == 0 {
                    assert_eq!(api, API_METADATA);
                    let mut m = Buf::default();
                    m.i32(0)
                        .i32(1)
                        .i32(1)
                        .string("127.0.0.1")
                        .i32(i32::from(port));
                    m.i16(-1).i16(-1).i32(1).i32(1);
                    m.i16(0).string("events").i8(0).i32(1);
                    m.i16(0).i32(0).i32(1).i32(1).i32(1).i32(1).i32(1);
                    respond(&mut s, id, &m.0);
                } else {
                    assert_eq!(api, API_PRODUCE);
                    let mut r = Rd(&body);
                    r.i16().expect("txn");
                    r.i16().expect("acks");
                    r.i32().expect("timeout");
                    r.i32().expect("topics");
                    topics.push(r.string().expect("topic"));
                    let mut p = Buf::default();
                    p.i32(1)
                        .string("events")
                        .i32(1)
                        .i32(0)
                        .i16(0)
                        .i64(0)
                        .i64(-1);
                    p.i32(0);
                    respond(&mut s, id, &p.0);
                }
            }
            topics
        });
        let k = make(&Fields::from(&[
            ("BROKERS", &format!("localhost:{port}")),
            ("TOPIC", "events"),
            ("TLS", "on"),
            ("CA_FILE", &ca),
            ("SASL_USERNAME", "fs"),
            ("SASL_PASSWORD", "pw"),
            ("SASL_MECHANISM", "sha512"),
        ]))
        .expect("make")
        .expect("target");
        k.send(&event("s3:ObjectCreated:Put")).expect("produce");
        assert_eq!(h.join().expect("server"), [Some("events".to_string())]);
    }

    #[test]
    fn unknown_sasl_mechanisms_are_refused() {
        let e = make(&Fields::from(&[
            ("BROKERS", "b:9092"),
            ("TOPIC", "t"),
            ("SASL_USERNAME", "u"),
            ("SASL_MECHANISM", "gssapi"),
        ]))
        .expect_err("gssapi");
        assert!(e.contains("gssapi"), "{e}");
    }

    #[test]
    fn varints_zigzag() {
        let mut b = Buf::default();
        b.varint(0).varint(-1).varint(1).varint(300);
        assert_eq!(b.0, [0x00, 0x01, 0x02, 0xd8, 0x04]);
    }
}
