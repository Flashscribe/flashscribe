//! The binary event-stream framing of SelectObjectContent responses.
//!
//! Each message: total length (u32 BE), headers length (u32 BE), CRC-32 of
//! those 8 bytes, headers, payload, CRC-32 of everything before it. A
//! header is a 1-byte name length, the name, value type 7 (string), a
//! 2-byte value length and the value.

fn message(headers: &[(&str, &str)], payload: &[u8]) -> Vec<u8> {
    let mut h = Vec::new();
    for (k, v) in headers {
        h.push(u8::try_from(k.len()).unwrap_or(u8::MAX));
        h.extend_from_slice(k.as_bytes());
        h.push(7);
        h.extend_from_slice(&u16::try_from(v.len()).unwrap_or(u16::MAX).to_be_bytes());
        h.extend_from_slice(v.as_bytes());
    }
    let total = 12 + h.len() + payload.len() + 4;
    let mut m = Vec::with_capacity(total);
    m.extend_from_slice(&u32::try_from(total).unwrap_or(u32::MAX).to_be_bytes());
    m.extend_from_slice(&u32::try_from(h.len()).unwrap_or(u32::MAX).to_be_bytes());
    let pre = crc32fast::hash(&m);
    m.extend_from_slice(&pre.to_be_bytes());
    m.extend_from_slice(&h);
    m.extend_from_slice(payload);
    let crc = crc32fast::hash(&m);
    m.extend_from_slice(&crc.to_be_bytes());
    m
}

/// A `Records` event.
pub fn records(payload: &[u8]) -> Vec<u8> {
    message(
        &[
            (":event-type", "Records"),
            (":content-type", "application/octet-stream"),
            (":message-type", "event"),
        ],
        payload,
    )
}

fn details(tag: &str, scanned: u64, processed: u64, returned: u64) -> Vec<u8> {
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><{tag} xmlns=\"\"><BytesScanned>{scanned}</BytesScanned><BytesProcessed>{processed}</BytesProcessed><BytesReturned>{returned}</BytesReturned></{tag}>"
    )
    .into_bytes()
}

/// A `Stats` event.
pub fn stats(scanned: u64, processed: u64, returned: u64) -> Vec<u8> {
    message(
        &[
            (":event-type", "Stats"),
            (":content-type", "text/xml"),
            (":message-type", "event"),
        ],
        &details("Stats", scanned, processed, returned),
    )
}

/// A `Progress` event.
pub fn progress(scanned: u64, processed: u64, returned: u64) -> Vec<u8> {
    message(
        &[
            (":event-type", "Progress"),
            (":content-type", "text/xml"),
            (":message-type", "event"),
        ],
        &details("Progress", scanned, processed, returned),
    )
}

/// A `Cont` (keep-alive) event.
pub fn cont() -> Vec<u8> {
    message(&[(":event-type", "Cont"), (":message-type", "event")], &[])
}

/// The `End` event.
pub fn end() -> Vec<u8> {
    message(&[(":event-type", "End"), (":message-type", "event")], &[])
}

/// An error message (ends the stream).
pub fn error(code: &str, msg: &str) -> Vec<u8> {
    message(
        &[
            (":error-code", code),
            (":error-message", msg),
            (":message-type", "error"),
        ],
        &[],
    )
}

/// A decoded message (tests and clients).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decoded {
    pub headers: Vec<(String, String)>,
    pub payload: Vec<u8>,
}

impl Decoded {
    pub fn header(&self, k: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n == k)
            .map(|(_, v)| v.as_str())
    }
}

/// Decodes a stream of messages, checking both CRCs.
pub fn decode(mut b: &[u8]) -> Result<Vec<Decoded>, String> {
    let mut out = Vec::new();
    let be32 = |x: &[u8]| u32::from_be_bytes([x[0], x[1], x[2], x[3]]);
    while !b.is_empty() {
        if b.len() < 16 {
            return Err("truncated prelude".into());
        }
        let total = be32(&b[0..4]) as usize;
        let hlen = be32(&b[4..8]) as usize;
        if total > b.len() || total < 16 + hlen {
            return Err("bad lengths".into());
        }
        if crc32fast::hash(&b[0..8]) != be32(&b[8..12]) {
            return Err("bad prelude CRC".into());
        }
        if crc32fast::hash(&b[..total - 4]) != be32(&b[total - 4..total]) {
            return Err("bad message CRC".into());
        }
        let mut h = &b[12..12 + hlen];
        let mut headers = Vec::new();
        while !h.is_empty() {
            let n = h[0] as usize;
            let name = String::from_utf8_lossy(&h[1..1 + n]).into_owned();
            if h[1 + n] != 7 {
                return Err("unsupported header type".into());
            }
            let vl = u16::from_be_bytes([h[2 + n], h[3 + n]]) as usize;
            let value = String::from_utf8_lossy(&h[4 + n..4 + n + vl]).into_owned();
            headers.push((name, value));
            h = &h[4 + n + vl..];
        }
        out.push(Decoded {
            headers,
            payload: b[12 + hlen..total - 4].to_vec(),
        });
        b = &b[total..];
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frames_round_trip() {
        let mut s = records(b"a,b\n");
        s.extend(stats(10, 10, 4));
        s.extend(cont());
        s.extend(end());
        let d = decode(&s).expect("decode");
        assert_eq!(d.len(), 4);
        assert_eq!(d[0].header(":event-type"), Some("Records"));
        assert_eq!(d[0].payload, b"a,b\n");
        assert!(
            String::from_utf8_lossy(&d[1].payload).contains("<BytesReturned>4</BytesReturned>")
        );
        assert_eq!(d[3].header(":event-type"), Some("End"));
        // A known vector: an End message is always the same 56 bytes.
        assert_eq!(end().len(), 56);
        let mut bad = records(b"x");
        let n = bad.len();
        bad[n - 6] ^= 1;
        assert!(decode(&bad).is_err());
    }
}
