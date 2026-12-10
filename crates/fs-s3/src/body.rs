//! Decoding S3 request bodies into a [`BodySource`].
//!
//! Handles plain bodies (optionally SHA-256 verified), `aws-chunked` bodies
//! with signed chunks, signed trailers or unsigned trailers, and verifies
//! flexible checksums supplied in a header or a trailer. Every failure is an
//! [`S3Error`] wrapped in `io::Error`, surfaced to the store before it
//! commits, so a body that fails verification never becomes an object.

use std::io;

use bytes::{Buf, Bytes, BytesMut};
use http::HeaderMap;
use http_body_util::BodyExt;
use hyper::body::Incoming;
use sha2::{Digest, Sha256};

use fs_store::BodySource;

use crate::auth::{ChunkSigner, Payload};
use crate::checksum::Checksum;
use crate::encode::hex;
use crate::error::S3Error;

/// Largest single PUT.
pub const MAX_OBJECT_SIZE: u64 = 5 * 1024 * 1024 * 1024;
const MAX_CHUNK: usize = 64 * 1024 * 1024;
const MAX_LINE: usize = 8 * 1024;

fn fail(e: S3Error) -> io::Error {
    io::Error::other(e)
}

/// The raw byte source: a hyper body or an in-memory buffer (tests).
#[derive(Debug)]
pub enum Raw {
    /// A live request body.
    Hyper(Incoming),
    /// Fixed bytes.
    Bytes(Option<Bytes>),
    /// Chunks from another task (content fetched by the server itself).
    Channel(tokio::sync::mpsc::Receiver<io::Result<Bytes>>),
}

impl Raw {
    /// Reads the whole body (at most `limit` bytes).
    pub(crate) async fn read_all(mut self, limit: usize) -> io::Result<Vec<u8>> {
        let mut out = Vec::new();
        while let Some(c) = self.next().await? {
            out.extend_from_slice(&c);
            if out.len() > limit {
                return Err(io::Error::other("the request body is too large"));
            }
        }
        Ok(out)
    }

    async fn next(&mut self) -> io::Result<Option<Bytes>> {
        match self {
            Self::Bytes(b) => Ok(b.take()),
            Self::Channel(rx) => rx.recv().await.transpose(),
            Self::Hyper(inc) => loop {
                match inc.frame().await {
                    None => return Ok(None),
                    Some(Err(e)) => return Err(io::Error::other(e)),
                    Some(Ok(frame)) => {
                        if let Ok(data) = frame.into_data()
                            && !data.is_empty()
                        {
                            return Ok(Some(data));
                        }
                    }
                }
            },
        }
    }
}

#[derive(Debug)]
enum Mode {
    Plain,
    Chunked {
        signer: Option<ChunkSigner>,
        trailer: bool,
        done: bool,
    },
}

/// A decoded, verified request body.
#[derive(Debug)]
pub struct RequestBody {
    raw: Raw,
    buf: BytesMut,
    eof: bool,
    mode: Mode,
    sha256: Option<(Sha256, String)>,
    checksum: Option<(Checksum, Option<String>)>,
    expected_len: Option<u64>,
    seen: u64,
    finished: bool,
    /// Checksum value computed over the content (base64), once finished.
    pub computed_checksum: Option<(String, String)>,
}

fn header<'a>(h: &'a HeaderMap, name: &str) -> Option<&'a str> {
    h.get(name).and_then(|v| v.to_str().ok())
}

impl RequestBody {
    /// Prepares to decode `raw` according to the request's headers and auth mode.
    pub fn new(
        raw: Raw,
        headers: &HeaderMap,
        payload: &Payload,
        signer: &ChunkSigner,
    ) -> Result<Self, S3Error> {
        let content_length = header(headers, "content-length").and_then(|v| v.parse::<u64>().ok());
        let decoded =
            header(headers, "x-amz-decoded-content-length").and_then(|v| v.parse::<u64>().ok());
        let (mode, expected_len, sha256) = match payload {
            Payload::Unsigned => (Mode::Plain, content_length, None),
            Payload::Sha256(h) => (
                Mode::Plain,
                content_length,
                Some((Sha256::new(), h.clone())),
            ),
            Payload::StreamingSigned { trailer } => (
                Mode::Chunked {
                    signer: Some(signer.clone()),
                    trailer: *trailer,
                    done: false,
                },
                decoded,
                None,
            ),
            Payload::StreamingUnsignedTrailer => (
                Mode::Chunked {
                    signer: None,
                    trailer: true,
                    done: false,
                },
                decoded,
                None,
            ),
        };
        if matches!(mode, Mode::Chunked { .. }) && decoded.is_none() {
            return Err(S3Error::missing_content_length()
                .with_message("x-amz-decoded-content-length is required"));
        }
        if expected_len.is_some_and(|l| l > MAX_OBJECT_SIZE) {
            return Err(S3Error::entity_too_large());
        }

        // Flexible checksum: the value comes in a header, or later in a trailer.
        let mut checksum = None;
        for (name, value) in headers {
            if let Some(algo) = name.as_str().strip_prefix("x-amz-checksum-") {
                if algo == "type" || algo == "algorithm" {
                    continue;
                }
                let c = Checksum::new(algo).ok_or_else(|| {
                    S3Error::invalid_request(format!("Unsupported checksum {algo}"))
                })?;
                checksum = Some((c, Some(value.to_str().unwrap_or_default().to_string())));
            }
        }
        if checksum.is_none()
            && let Some(t) = header(headers, "x-amz-trailer")
            && let Some(algo) = t.trim().strip_prefix("x-amz-checksum-")
        {
            let c = Checksum::new(algo)
                .ok_or_else(|| S3Error::invalid_request(format!("Unsupported checksum {algo}")))?;
            checksum = Some((c, None));
        }
        Ok(Self {
            raw,
            buf: BytesMut::new(),
            eof: false,
            mode,
            sha256,
            checksum,
            expected_len,
            seen: 0,
            finished: false,
            computed_checksum: None,
        })
    }

    /// Reads more raw bytes into the buffer; returns false at EOF.
    async fn fill(&mut self) -> io::Result<bool> {
        if self.eof {
            return Ok(false);
        }
        match self.raw.next().await? {
            Some(b) => {
                self.buf.extend_from_slice(&b);
                Ok(true)
            }
            None => {
                self.eof = true;
                Ok(false)
            }
        }
    }

    async fn read_line(&mut self) -> io::Result<String> {
        loop {
            if let Some(i) = self.buf.windows(2).position(|w| w == b"\r\n") {
                let line = self.buf.split_to(i);
                self.buf.advance(2);
                return String::from_utf8(line.to_vec()).map_err(|_| {
                    fail(S3Error::incomplete_body().with_message("Invalid aws-chunked framing"))
                });
            }
            if self.buf.len() > MAX_LINE {
                return Err(fail(
                    S3Error::incomplete_body().with_message("aws-chunked line too long"),
                ));
            }
            if !self.fill().await? {
                return Err(fail(S3Error::incomplete_body()));
            }
        }
    }

    async fn read_exact(&mut self, n: usize) -> io::Result<Bytes> {
        while self.buf.len() < n {
            if !self.fill().await? {
                return Err(fail(S3Error::incomplete_body()));
            }
        }
        Ok(self.buf.split_to(n).freeze())
    }

    fn account(&mut self, data: &[u8]) -> io::Result<()> {
        self.seen += data.len() as u64;
        if self.seen > MAX_OBJECT_SIZE {
            return Err(fail(S3Error::entity_too_large()));
        }
        if self.expected_len.is_some_and(|l| self.seen > l) {
            return Err(fail(
                S3Error::incomplete_body().with_message("More data than declared"),
            ));
        }
        if let Some((h, _)) = &mut self.sha256 {
            h.update(data);
        }
        if let Some((c, _)) = &mut self.checksum {
            c.update(data);
        }
        Ok(())
    }

    /// Final verification once the content is complete.
    fn finish(&mut self, trailer_checksum: Option<(String, String)>) -> io::Result<()> {
        self.finished = true;
        if self.expected_len.is_some_and(|l| self.seen != l) {
            return Err(fail(S3Error::incomplete_body()));
        }
        if let Some((h, expected)) = self.sha256.take()
            && hex(&h.finalize()) != expected
        {
            return Err(fail(S3Error::sha256_mismatch()));
        }
        if let Some((c, header_value)) = self.checksum.take() {
            let name = c.name();
            let expected = header_value.or_else(|| {
                trailer_checksum
                    .filter(|(n, _)| n == &format!("x-amz-checksum-{name}"))
                    .map(|(_, v)| v)
            });
            let computed = c.finish_base64();
            match expected {
                Some(e) if e.trim() == computed => {}
                Some(_) => {
                    return Err(fail(S3Error::checksum_mismatch(&name.to_ascii_uppercase())));
                }
                None => {
                    return Err(fail(S3Error::invalid_request(format!(
                        "Missing x-amz-checksum-{name} trailer"
                    ))));
                }
            }
            self.computed_checksum = Some((format!("x-amz-checksum-{name}"), computed));
        }
        Ok(())
    }

    async fn next_plain(&mut self) -> io::Result<Option<Vec<u8>>> {
        if !self.buf.is_empty() {
            let data = self.buf.split().to_vec();
            self.account(&data)?;
            return Ok(Some(data));
        }
        match self.raw.next().await? {
            Some(b) => {
                self.account(&b)?;
                Ok(Some(b.to_vec()))
            }
            None => {
                self.finish(None)?;
                Ok(None)
            }
        }
    }

    async fn next_chunked(&mut self) -> io::Result<Option<Vec<u8>>> {
        {
            let header = self.read_line().await?;
            let (size_hex, ext) = header.split_once(';').unwrap_or((header.as_str(), ""));
            let size = usize::from_str_radix(size_hex.trim(), 16).map_err(|_| {
                fail(S3Error::incomplete_body().with_message("Invalid aws-chunked chunk size"))
            })?;
            if size > MAX_CHUNK {
                return Err(fail(S3Error::invalid_request(
                    "aws-chunked chunk too large",
                )));
            }
            let signature = ext
                .trim()
                .strip_prefix("chunk-signature=")
                .map(str::to_string);
            let data = self.read_exact(size).await?;
            let signed = matches!(
                &self.mode,
                Mode::Chunked {
                    signer: Some(_),
                    ..
                }
            );
            if signed {
                let sig = signature.ok_or_else(|| {
                    fail(S3Error::signature_mismatch().with_message("Missing chunk signature"))
                })?;
                if let Mode::Chunked {
                    signer: Some(s), ..
                } = &mut self.mode
                {
                    s.verify_chunk(&data, &sig).map_err(fail)?;
                }
            }
            if size > 0 {
                let crlf = self.read_exact(2).await?;
                if &crlf[..] != b"\r\n" {
                    return Err(fail(
                        S3Error::incomplete_body().with_message("Invalid aws-chunked framing"),
                    ));
                }
                self.account(&data)?;
                return Ok(Some(data.to_vec()));
            }

            // Final chunk: optional trailers, then an empty line.
            let mut trailers: Vec<(String, String)> = Vec::new();
            let mut trailer_sig = None;
            loop {
                let line = match self.read_line().await {
                    Ok(l) => l,
                    // Tolerate clients that end the body without the final empty line.
                    Err(_) if self.eof && self.buf.is_empty() => String::new(),
                    Err(e) => return Err(e),
                };
                if line.is_empty() {
                    break;
                }
                let (k, v) = line.split_once(':').ok_or_else(|| {
                    fail(S3Error::incomplete_body().with_message("Malformed trailer"))
                })?;
                let (k, v) = (k.trim().to_ascii_lowercase(), v.trim().to_string());
                if k == "x-amz-trailer-signature" {
                    trailer_sig = Some(v);
                } else {
                    trailers.push((k, v));
                }
            }
            if let Mode::Chunked {
                signer: Some(s),
                trailer: true,
                ..
            } = &mut self.mode
            {
                let canonical: String =
                    trailers.iter().map(|(k, v)| format!("{k}:{v}\n")).collect();
                let sig = trailer_sig.ok_or_else(|| {
                    fail(S3Error::signature_mismatch().with_message("Missing trailer signature"))
                })?;
                s.verify_trailer(&canonical, &sig).map_err(fail)?;
            }
            if let Mode::Chunked { done, .. } = &mut self.mode {
                *done = true;
            }
            let checksum = trailers
                .into_iter()
                .find(|(k, _)| k.starts_with("x-amz-checksum-"));
            self.finish(checksum)?;
            Ok(None)
        }
    }
}

impl BodySource for RequestBody {
    fn trailing_headers(&self) -> Vec<(String, String)> {
        self.computed_checksum.iter().cloned().collect()
    }

    async fn next_chunk(&mut self) -> io::Result<Option<Vec<u8>>> {
        if self.finished {
            return Ok(None);
        }
        match self.mode {
            Mode::Plain => self.next_plain().await,
            Mode::Chunked { .. } => self.next_chunked().await,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::{Credentials, SignedRequest, authenticate};
    use crate::time::parse_amz_date;
    use fs_core_io::block_on;
    use http::HeaderValue;

    fn drain(mut b: RequestBody) -> Result<Vec<u8>, S3Error> {
        block_on(async {
            let mut out = Vec::new();
            loop {
                match b.next_chunk().await {
                    Ok(Some(c)) => out.extend(c),
                    Ok(None) => return Ok(out),
                    Err(e) => {
                        return Err(e
                            .get_ref()
                            .and_then(|i| i.downcast_ref::<S3Error>())
                            .cloned()
                            .expect("s3 error"));
                    }
                }
            }
        })
    }

    fn unsigned_signer() -> ChunkSigner {
        // Any signer works for unsigned modes; build one from the doc example.
        let mut creds = Credentials::default();
        creds.insert(
            "AKIAIOSFODNN7EXAMPLE",
            "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        );
        let mut h = HeaderMap::new();
        h.insert(
            "host",
            HeaderValue::from_static("examplebucket.s3.amazonaws.com"),
        );
        let q = "X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=AKIAIOSFODNN7EXAMPLE%2F20130524%2Fus-east-1%2Fs3%2Faws4_request&X-Amz-Date=20130524T000000Z&X-Amz-Expires=86400&X-Amz-SignedHeaders=host&X-Amz-Signature=aeeed9bbccd4d02ee5c0109b86d86835f995330da4c265957d157751f604d404";
        let req = SignedRequest {
            method: "GET",
            path: "/test.txt",
            raw_query: Some(q),
            headers: &h,
            raw_path: "/test.txt",
            host_bucket: None,
        };
        authenticate(&req, &creds, parse_amz_date("20130524T000000Z").expect("d"))
            .expect("auth")
            .signer
    }

    #[test]
    fn plain_with_sha256() {
        let mut h = HeaderMap::new();
        h.insert("content-length", HeaderValue::from_static("5"));
        let good = Payload::Sha256(hex(&Sha256::digest(b"hello")));
        let b = RequestBody::new(
            Raw::Bytes(Some(Bytes::from_static(b"hello"))),
            &h,
            &good,
            &unsigned_signer(),
        )
        .expect("new");
        assert_eq!(drain(b).expect("ok"), b"hello");
        let bad = Payload::Sha256(hex(&Sha256::digest(b"other")));
        let b = RequestBody::new(
            Raw::Bytes(Some(Bytes::from_static(b"hello"))),
            &h,
            &bad,
            &unsigned_signer(),
        )
        .expect("new");
        assert_eq!(
            drain(b).err().map(|e| e.code),
            Some("XAmzContentSHA256Mismatch")
        );
    }

    #[test]
    fn unsigned_trailer_with_crc32() {
        let mut c = Checksum::new("crc32").expect("c");
        c.update(b"hello world");
        let crc = c.finish_base64();
        let wire = format!("6\r\nhello \r\n5\r\nworld\r\n0\r\nx-amz-checksum-crc32:{crc}\r\n\r\n");
        let mut h = HeaderMap::new();
        h.insert(
            "x-amz-decoded-content-length",
            HeaderValue::from_static("11"),
        );
        h.insert(
            "x-amz-trailer",
            HeaderValue::from_static("x-amz-checksum-crc32"),
        );
        let mk = |w: String| {
            RequestBody::new(
                Raw::Bytes(Some(Bytes::from(w))),
                &h,
                &Payload::StreamingUnsignedTrailer,
                &unsigned_signer(),
            )
            .expect("new")
        };
        assert_eq!(drain(mk(wire.clone())).expect("ok"), b"hello world");
        let corrupted = wire.replace("world", "wOrld");
        assert_eq!(
            drain(mk(corrupted)).err().map(|e| e.code),
            Some("BadDigest")
        );
        let truncated = wire[..10].to_string();
        assert_eq!(
            drain(mk(truncated)).err().map(|e| e.code),
            Some("IncompleteBody")
        );
    }

    #[test]
    fn checksum_header_mismatch() {
        let mut h = HeaderMap::new();
        h.insert("content-length", HeaderValue::from_static("5"));
        h.insert(
            "x-amz-checksum-crc32c",
            HeaderValue::from_static("AAAAAA=="),
        );
        let b = RequestBody::new(
            Raw::Bytes(Some(Bytes::from_static(b"hello"))),
            &h,
            &Payload::Unsigned,
            &unsigned_signer(),
        )
        .expect("new");
        assert_eq!(drain(b).err().map(|e| e.code), Some("BadDigest"));
    }
}
