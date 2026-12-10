//! `POST /bucket/key?select&select-type=2` (SelectObjectContent): runs an
//! S3 Select query over the object's plaintext (decrypted and
//! decompressed as for GET) and streams the event-stream response.

use std::io;

use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Response, StatusCode};

use fs_core_io::Disk;

use super::{Query, Resp, S3Body, S3Service, compress, version_param};
use crate::auth::AuthContext;
use crate::body::Raw;
use crate::error::S3Error;
use crate::select::{Runner, event, parse_request};

/// Largest request document accepted.
const MAX_REQUEST: usize = 256 * 1024;

impl<D> S3Service<D>
where
    D: Disk + Clone + 'static,
    D::File: std::fmt::Debug + 'static,
{
    pub(super) async fn select_object(
        &self,
        bucket: &str,
        key: &str,
        q: &Query,
        headers: &HeaderMap,
        body: Raw,
        auth: &AuthContext,
    ) -> Result<Resp, S3Error> {
        if q.get("select-type") != Some("2") {
            return Err(S3Error::invalid_argument("select-type must be 2"));
        }
        let raw = self.collect(body, headers, auth, MAX_REQUEST).await?;
        let xml = String::from_utf8(raw).map_err(|_| S3Error::malformed_xml())?;
        let mut req = parse_request(&xml)?;
        let vid = version_param(q)?;
        let reader = self
            .store
            .open_version(bucket, key, vid.as_deref())
            .await
            .map_err(|e| match e {
                fs_store::StoreError::NoSuchKey => S3Error::no_such_key(),
                e => e.into(),
            })?;
        let rec = reader.record.clone();
        let sse = self.read_key(&rec.sys, bucket, key, headers, "")?;
        let size = compress::logical_size(&rec);
        req.resolve_range(size);
        let (start, end) = Runner::read_range(&req, size);
        let mut runner = Runner::new(req, self.clock.wall_unix_nanos());
        let mut stream = compress::PlainStream::new(
            reader,
            sse.map(|(k, _)| k),
            start,
            end,
            self.cfg.read_chunk,
        )?;
        let (tx, rx) = tokio::sync::mpsc::channel(4);
        tokio::spawn(async move {
            let send = |b: Vec<u8>| {
                let tx = tx.clone();
                async move { b.is_empty() || tx.send(Ok(Bytes::from(b))).await.is_ok() }
            };
            loop {
                if runner.done() {
                    break;
                }
                match stream.next().await {
                    Ok(Some(c)) => match runner.feed(&c) {
                        Ok(ev) => {
                            if !send(ev).await {
                                return;
                            }
                        }
                        Err(e) => {
                            let _ = send(event::error(e.code, &e.message)).await;
                            return;
                        }
                    },
                    Ok(None) => break,
                    Err(e) => {
                        // Aborts the response rather than ending it cleanly.
                        let _ = tx.send(Err(io::Error::other(e.to_string()))).await;
                        return;
                    }
                }
            }
            let ev = match runner.finish() {
                Ok(ev) => ev,
                Err(e) => event::error(e.code, &e.message),
            };
            let _ = send(ev).await;
        });
        let mut r = Response::new(S3Body::Stream(rx));
        *r.status_mut() = StatusCode::OK;
        r.headers_mut().insert(
            "content-type",
            HeaderValue::from_static("application/octet-stream"),
        );
        Ok(r)
    }
}
