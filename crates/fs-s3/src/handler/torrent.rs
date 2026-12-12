//! `GET /bucket/key?torrent` (GetObjectTorrent): a BitTorrent metainfo file
//! for the object, as AWS serves it: SHA-1 hashes of 256 KiB pieces, the
//! key's last segment as the name. There is no tracker to announce to; a
//! client finds peers through DHT, or seeds from the object itself.
//!
//! The object is read through the ordinary GET path, so permissions,
//! versions, conditional and SSE-C headers apply unchanged.

use bytes::Bytes;
use fs_core_io::Disk;
use http::HeaderMap;
use http_body_util::BodyExt;
use sha1::{Digest, Sha1};

use super::{Query, Resp, S3Body, S3Service};
use crate::error::S3Error;

/// AWS's piece length.
const PIECE: usize = 256 * 1024;

/// Appends a bencoded byte string.
fn bstr(out: &mut Vec<u8>, s: &[u8]) {
    out.extend_from_slice(s.len().to_string().as_bytes());
    out.push(b':');
    out.extend_from_slice(s);
}

/// The metainfo for an object of `length` bytes named `name` whose pieces
/// hash to `pieces` (20 bytes each). Keys in sorted order, as bencoding
/// requires.
pub fn metainfo(name: &str, length: u64, pieces: &[u8]) -> Vec<u8> {
    let mut out = b"d".to_vec();
    bstr(&mut out, b"created by");
    bstr(
        &mut out,
        concat!("Flashscribe ", env!("CARGO_PKG_VERSION")).as_bytes(),
    );
    bstr(&mut out, b"info");
    out.push(b'd');
    bstr(&mut out, b"length");
    out.extend_from_slice(format!("i{length}e").as_bytes());
    bstr(&mut out, b"name");
    bstr(&mut out, name.as_bytes());
    bstr(&mut out, b"piece length");
    out.extend_from_slice(format!("i{PIECE}e").as_bytes());
    bstr(&mut out, b"pieces");
    bstr(&mut out, pieces);
    out.extend_from_slice(b"ee");
    out
}

impl<D> S3Service<D>
where
    D: Disk + Clone + 'static,
    D::File: std::fmt::Debug + 'static,
{
    pub(super) async fn get_object_torrent(
        &self,
        bucket: &str,
        key: &str,
        q: &Query,
        headers: &HeaderMap,
    ) -> Result<Resp, S3Error> {
        if headers.contains_key("range") {
            return Err(S3Error::invalid_request(
                "A torrent covers the whole object; Range is not allowed",
            ));
        }
        let resp = self.get_object(bucket, key, q, headers, false).await?;
        if !resp.status().is_success() {
            // 304 or 412 from a conditional header: passed on as they are.
            return Ok(resp);
        }
        let mut body = resp.into_body();
        let (mut hashes, mut piece, mut length) = (Vec::new(), Vec::with_capacity(PIECE), 0u64);
        while let Some(frame) = body.frame().await {
            let frame = frame.map_err(|_| S3Error::internal())?;
            let Ok(mut data) = frame.into_data() else {
                continue;
            };
            length += data.len() as u64;
            while !data.is_empty() {
                let take = (PIECE - piece.len()).min(data.len());
                piece.extend_from_slice(&data.split_to(take));
                if piece.len() == PIECE {
                    hashes.extend_from_slice(&Sha1::digest(&piece));
                    piece.clear();
                }
            }
        }
        if !piece.is_empty() {
            hashes.extend_from_slice(&Sha1::digest(&piece));
        }
        let name = key.rsplit('/').find(|s| !s.is_empty()).unwrap_or(key);
        let doc = metainfo(name, length, &hashes);
        let mut r = Resp::new(S3Body::Full(Some(Bytes::from(doc))));
        let h = r.headers_mut();
        h.insert(
            "content-type",
            http::HeaderValue::from_static("application/x-bittorrent"),
        );
        if let Ok(v) = http::HeaderValue::from_str(&format!(
            "attachment; filename=\"{}.torrent\"",
            name.replace(['"', '\\'], "_")
        )) {
            h.insert("content-disposition", v);
        }
        Ok(r)
    }
}

#[cfg(test)]
mod tests {
    use super::metainfo;

    #[test]
    fn metainfo_is_bencoded_with_sorted_keys() {
        let doc = metainfo("a.bin", 5, &[7u8; 20]);
        let mut want = b"d10:created by".to_vec();
        let by = concat!("Flashscribe ", env!("CARGO_PKG_VERSION"));
        want.extend_from_slice(format!("{}:{by}", by.len()).as_bytes());
        want.extend_from_slice(
            b"4:infod6:lengthi5e4:name5:a.bin12:piece lengthi262144e6:pieces20:",
        );
        want.extend_from_slice(&[7u8; 20]);
        want.extend_from_slice(b"ee");
        assert_eq!(doc, want);
    }
}
