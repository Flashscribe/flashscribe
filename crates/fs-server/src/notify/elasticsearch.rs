//! Elasticsearch targets (document API over HTTP or HTTPS).
//!
//! `namespace`: one document per object (id: the URL-encoded
//! `bucket/object`), deleted with the object. `access`: a new document per
//! event.

use std::sync::Arc;

use base64::Engine;

use super::{Event, Fields, Sink};

pub const FIELDS: &[&str] = &[
    "URL",
    "INDEX",
    "FORMAT",
    "USERNAME",
    "PASSWORD",
    "QUEUE_DIR",
    "CLIENT_CERT",
    "CLIENT_KEY",
    "CA",
];

#[derive(Debug)]
pub struct Elasticsearch {
    url: String,
    index: String,
    access: bool,
    auth: Option<String>,
    agent: ureq::Agent,
}

pub fn make(f: &Fields) -> Result<Option<Arc<dyn Sink>>, String> {
    let Some(url) = f.get("URL") else {
        return Ok(None);
    };
    let index = f.get("INDEX").ok_or("INDEX is required")?;
    let access = match f.or("FORMAT", "namespace") {
        "namespace" => false,
        "access" => true,
        other => return Err(format!("unknown format {other}")),
    };
    let auth = f.get("USERNAME").map(|u| {
        let raw = format!("{u}:{}", f.or("PASSWORD", ""));
        format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode(raw)
        )
    });
    Ok(Some(Arc::new(Elasticsearch {
        url: url.trim_end_matches('/').to_string(),
        index: index.to_string(),
        access,
        auth,
        agent: super::webhook::agent(f)?,
    })))
}

fn encode(s: &str) -> String {
    s.bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) {
                char::from(b).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect()
}

impl Sink for Elasticsearch {
    fn send(&self, e: &Event) -> Result<(), String> {
        let base = format!("{}/{}/_doc", self.url, encode(&self.index));
        let (method, url, body) = if self.access {
            let doc = serde_json::json!({"Records": [e.record], "EventTime": e.time()});
            ("POST", base, Some(doc.to_string()))
        } else if e.removes() {
            ("DELETE", format!("{base}/{}", encode(&e.key)), None)
        } else {
            (
                "PUT",
                format!("{base}/{}", encode(&e.key)),
                Some(e.records()),
            )
        };
        let mut req = self
            .agent
            .request(method, &url)
            .set("content-type", "application/json");
        if let Some(a) = &self.auth {
            req = req.set("authorization", a);
        }
        let r = match body {
            Some(b) => req.send_string(&b),
            None => req.call(),
        };
        match r {
            Ok(_) => Ok(()),
            // Deleting a document that was never indexed is fine.
            Err(ureq::Error::Status(404, _)) if method == "DELETE" => Ok(()),
            Err(e) => Err(e.to_string()),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};

    use super::super::read_line;
    use super::super::testing::{event, serve};
    use super::*;

    #[test]
    fn namespace_indexes_by_key() {
        let (addr, h) = serve(|mut s| {
            let request = read_line(&mut s).expect("request line");
            let mut len = 0;
            let mut auth = String::new();
            loop {
                let l = read_line(&mut s).expect("header");
                if l.is_empty() {
                    break;
                }
                let lower = l.to_ascii_lowercase();
                if let Some(v) = lower.strip_prefix("content-length: ") {
                    len = v.parse().expect("len");
                }
                if lower.starts_with("authorization: ") {
                    auth = l;
                }
            }
            let mut body = vec![0u8; len];
            s.read_exact(&mut body).expect("body");
            s.write_all(b"HTTP/1.1 201 Created\r\ncontent-length: 2\r\n\r\n{}")
                .expect("reply");
            (request, auth, String::from_utf8_lossy(&body).into_owned())
        });
        let f = Fields::from(&[
            ("URL", &format!("http://{addr}/")),
            ("INDEX", "events"),
            ("USERNAME", "elastic"),
            ("PASSWORD", "pw"),
        ]);
        let t = make(&f).expect("make").expect("target");
        t.send(&event("s3:ObjectCreated:Put")).expect("send");
        let (request, auth, body) = h.join().expect("server");
        assert_eq!(request, "PUT /events/_doc/bkt%2Fobj.txt HTTP/1.1");
        assert!(auth.ends_with("ZWxhc3RpYzpwdw=="), "{auth}");
        assert!(body.starts_with("{\"Records\":"));
    }
}
