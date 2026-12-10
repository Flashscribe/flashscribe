//! Webhook targets: each event POSTed as JSON.

use std::sync::Arc;

use super::{Event, Fields, Sink, TIMEOUT};

pub const FIELDS: &[&str] = &["ENDPOINT", "AUTH_TOKEN", "CLIENT_CERT", "CLIENT_KEY", "CA"];

#[derive(Debug)]
pub struct Webhook {
    endpoint: String,
    token: Option<String>,
    agent: ureq::Agent,
}

pub fn make(f: &Fields) -> Result<Option<Arc<dyn Sink>>, String> {
    let Some(endpoint) = f.get("ENDPOINT") else {
        return Ok(None);
    };
    Ok(Some(Arc::new(Webhook {
        endpoint: endpoint.to_string(),
        token: f.get("AUTH_TOKEN").map(str::to_string),
        agent: agent(f)?,
    })))
}

/// An agent trusting the public roots, `certs/CAs/` and the target's `CA`
/// file (a Flashscribe extension), presenting `CLIENT_CERT`/`CLIENT_KEY`
/// if given (as MinIO's webhook targets do).
pub fn agent(f: &Fields) -> Result<ureq::Agent, String> {
    let tls = super::tls::Tls::new(&super::tls::TlsOpts {
        ca_file: f.get("CA").map(str::to_string),
        skip_verify: false,
        client_cert: f.get("CLIENT_CERT").map(str::to_string),
        client_key: f.get("CLIENT_KEY").map(str::to_string),
    })?;
    Ok(tls.agent(TIMEOUT))
}

impl Sink for Webhook {
    fn send(&self, e: &Event) -> Result<(), String> {
        let mut req = self
            .agent
            .post(&self.endpoint)
            .set("content-type", "application/json");
        if let Some(tok) = &self.token {
            let v = if tok.contains(' ') {
                tok.clone()
            } else {
                format!("Bearer {tok}")
            };
            req = req.set("authorization", &v);
        }
        req.send_string(&e.log())
            .map(|_| ())
            .map_err(|e| e.to_string())
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::io::{BufRead, BufReader, Read, Write};

    use super::*;

    fn fields(pairs: &[(&str, &str)]) -> Fields {
        Fields(
            pairs
                .iter()
                .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
                .collect::<BTreeMap<_, _>>(),
        )
    }

    /// One HTTPS request answered 200; returns its body.
    fn https_once(tag: &str) -> (String, String, std::thread::JoinHandle<Option<String>>) {
        let (ca, cfg) = super::super::tls::testing::server(tag);
        let (addr, h) = super::super::testing::serve(move |s| {
            let mut t = super::super::tls::testing::accept(&cfg, s);
            let mut r = BufReader::new(&mut t);
            let mut len = 0usize;
            loop {
                let mut line = String::new();
                if r.read_line(&mut line).ok()? == 0 {
                    return None;
                }
                if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                    len = v.trim().parse().ok()?;
                }
                if line == "\r\n" {
                    break;
                }
            }
            let mut body = vec![0; len];
            r.read_exact(&mut body).ok()?;
            drop(r);
            t.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n")
                .ok()?;
            t.flush().ok()?;
            Some(String::from_utf8_lossy(&body).into_owned())
        });
        (ca, addr.replace("127.0.0.1", "localhost"), h)
    }

    #[test]
    fn https_with_a_custom_ca() {
        // Without the CA: refused (only the public roots are trusted).
        let (_, addr, h) = https_once("webhook-no-ca");
        let w = make(&fields(&[("ENDPOINT", &format!("https://{addr}/hook"))]))
            .expect("make")
            .expect("target");
        assert!(w.send(&super::super::testing::event("a")).is_err());
        let _ = h.join();
        // With the target's CA file.
        let (ca, addr, h) = https_once("webhook-ca");
        let w = make(&fields(&[
            ("ENDPOINT", &format!("https://{addr}/hook")),
            ("CA", &ca),
        ]))
        .expect("make")
        .expect("target");
        w.send(&super::super::testing::event("b"))
            .expect("delivered");
        let body = h.join().expect("server").expect("request");
        assert!(body.contains("\"b\"") || body.contains("b"), "{body}");
    }
}
