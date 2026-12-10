//! TLS for broker and database connections (rustls).
//!
//! A [`Stream`] is a plain TCP connection or a TLS session over one; every
//! target reads and writes through it. TLS starts either at connect time
//! ([`open`]) or in the middle of a protocol's handshake ([`Stream::upgrade`],
//! for PostgreSQL's SSLRequest, MySQL's SSL request, NATS and NSQ).
//!
//! Trust: the Mozilla roots (webpki-roots) plus an optional CA file;
//! verification can be turned off per target (`TLS_SKIP_VERIFY`), which
//! still checks the handshake signatures but not who signed the
//! certificate. A client certificate and key may be presented.

use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::sync::Arc;

use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use tokio_rustls::rustls::client::danger::{
    HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier,
};
use tokio_rustls::rustls::crypto::{
    CryptoProvider, verify_tls12_signature, verify_tls13_signature,
};
use tokio_rustls::rustls::{
    self, ClientConfig, ClientConnection, DigitallySignedStruct, RootCertStore, SignatureScheme,
    StreamOwned,
};

/// How to verify the server and what to present.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TlsOpts {
    /// Extra CA certificates (PEM) to trust.
    pub ca_file: Option<String>,
    /// Accept any server certificate (encryption without authentication).
    pub skip_verify: bool,
    /// Client certificate chain (PEM).
    pub client_cert: Option<String>,
    /// Client private key (PEM).
    pub client_key: Option<String>,
}

/// A ready client TLS configuration.
/// CA certificates every target trusts besides the public roots: the PEM
/// files in the server's certificates directory under `CAs/` (MinIO's
/// convention), set once at startup.
static EXTRA_CAS: std::sync::OnceLock<Vec<CertificateDer<'static>>> = std::sync::OnceLock::new();

/// Trusts the CA certificates in `<certs>/CAs/` (`*.crt`, `*.pem`) for
/// outgoing connections to event targets. Unreadable files are reported.
pub fn trust_certs_dir(certs: &std::path::Path) {
    let mut out = Vec::new();
    if let Ok(entries) = std::fs::read_dir(certs.join("CAs")) {
        let mut paths: Vec<std::path::PathBuf> = entries.flatten().map(|e| e.path()).collect();
        paths.sort();
        for p in paths {
            if !p.extension().is_some_and(|x| x == "crt" || x == "pem") {
                continue;
            }
            match CertificateDer::pem_file_iter(&p) {
                Ok(it) => {
                    for c in it {
                        match c {
                            Ok(c) => out.push(c),
                            Err(e) => eprintln!("notify: {}: {e}", p.display()),
                        }
                    }
                }
                Err(e) => eprintln!("notify: {}: {e}", p.display()),
            }
        }
    }
    let _ = EXTRA_CAS.set(out);
}

#[derive(Clone)]
pub struct Tls {
    config: Arc<ClientConfig>,
    /// Server name to verify instead of the connection's host.
    pub server_name: Option<String>,
}

impl std::fmt::Debug for Tls {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Tls")
            .field("server_name", &self.server_name)
            .finish_non_exhaustive()
    }
}

fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// Accepts any certificate; still verifies handshake signatures.
#[derive(Debug)]
struct NoVerify(Arc<CryptoProvider>);

impl ServerCertVerifier for NoVerify {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

impl Tls {
    /// Builds a configuration (files are read now, so mistakes show at
    /// startup).
    pub fn new(o: &TlsOpts) -> Result<Self, String> {
        let p = provider();
        let builder = ClientConfig::builder_with_provider(p.clone())
            .with_safe_default_protocol_versions()
            .map_err(|e| e.to_string())?;
        let builder = if o.skip_verify {
            builder
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(NoVerify(p)))
        } else {
            let mut roots = RootCertStore::empty();
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            for c in EXTRA_CAS.get().into_iter().flatten() {
                roots
                    .add(c.clone())
                    .map_err(|e| format!("a certificate in CAs/: {e}"))?;
            }
            if let Some(ca) = &o.ca_file {
                for c in CertificateDer::pem_file_iter(ca).map_err(|e| format!("{ca}: {e}"))? {
                    roots
                        .add(c.map_err(|e| format!("{ca}: {e}"))?)
                        .map_err(|e| format!("{ca}: {e}"))?;
                }
            }
            builder.with_root_certificates(roots)
        };
        let config = match (&o.client_cert, &o.client_key) {
            (Some(c), Some(k)) => {
                let chain: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(c)
                    .map_err(|e| format!("{c}: {e}"))?
                    .collect::<Result<_, _>>()
                    .map_err(|e| format!("{c}: {e}"))?;
                let key = PrivateKeyDer::from_pem_file(k).map_err(|e| format!("{k}: {e}"))?;
                builder
                    .with_client_auth_cert(chain, key)
                    .map_err(|e| format!("client certificate: {e}"))?
            }
            (None, None) => builder.with_no_client_auth(),
            _ => return Err("a client certificate needs both the certificate and the key".into()),
        };
        Ok(Self {
            config: Arc::new(config),
            server_name: None,
        })
    }

    /// An HTTP agent for an HTTPS target with this configuration.
    pub fn agent(&self, timeout: std::time::Duration) -> ureq::Agent {
        ureq::AgentBuilder::new()
            .timeout(timeout)
            .tls_config(self.config.clone())
            .build()
    }

    /// A configuration from a target's usual fields, if TLS is wanted:
    /// `on` names the switch (e.g. `TLS`), the rest are field names for the
    /// CA file, skip-verify flag, client certificate and key.
    pub fn from_fields(
        f: &super::Fields,
        wanted: bool,
        names: [&str; 4],
    ) -> Result<Option<Self>, String> {
        let [ca, skip, cert, key] = names;
        let on = |n: &str| {
            f.get(n).is_some_and(|v| {
                matches!(v.to_ascii_lowercase().as_str(), "on" | "true" | "1" | "yes")
            })
        };
        if !wanted {
            return Ok(None);
        }
        Self::new(&TlsOpts {
            ca_file: f.get(ca).map(str::to_string),
            skip_verify: on(skip),
            client_cert: f.get(cert).map(str::to_string),
            client_key: f.get(key).map(str::to_string),
        })
        .map(Some)
    }
}

/// Whether a boolean field is set (`on`, `true`, `1`, `yes`).
pub fn on(f: &super::Fields, name: &str) -> bool {
    f.get(name)
        .is_some_and(|v| matches!(v.to_ascii_lowercase().as_str(), "on" | "true" | "1" | "yes"))
}

/// A connection to a target.
#[derive(Debug)]
pub enum Stream {
    /// Plain TCP.
    Plain(TcpStream),
    /// TLS over TCP.
    Tls(Box<StreamOwned<ClientConnection, TcpStream>>),
}

impl Stream {
    /// Starts TLS on this connection (from plain), checking `host`.
    pub fn upgrade(self, tls: &Tls, host: &str) -> io::Result<Self> {
        let Self::Plain(tcp) = self else {
            return Ok(self);
        };
        let name = tls.server_name.as_deref().unwrap_or(host);
        let server = ServerName::try_from(name.trim_matches(['[', ']']).to_string())
            .map_err(|e| io::Error::other(format!("TLS server name {name}: {e}")))?;
        let conn = ClientConnection::new(tls.config.clone(), server)
            .map_err(|e| io::Error::other(e.to_string()))?;
        let mut s = StreamOwned::new(conn, tcp);
        // Complete the handshake now, so certificate errors show here.
        while s.conn.is_handshaking() {
            s.conn
                .complete_io(&mut s.sock)
                .map_err(|e| io::Error::other(format!("TLS handshake: {e}")))?;
        }
        Ok(Self::Tls(Box::new(s)))
    }

    /// Whether the connection is encrypted.
    pub fn is_tls(&self) -> bool {
        matches!(self, Self::Tls(_))
    }
}

impl Read for Stream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Plain(s) => s.read(buf),
            Self::Tls(s) => s.read(buf),
        }
    }
}

impl Write for Stream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Self::Plain(s) => s.write(buf),
            Self::Tls(s) => s.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Plain(s) => s.flush(),
            Self::Tls(s) => s.flush(),
        }
    }
}

/// The host part of `host:port` (IPv6 in brackets kept as is).
pub fn host_of(addr: &str) -> &str {
    match addr.rsplit_once(':') {
        Some((h, p)) if p.parse::<u16>().is_ok() => h,
        _ => addr,
    }
}

/// Connects to `addr` (`host:port`), with TLS from the start when given.
pub fn open(addr: &str, tls: Option<&Tls>) -> io::Result<Stream> {
    let s = Stream::Plain(super::connect(addr)?);
    match tls {
        Some(t) => s.upgrade(t, host_of(addr)),
        None => Ok(s),
    }
}

#[cfg(test)]
pub(crate) mod testing {
    //! A TLS server for protocol tests: a local CA, a certificate for
    //! `localhost`/127.0.0.1, and a function that accepts TLS on a socket.

    use super::*;

    /// `(CA PEM path, server config)` in a fresh temporary directory.
    pub fn server(tag: &str) -> (String, Arc<rustls::ServerConfig>) {
        let dir = std::env::temp_dir().join(format!("fs-notify-tls-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        crate::tls::generate(&dir, &["localhost".into(), "127.0.0.1".into()]).expect("certs");
        let chain: Vec<CertificateDer<'static>> =
            CertificateDer::pem_file_iter(dir.join(crate::tls::CERT))
                .expect("cert")
                .collect::<Result<_, _>>()
                .expect("cert");
        let key = PrivateKeyDer::from_pem_file(dir.join(crate::tls::KEY)).expect("key");
        let cfg = rustls::ServerConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .expect("versions")
            .with_no_client_auth()
            .with_single_cert(chain, key)
            .expect("server config");
        (
            dir.join("CAs/flashscribe-ca.crt").display().to_string(),
            Arc::new(cfg),
        )
    }

    /// Accepts TLS on `s` (server side).
    pub fn accept(
        cfg: &Arc<rustls::ServerConfig>,
        s: TcpStream,
    ) -> StreamOwned<rustls::ServerConnection, TcpStream> {
        let conn = rustls::ServerConnection::new(cfg.clone()).expect("server conn");
        StreamOwned::new(conn, s)
    }
}

#[cfg(test)]
mod tests {
    use std::io::{BufRead, BufReader};

    use super::*;

    #[test]
    fn trusts_the_certs_directory_cas() {
        // `server` writes its CA to <dir>/CAs/, as `flashscribe up` does.
        let (ca, cfg) = testing::server("cas-dir");
        let dir = std::path::Path::new(&ca)
            .parent()
            .and_then(std::path::Path::parent)
            .expect("certs dir")
            .to_path_buf();
        trust_certs_dir(&dir);
        let (addr, h) = super::super::testing::serve(move |s| {
            let mut t = testing::accept(&cfg, s);
            let mut line = String::new();
            if BufReader::new(&mut t).read_line(&mut line).is_ok() {
                let _ = t.write_all(b"ok\n");
                let _ = t.flush();
            }
        });
        let tls = Tls::new(&TlsOpts::default()).expect("config");
        let mut s = open(&addr.replace("127.0.0.1", "localhost"), Some(&tls)).expect("trusted");
        s.write_all(b"hi\n").expect("write");
        let mut got = String::new();
        BufReader::new(&mut s).read_line(&mut got).expect("read");
        assert_eq!(got, "ok\n");
        let _ = h.join();
    }

    #[test]
    fn verifies_and_skips_verification() {
        let (ca, cfg) = testing::server("basic");
        for (opts, ok) in [
            (
                TlsOpts {
                    ca_file: Some(ca.clone()),
                    ..TlsOpts::default()
                },
                true,
            ),
            (TlsOpts::default(), false),
            (
                TlsOpts {
                    skip_verify: true,
                    ..TlsOpts::default()
                },
                true,
            ),
        ] {
            let cfg = cfg.clone();
            let (addr, h) = super::super::testing::serve(move |s| {
                let mut t = testing::accept(&cfg, s);
                let mut line = String::new();
                if BufReader::new(&mut t).read_line(&mut line).is_ok() {
                    let _ = t.write_all(line.to_uppercase().as_bytes());
                    let _ = t.flush();
                }
            });
            let tls = Tls::new(&opts).expect("config");
            let addr = addr.replace("127.0.0.1", "localhost");
            match open(&addr, Some(&tls)) {
                Ok(mut s) => {
                    assert!(ok, "{opts:?} should be refused");
                    assert!(s.is_tls());
                    s.write_all(b"hello\n").expect("write");
                    s.flush().expect("flush");
                    let mut got = String::new();
                    BufReader::new(&mut s).read_line(&mut got).expect("read");
                    assert_eq!(got, "HELLO\n");
                }
                Err(e) => assert!(!ok, "{opts:?}: {e}"),
            }
            drop(h);
        }
    }

    #[test]
    fn host_parts() {
        assert_eq!(host_of("kafka.example:9093"), "kafka.example");
        assert_eq!(host_of("[::1]:5432"), "[::1]");
        assert_eq!(host_of("db"), "db");
    }
}
