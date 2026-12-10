//! Built-in TLS (rustls): certificates from a certs directory laid out like
//! MinIO's (`public.crt`, `private.key`, `CAs/`), reloaded automatically
//! when the files change, and certificate generation for `flashscribe up`.

use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::SystemTime;

use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use tokio_rustls::rustls::server::{ClientHello, ResolvesServerCert};
use tokio_rustls::rustls::sign::CertifiedKey;
use tokio_rustls::rustls::{self, ServerConfig};

/// The certificate and key file names inside a certs directory.
pub const CERT: &str = "public.crt";
/// Private key file name.
pub const KEY: &str = "private.key";

fn load(dir: &Path) -> Result<Arc<CertifiedKey>, String> {
    let cert_path = dir.join(CERT);
    let key_path = dir.join(KEY);
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(&cert_path)
        .map_err(|e| format!("{}: {e}", cert_path.display()))?
        .collect::<Result<_, _>>()
        .map_err(|e| format!("{}: {e}", cert_path.display()))?;
    if certs.is_empty() {
        return Err(format!("{}: no certificate", cert_path.display()));
    }
    let key = PrivateKeyDer::from_pem_file(&key_path)
        .map_err(|e| format!("{}: {e}", key_path.display()))?;
    let provider = rustls::crypto::ring::default_provider();
    let signing = provider
        .key_provider
        .load_private_key(key)
        .map_err(|e| format!("{}: {e}", key_path.display()))?;
    Ok(Arc::new(CertifiedKey::new(certs, signing)))
}

fn mtime(dir: &Path) -> Stamp {
    let m = |f: &str| {
        std::fs::metadata(dir.join(f))
            .and_then(|m| m.modified())
            .ok()
    };
    Some((m(CERT)?, m(KEY)?))
}

/// Modification times of the certificate and key files.
type Stamp = Option<(SystemTime, SystemTime)>;
/// A TLS configuration and the resolver that reloads it.
pub type Tls = (Arc<ServerConfig>, Arc<Reloading>);

/// Serves the current certificate, swapping in a new one when the files change.
#[derive(Debug)]
pub struct Reloading {
    dir: PathBuf,
    current: RwLock<(Arc<CertifiedKey>, Stamp)>,
}

impl Reloading {
    /// Checks the files and reloads them if they changed. A broken new
    /// certificate keeps the old one in service (and is reported).
    pub fn refresh(&self) {
        let now = mtime(&self.dir);
        let stale = self.current.read().map(|c| c.1 != now).unwrap_or(true);
        if !stale {
            return;
        }
        match load(&self.dir) {
            Ok(k) => {
                if let Ok(mut c) = self.current.write() {
                    *c = (k, now);
                }
                eprintln!("tls: loaded certificate from {}", self.dir.display());
            }
            Err(e) => eprintln!("tls: keeping the previous certificate: {e}"),
        }
    }
}

impl ResolvesServerCert for Reloading {
    fn resolve(&self, _hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        self.current.read().ok().map(|c| c.0.clone())
    }
}

/// Client certificates are verified against the CAs in `dir/CAs`.
fn client_verifier(
    dir: &Path,
) -> Result<Arc<dyn rustls::server::danger::ClientCertVerifier>, String> {
    let cas = dir.join("CAs");
    let mut roots = rustls::RootCertStore::empty();
    for e in std::fs::read_dir(&cas).map_err(|e| format!("{}: {e}", cas.display()))? {
        let p = e.map_err(|e| e.to_string())?.path();
        if !p.is_file() {
            continue;
        }
        let Ok(it) = CertificateDer::pem_file_iter(&p) else {
            continue;
        };
        for c in it.flatten() {
            let _ = roots.add(c);
        }
    }
    if roots.is_empty() {
        return Err(format!(
            "client certificates are enabled but {} holds no CA certificate",
            cas.display()
        ));
    }
    rustls::server::WebPkiClientVerifier::builder_with_provider(
        Arc::new(roots),
        Arc::new(rustls::crypto::ring::default_provider()),
    )
    .allow_unauthenticated()
    .build()
    .map_err(|e| e.to_string())
}

/// A server TLS configuration from `dir`, if it holds a certificate. With
/// `client_certs`, clients may present certificates signed by a CA in
/// `dir/CAs` (for `AssumeRoleWithCertificate`); other clients still connect.
pub fn server_config(dir: &Path, client_certs: bool) -> Result<Option<Tls>, String> {
    if !dir.join(CERT).exists() || !dir.join(KEY).exists() {
        return Ok(None);
    }
    let resolver = Arc::new(Reloading {
        dir: dir.to_path_buf(),
        current: RwLock::new((load(dir)?, mtime(dir))),
    });
    let builder =
        ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .map_err(|e| e.to_string())?;
    let mut cfg = if client_certs {
        builder.with_client_cert_verifier(client_verifier(dir)?)
    } else {
        builder.with_no_client_auth()
    }
    .with_cert_resolver(resolver.clone());
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Some((Arc::new(cfg), resolver)))
}

/// Generates a private CA (`CAs/flashscribe-ca.crt`) and a server
/// certificate it signs for `names` (DNS names and IP addresses), unless a
/// certificate already exists.
pub fn generate(dir: &Path, names: &[String]) -> Result<bool, String> {
    if dir.join(CERT).exists() {
        return Ok(false);
    }
    let cas = dir.join("CAs");
    std::fs::create_dir_all(&cas).map_err(|e| format!("{}: {e}", cas.display()))?;
    let ca_key = rcgen::KeyPair::generate().map_err(|e| e.to_string())?;
    let mut ca_params =
        rcgen::CertificateParams::new(Vec::<String>::new()).map_err(|e| e.to_string())?;
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "Flashscribe local CA");
    ca_params.key_usages = vec![
        rcgen::KeyUsagePurpose::KeyCertSign,
        rcgen::KeyUsagePurpose::CrlSign,
    ];
    ca_params.not_after = rcgen::date_time_ymd(2036, 1, 1);
    let ca = ca_params.self_signed(&ca_key).map_err(|e| e.to_string())?;
    let issuer = rcgen::Issuer::new(ca_params, ca_key);

    let key = rcgen::KeyPair::generate().map_err(|e| e.to_string())?;
    let mut params = rcgen::CertificateParams::new(names.to_vec()).map_err(|e| e.to_string())?;
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "flashscribe");
    params.not_after = rcgen::date_time_ymd(2028, 1, 1);
    params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
    let cert = params.signed_by(&key, &issuer).map_err(|e| e.to_string())?;

    let write = |p: PathBuf, data: String, private: bool| -> Result<(), String> {
        std::fs::write(&p, data).map_err(|e| format!("{}: {e}", p.display()))?;
        #[cfg(unix)]
        if private {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600))
                .map_err(|e| format!("{}: {e}", p.display()))?;
        }
        let _ = private;
        Ok(())
    };
    write(cas.join("flashscribe-ca.crt"), ca.pem(), false)?;
    write(dir.join(CERT), format!("{}{}", cert.pem(), ca.pem()), false)?;
    write(dir.join(KEY), key.serialize_pem(), true)?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_certificates_load() {
        let dir = std::env::temp_dir().join(format!("fs-tls-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        assert!(generate(&dir, &["localhost".into(), "127.0.0.1".into()]).expect("generate"));
        assert!(
            !generate(&dir, &["localhost".into()]).expect("kept"),
            "existing certificates are kept"
        );
        let (cfg, reload) = server_config(&dir, false).expect("config").expect("tls on");
        assert_eq!(cfg.alpn_protocols, vec![b"http/1.1".to_vec()]);
        reload.refresh();
        assert!(dir.join("CAs/flashscribe-ca.crt").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
