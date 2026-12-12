//! flashscribe-operator: runs Flashscribe on Kubernetes.
//!
//! It watches `FlashscribeCluster` resources (`deploy/operator/crd.yaml`)
//! and keeps, for each, a credentials Secret, the Services, a StatefulSet
//! and a PodDisruptionBudget as `render` describes them, by server-side
//! apply through the Kubernetes API (so changes others make to fields it
//! does not own survive, and deleting the resource deletes what it owns).
//! It reports `status.phase` (`Starting`, `Ready`, `Invalid`), the ready
//! pod count and the endpoint. Changing `image` rolls the pods one at a
//! time; changing `nodes` of an existing cluster is refused (the erasure
//! layout is fixed; add a cluster or a pool instead).
//!
//!   flashscribe-operator [--once]   in a pod (its service account), or with
//!                                   FLASHSCRIBE_OPERATOR_API (and _TOKEN, _CA) outside
//!   flashscribe-operator crd        prints the CustomResourceDefinition
//!
//! `FLASHSCRIBE_OPERATOR_NAMESPACE` limits it to one namespace;
//! `FLASHSCRIBE_OPERATOR_INTERVAL` is the seconds between passes (10).

mod render;

use std::process::ExitCode;
use std::time::Duration;

use serde_json::{Value, json};

const CRD: &str = include_str!("../../../deploy/operator/crd.yaml");
const MANAGER: &str = "flashscribe-operator";
const SA: &str = "/var/run/secrets/kubernetes.io/serviceaccount";

/// A Kubernetes API client.
struct Kube {
    agent: ureq::Agent,
    base: String,
    token: String,
}

impl std::fmt::Debug for Kube {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Kube({})", self.base)
    }
}

fn read(p: &str) -> Result<Vec<u8>, String> {
    std::fs::read(p).map_err(|e| format!("{p}: {e}"))
}

impl Kube {
    fn from_env() -> Result<Self, String> {
        let var = |n: &str| std::env::var(n).ok().filter(|v| !v.is_empty());
        let (base, token, ca) = match var("FLASHSCRIBE_OPERATOR_API") {
            Some(api) => (
                api,
                var("FLASHSCRIBE_OPERATOR_TOKEN").unwrap_or_default(),
                var("FLASHSCRIBE_OPERATOR_CA")
                    .map(|p| read(&p))
                    .transpose()?,
            ),
            None => {
                let host = var("KUBERNETES_SERVICE_HOST")
                    .ok_or("not in a pod: set FLASHSCRIBE_OPERATOR_API")?;
                let port = var("KUBERNETES_SERVICE_PORT").unwrap_or_else(|| "443".into());
                let host = if host.contains(':') {
                    format!("[{host}]")
                } else {
                    host
                };
                (
                    format!("https://{host}:{port}"),
                    String::from_utf8_lossy(&read(&format!("{SA}/token"))?)
                        .trim()
                        .to_string(),
                    Some(read(&format!("{SA}/ca.crt"))?),
                )
            }
        };
        Ok(Self {
            agent: fs_client::agent_tls(ca.as_deref(), None)?,
            base: base.trim_end_matches('/').to_string(),
            token,
        })
    }

    fn req(&self, method: &str, path: &str) -> ureq::Request {
        let r = self.agent.request(method, &format!("{}{path}", self.base));
        if self.token.is_empty() {
            r
        } else {
            r.set("authorization", &format!("Bearer {}", self.token))
        }
    }

    fn answer(r: Result<ureq::Response, ureq::Error>, what: &str) -> Result<Option<Value>, String> {
        match r {
            Ok(r) => {
                let t = r.into_string().map_err(|e| e.to_string())?;
                serde_json::from_str(&t)
                    .map(Some)
                    .map_err(|e| format!("{what}: {e}"))
            }
            Err(ureq::Error::Status(404, _)) => Ok(None),
            Err(ureq::Error::Status(code, r)) => {
                let t = r.into_string().unwrap_or_default();
                let msg = serde_json::from_str::<Value>(&t)
                    .ok()
                    .and_then(|v| v["message"].as_str().map(str::to_string))
                    .unwrap_or(t);
                Err(format!("{what}: {code} {msg}"))
            }
            Err(e) => Err(format!("{what}: {e}")),
        }
    }

    fn get(&self, path: &str) -> Result<Option<Value>, String> {
        Self::answer(self.req("GET", path).call(), path)
    }

    /// Creates an object unless it exists; whether it was created.
    fn create(&self, path: &str, obj: &Value) -> Result<bool, String> {
        match self
            .req("POST", path)
            .set("content-type", "application/json")
            .send_string(&obj.to_string())
        {
            Err(ureq::Error::Status(409, _)) => Ok(false),
            r => Self::answer(r, path).map(|_| true),
        }
    }

    /// Server-side apply.
    fn apply(&self, obj: &Value) -> Result<(), String> {
        let path = format!("{}?fieldManager={MANAGER}&force=true", object_path(obj)?);
        Self::answer(
            self.req("PATCH", &path)
                .set("content-type", "application/apply-patch+yaml")
                .send_string(&obj.to_string()),
            &path,
        )
        .map(|_| ())
    }

    fn patch_status(&self, path: &str, status: &Value) -> Result<(), String> {
        let path = format!("{path}/status");
        Self::answer(
            self.req("PATCH", &path)
                .set("content-type", "application/merge-patch+json")
                .send_string(&json!({ "status": status }).to_string()),
            &path,
        )
        .map(|_| ())
    }
}

/// An object's API path.
fn object_path(o: &Value) -> Result<String, String> {
    let ns = o["metadata"]["namespace"].as_str().unwrap_or_default();
    let name = o["metadata"]["name"].as_str().unwrap_or_default();
    let (prefix, plural) = match o["kind"].as_str().unwrap_or_default() {
        "Service" => ("/api/v1", "services"),
        "Secret" => ("/api/v1", "secrets"),
        "StatefulSet" => ("/apis/apps/v1", "statefulsets"),
        "PodDisruptionBudget" => ("/apis/policy/v1", "poddisruptionbudgets"),
        k => return Err(format!("unknown kind {k}")),
    };
    Ok(format!("{prefix}/namespaces/{ns}/{plural}/{name}"))
}

fn random(n: usize) -> Result<String, String> {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    let mut f = std::fs::File::open("/dev/urandom").map_err(|e| e.to_string())?;
    let mut b = vec![0u8; n];
    std::io::Read::read_exact(&mut f, &mut b).map_err(|e| e.to_string())?;
    Ok(b.iter()
        .map(|x| ALPHABET[usize::from(*x) % ALPHABET.len()] as char)
        .collect())
}

/// Brings one resource's objects in line; its new status.
fn reconcile(k: &Kube, cr: &Value) -> Result<Value, String> {
    let ns = cr["metadata"]["namespace"].as_str().unwrap_or("default");
    let name = cr["metadata"]["name"].as_str().unwrap_or_default();
    let uid = cr["metadata"]["uid"].as_str().unwrap_or_default();
    let generation = cr["metadata"]["generation"].clone();
    let invalid =
        |m: String| json!({"phase": "Invalid", "message": m, "observedGeneration": generation});
    let spec = match render::Spec::parse(&cr["spec"]) {
        Ok(s) => s,
        Err(e) => return Ok(invalid(e)),
    };
    if let Some(prev) = cr["status"]["nodes"].as_u64()
        && prev != spec.nodes
    {
        return Ok(invalid(format!(
            "nodes cannot change from {prev} to {}: the erasure layout is fixed (create another cluster)",
            spec.nodes
        )));
    }
    let r = render::render(name, ns, uid, &spec);
    if spec.credentials_secret.is_empty() {
        let secret = render::credentials(&r.secret_name, ns, name, uid, &random(32)?, &random(48)?);
        if k.create(&format!("/api/v1/namespaces/{ns}/secrets"), &secret)? {
            eprintln!("{ns}/{name}: created secret {}", r.secret_name);
        }
    }
    for o in &r.objects {
        k.apply(o)?;
    }
    let sts = k.get(&format!(
        "/apis/apps/v1/namespaces/{ns}/statefulsets/{name}"
    ))?;
    let ready = sts
        .as_ref()
        .and_then(|s| s["status"]["readyReplicas"].as_u64())
        .unwrap_or(0);
    let updated = sts
        .as_ref()
        .and_then(|s| s["status"]["updatedReplicas"].as_u64())
        .unwrap_or(0);
    let phase = if ready == spec.nodes && updated == spec.nodes {
        "Ready"
    } else if ready == spec.nodes {
        "Updating"
    } else {
        "Starting"
    };
    let scheme = if spec.tls_secret.is_empty() {
        "http"
    } else {
        "https"
    };
    Ok(json!({
        "phase": phase,
        "message": "",
        "nodes": spec.nodes,
        "readyNodes": ready,
        "endpoint": format!("{scheme}://{name}.{ns}.svc:9000"),
        "credentialsSecret": r.secret_name,
        "observedGeneration": generation,
    }))
}

fn pass(k: &Kube, namespace: Option<&str>) -> Result<(), String> {
    let list = match namespace {
        Some(ns) => format!("/apis/flashscribe.io/v1alpha1/namespaces/{ns}/flashscribeclusters"),
        None => "/apis/flashscribe.io/v1alpha1/flashscribeclusters".to_string(),
    };
    let items = k.get(&list)?.ok_or("the FlashscribeCluster resource is not installed (flashscribe-operator crd | kubectl apply -f -)")?;
    for cr in items["items"].as_array().cloned().unwrap_or_default() {
        if cr["metadata"]["deletionTimestamp"].is_string() {
            continue;
        }
        let ns = cr["metadata"]["namespace"]
            .as_str()
            .unwrap_or("default")
            .to_string();
        let name = cr["metadata"]["name"]
            .as_str()
            .unwrap_or_default()
            .to_string();
        let status = match reconcile(k, &cr) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("{ns}/{name}: {e}");
                json!({"phase": "Error", "message": e})
            }
        };
        let old = &cr["status"];
        let changed = ["phase", "message", "readyNodes", "observedGeneration"]
            .iter()
            .any(|f| old[*f] != status[*f]);
        if changed {
            eprintln!(
                "{ns}/{name}: {} ({}/{} ready){}",
                status["phase"].as_str().unwrap_or_default(),
                status["readyNodes"],
                status["nodes"],
                status["message"]
                    .as_str()
                    .filter(|m| !m.is_empty())
                    .map(|m| format!(": {m}"))
                    .unwrap_or_default()
            );
            let path =
                format!("/apis/flashscribe.io/v1alpha1/namespaces/{ns}/flashscribeclusters/{name}");
            if let Err(e) = k.patch_status(&path, &status) {
                eprintln!("{ns}/{name}: status: {e}");
            }
        }
    }
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().map(String::as_str) == Some("crd") {
        print!("{CRD}");
        return ExitCode::SUCCESS;
    }
    let once = args.iter().any(|a| a == "--once");
    let k = match Kube::from_env() {
        Ok(k) => k,
        Err(e) => {
            eprintln!("flashscribe-operator: {e}");
            return ExitCode::FAILURE;
        }
    };
    let ns = std::env::var("FLASHSCRIBE_OPERATOR_NAMESPACE")
        .ok()
        .filter(|v| !v.is_empty());
    let every = std::env::var("FLASHSCRIBE_OPERATOR_INTERVAL")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(10);
    eprintln!(
        "flashscribe-operator: watching {} at {}",
        ns.as_deref().unwrap_or("all namespaces"),
        k.base
    );
    loop {
        if let Err(e) = pass(&k, ns.as_deref()) {
            eprintln!("flashscribe-operator: {e}");
            if once {
                return ExitCode::FAILURE;
            }
        }
        if once {
            return ExitCode::SUCCESS;
        }
        std::thread::sleep(Duration::from_secs(every));
    }
}
