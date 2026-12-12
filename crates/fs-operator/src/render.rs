//! What a `FlashscribeCluster` becomes: the Kubernetes objects (a pure
//! function of the resource, so it is unit-tested without a cluster).
//!
//! A resource `NAME` gets: a Secret `NAME-credentials` (root user, root
//! password and cluster secret; generated once, never overwritten, or the
//! one `spec.credentialsSecret` names), a Service `NAME` (S3 and console),
//! a headless Service `NAME-hl` (stable pod names, published before pods are
//! ready so they can form the cluster), a StatefulSet `NAME` and, with four
//! or more nodes, a PodDisruptionBudget (one pod at a time).

use serde_json::{Value, json};

/// The API group and version of the resource.
pub const API_VERSION: &str = "flashscribe.io/v1alpha1";
/// The resource's kind.
pub const KIND: &str = "FlashscribeCluster";
/// The default image.
pub const DEFAULT_IMAGE: &str = "ghcr.io/flashscribe/flashscribe:latest";

/// A resource's settings, with defaults applied.
#[derive(Debug, Clone, PartialEq)]
pub struct Spec {
    /// Pods: 1 (standalone) or 4 and more (distributed).
    pub nodes: u64,
    /// Volumes per pod.
    pub drives_per_node: u64,
    /// Container image.
    pub image: String,
    /// Size of each data volume.
    pub size: String,
    /// Size of each pod's cluster-state volume.
    pub metadata_size: String,
    /// Storage class (empty: the default).
    pub storage_class: String,
    /// An existing secret with `rootUser`, `rootPassword`, `clusterSecret`.
    pub credentials_secret: String,
    /// A `kubernetes.io/tls` secret.
    pub tls_secret: String,
    /// The TLS secret also holds `ca.crt`.
    pub tls_ca: bool,
    /// Service type.
    pub service_type: String,
    /// Extra environment (EnvVar objects).
    pub env: Value,
    /// Container resources.
    pub resources: Value,
}

fn s(v: &Value, k: &str, d: &str) -> String {
    v[k].as_str().unwrap_or(d).to_string()
}

impl Spec {
    /// Reads and checks `spec`.
    pub fn parse(spec: &Value) -> Result<Self, String> {
        let nodes = spec["nodes"].as_u64().unwrap_or(1);
        if nodes == 0 || (2..4).contains(&nodes) {
            return Err(format!(
                "nodes must be 1 (standalone) or at least 4 (distributed), not {nodes}"
            ));
        }
        let drives = spec["drivesPerNode"].as_u64().unwrap_or(4);
        if !(1..=32).contains(&drives) {
            return Err(format!("drivesPerNode must be 1 to 32, not {drives}"));
        }
        let st = &spec["storage"];
        Ok(Self {
            nodes,
            drives_per_node: drives,
            image: s(spec, "image", DEFAULT_IMAGE),
            size: s(st, "size", "10Gi"),
            metadata_size: s(st, "metadataSize", "2Gi"),
            storage_class: s(st, "storageClassName", ""),
            credentials_secret: s(spec, "credentialsSecret", ""),
            tls_secret: s(&spec["tls"], "secretName", ""),
            tls_ca: spec["tls"]["ca"].as_bool().unwrap_or(false),
            service_type: s(spec, "serviceType", "ClusterIP"),
            env: spec["env"].as_array().map_or(json!([]), |a| json!(a)),
            resources: if spec["resources"].is_object() {
                spec["resources"].clone()
            } else {
                json!({})
            },
        })
    }

    /// Whether the pods form a distributed cluster.
    pub fn distributed(&self) -> bool {
        self.nodes > 1
    }
}

/// The objects for resource `name` in `namespace` (owned by `uid`).
pub struct Rendered {
    /// The credentials secret to create if it does not exist (none when the
    /// resource names its own).
    pub secret_name: String,
    /// The objects to apply.
    pub objects: Vec<Value>,
}

impl std::fmt::Debug for Rendered {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Rendered({} objects)", self.objects.len())
    }
}

/// The labels selecting a resource's pods.
pub fn selector(name: &str) -> Value {
    json!({"app.kubernetes.io/name": "flashscribe", "app.kubernetes.io/instance": name})
}

fn meta(name: &str, namespace: &str, owner: &str, uid: &str) -> Value {
    let mut labels = selector(owner);
    labels["app.kubernetes.io/managed-by"] = json!("flashscribe-operator");
    json!({
        "name": name,
        "namespace": namespace,
        "labels": labels,
        "ownerReferences": [{
            "apiVersion": API_VERSION, "kind": KIND, "name": owner, "uid": uid,
            "controller": true, "blockOwnerDeletion": true,
        }],
    })
}

fn claim(name: &str, size: &str, class: &str) -> Value {
    let mut c = json!({
        "metadata": {"name": name},
        "spec": {"accessModes": ["ReadWriteOnce"], "resources": {"requests": {"storage": size}}},
    });
    if !class.is_empty() {
        c["spec"]["storageClassName"] = json!(class);
    }
    c
}

fn secret_env(name: &str, secret: &str, key: &str) -> Value {
    json!({"name": name, "valueFrom": {"secretKeyRef": {"name": secret, "key": key}}})
}

/// Renders a resource.
pub fn render(name: &str, namespace: &str, uid: &str, spec: &Spec) -> Rendered {
    let hl = format!("{name}-hl");
    let scheme = if spec.tls_secret.is_empty() {
        "http"
    } else {
        "https"
    };
    let domain = format!("{hl}.{namespace}.svc.cluster.local");
    let secret_name = if spec.credentials_secret.is_empty() {
        format!("{name}-credentials")
    } else {
        spec.credentials_secret.clone()
    };
    let n = spec.drives_per_node;
    let mut args = vec![json!("server")];
    if !spec.tls_secret.is_empty() {
        args.extend([json!("--certs-dir"), json!("/certs")]);
    }
    if spec.distributed() {
        args.extend([json!("--cluster-dir"), json!("/data/meta")]);
    }
    args.push(json!(if n == 1 {
        "/data/d1".to_string()
    } else {
        format!("/data/d{{1...{n}}}")
    }));
    let mut env = vec![
        json!({"name": "POD_NAME", "valueFrom": {"fieldRef": {"fieldPath": "metadata.name"}}}),
        json!({"name": "FLASHSCRIBE_ADDRESS", "value": ":9000"}),
        secret_env("FLASHSCRIBE_ROOT_USER", &secret_name, "rootUser"),
        secret_env("FLASHSCRIBE_ROOT_PASSWORD", &secret_name, "rootPassword"),
    ];
    if spec.distributed() {
        env.extend([
            secret_env("FLASHSCRIBE_CLUSTER_SECRET", &secret_name, "clusterSecret"),
            json!({"name": "FLASHSCRIBE_ADVERTISE", "value": format!("{scheme}://$(POD_NAME).{domain}:9000")}),
            json!({"name": "FLASHSCRIBE_CLUSTER_JOIN_PEER", "value": format!("{scheme}://{name}-0.{domain}:9000")}),
            json!({"name": "FLASHSCRIBE_CLUSTER_METADATA", "value": "on"}),
            json!({"name": "FLASHSCRIBE_CLUSTER_NODES", "value": spec.nodes.to_string()}),
            json!({"name": "FLASHSCRIBE_CLUSTER_REPLICAS", "value": spec.nodes.min(5).to_string()}),
            json!({"name": "FLASHSCRIBE_CLUSTER_DEAD_SECS", "value": "30"}),
        ]);
        if spec.tls_ca {
            env.push(json!({"name": "FLASHSCRIBE_CLUSTER_CA", "value": "/certs/CAs/ca.crt"}));
        }
    }
    if let Some(extra) = spec.env.as_array() {
        env.extend(extra.iter().cloned());
    }
    let probe = |path: &str, period: u64, failures: u64| {
        json!({
            "httpGet": {"path": path, "port": "s3", "scheme": scheme.to_ascii_uppercase()},
            "periodSeconds": period, "failureThreshold": failures,
        })
    };
    let mut mounts = vec![json!({"name": "tmp", "mountPath": "/tmp"})];
    let mut claims = Vec::new();
    for i in 1..=n {
        mounts.push(json!({"name": format!("data{i}"), "mountPath": format!("/data/d{i}")}));
        claims.push(claim(&format!("data{i}"), &spec.size, &spec.storage_class));
    }
    let mut volumes = vec![json!({"name": "tmp", "emptyDir": {}})];
    if spec.distributed() {
        mounts.push(json!({"name": "meta", "mountPath": "/data/meta"}));
        claims.push(claim("meta", &spec.metadata_size, &spec.storage_class));
    }
    if !spec.tls_secret.is_empty() {
        mounts.push(json!({"name": "certs", "mountPath": "/certs", "readOnly": true}));
        let mut items = vec![
            json!({"key": "tls.crt", "path": "public.crt"}),
            json!({"key": "tls.key", "path": "private.key"}),
        ];
        if spec.tls_ca {
            items.push(json!({"key": "ca.crt", "path": "CAs/ca.crt"}));
        }
        volumes.push(
            json!({"name": "certs", "secret": {"secretName": spec.tls_secret, "items": items}}),
        );
    }
    let mut pod_spec = json!({
        "securityContext": {"fsGroup": 1000, "runAsUser": 1000, "runAsNonRoot": true},
        "containers": [{
            "name": "flashscribe",
            "image": spec.image,
            "args": args,
            "env": env,
            "ports": [{"name": "s3", "containerPort": 9000}],
            "startupProbe": probe("/health/live", 5, 120),
            "livenessProbe": probe("/health/live", 15, 4),
            "readinessProbe": probe("/health/ready", 5, 3),
            "resources": spec.resources,
            "securityContext": {
                "allowPrivilegeEscalation": false, "readOnlyRootFilesystem": true,
                "capabilities": {"drop": ["ALL"]},
            },
            "volumeMounts": mounts,
        }],
        "volumes": volumes,
    });
    if spec.distributed() {
        pod_spec["topologySpreadConstraints"] = json!([{
            "maxSkew": 1, "topologyKey": "kubernetes.io/hostname",
            "whenUnsatisfiable": "ScheduleAnyway",
            "labelSelector": {"matchLabels": selector(name)},
        }]);
    }
    let mut objects = vec![
        json!({
            "apiVersion": "v1", "kind": "Service",
            "metadata": meta(name, namespace, name, uid),
            "spec": {
                "type": spec.service_type, "selector": selector(name),
                "ports": [{"name": "s3", "port": 9000, "targetPort": "s3"}],
            },
        }),
        json!({
            "apiVersion": "v1", "kind": "Service",
            "metadata": meta(&hl, namespace, name, uid),
            "spec": {
                "clusterIP": "None", "publishNotReadyAddresses": true,
                "selector": selector(name),
                "ports": [{"name": "s3", "port": 9000, "targetPort": "s3"}],
            },
        }),
        json!({
            "apiVersion": "apps/v1", "kind": "StatefulSet",
            "metadata": meta(name, namespace, name, uid),
            "spec": {
                "serviceName": hl,
                "replicas": spec.nodes,
                "podManagementPolicy": "Parallel",
                "updateStrategy": {"type": "RollingUpdate"},
                "selector": {"matchLabels": selector(name)},
                "template": {"metadata": {"labels": selector(name)}, "spec": pod_spec},
                "volumeClaimTemplates": claims,
            },
        }),
    ];
    if spec.distributed() {
        objects.push(json!({
            "apiVersion": "policy/v1", "kind": "PodDisruptionBudget",
            "metadata": meta(name, namespace, name, uid),
            "spec": {"maxUnavailable": 1, "selector": {"matchLabels": selector(name)}},
        }));
    }
    Rendered {
        secret_name,
        objects,
    }
}

/// The credentials secret (created once).
pub fn credentials(
    name: &str,
    namespace: &str,
    owner: &str,
    uid: &str,
    password: &str,
    cluster: &str,
) -> Value {
    use base64::Engine;
    let b = |v: &str| base64::engine::general_purpose::STANDARD.encode(v);
    json!({
        "apiVersion": "v1", "kind": "Secret",
        "metadata": meta(name, namespace, owner, uid),
        "type": "Opaque",
        "data": {"rootUser": b("admin"), "rootPassword": b(password), "clusterSecret": b(cluster)},
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env_of(sts: &Value) -> Vec<(String, String)> {
        sts["spec"]["template"]["spec"]["containers"][0]["env"]
            .as_array()
            .expect("env")
            .iter()
            .map(|e| {
                (
                    e["name"].as_str().unwrap_or_default().to_string(),
                    e["value"].as_str().unwrap_or_default().to_string(),
                )
            })
            .collect()
    }

    #[test]
    fn checks_the_spec() {
        assert!(Spec::parse(&json!({"nodes": 2})).is_err());
        assert!(Spec::parse(&json!({"nodes": 0})).is_err());
        assert!(Spec::parse(&json!({"drivesPerNode": 0})).is_err());
        let s = Spec::parse(&json!({})).expect("defaults");
        assert_eq!((s.nodes, s.drives_per_node), (1, 4));
    }

    #[test]
    fn standalone() {
        let s = Spec::parse(&json!({"nodes": 1, "drivesPerNode": 1})).expect("spec");
        let r = render("one", "ns", "uid-1", &s);
        assert_eq!(r.objects.len(), 3, "no disruption budget");
        let sts = &r.objects[2];
        assert_eq!(
            sts["spec"]["template"]["spec"]["containers"][0]["args"],
            json!(["server", "/data/d1"])
        );
        assert!(
            !env_of(sts)
                .iter()
                .any(|(k, _)| k == "FLASHSCRIBE_CLUSTER_SECRET")
        );
        assert_eq!(
            sts["spec"]["volumeClaimTemplates"].as_array().map(Vec::len),
            Some(1)
        );
        assert_eq!(sts["metadata"]["ownerReferences"][0]["uid"], "uid-1");
        assert_eq!(r.secret_name, "one-credentials");
    }

    #[test]
    fn distributed_with_tls() {
        let s = Spec::parse(&json!({
            "nodes": 6, "drivesPerNode": 2, "tls": {"secretName": "tls", "ca": true},
            "credentialsSecret": "mine", "env": [{"name": "X", "value": "y"}],
        }))
        .expect("spec");
        let r = render("big", "store", "u", &s);
        assert_eq!(r.secret_name, "mine");
        let sts = &r.objects[2];
        let env = env_of(sts);
        let get = |k: &str| env.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone());
        assert_eq!(
            get("FLASHSCRIBE_CLUSTER_JOIN_PEER").as_deref(),
            Some("https://big-0.big-hl.store.svc.cluster.local:9000")
        );
        assert_eq!(
            get("FLASHSCRIBE_ADVERTISE").as_deref(),
            Some("https://$(POD_NAME).big-hl.store.svc.cluster.local:9000")
        );
        assert_eq!(get("FLASHSCRIBE_CLUSTER_NODES").as_deref(), Some("6"));
        assert_eq!(get("FLASHSCRIBE_CLUSTER_REPLICAS").as_deref(), Some("5"));
        assert_eq!(
            get("FLASHSCRIBE_CLUSTER_CA").as_deref(),
            Some("/certs/CAs/ca.crt")
        );
        assert_eq!(get("X").as_deref(), Some("y"));
        let args = &sts["spec"]["template"]["spec"]["containers"][0]["args"];
        assert_eq!(
            args,
            &json!([
                "server",
                "--certs-dir",
                "/certs",
                "--cluster-dir",
                "/data/meta",
                "/data/d{1...2}"
            ])
        );
        assert_eq!(
            sts["spec"]["volumeClaimTemplates"].as_array().map(Vec::len),
            Some(3)
        );
        assert_eq!(r.objects.len(), 4);
        assert_eq!(r.objects[3]["kind"], "PodDisruptionBudget");
        assert_eq!(r.objects[1]["spec"]["publishNotReadyAddresses"], true);
    }
}
