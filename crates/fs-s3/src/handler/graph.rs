//! The graph API (I3): traversals over a bucket's structural graph, and
//! graph-expanded retrieval for search.
//!
//! The graph's stored edges come with the search index (each indexed
//! version's references, lineage, tags and nearest neighbours,
//! [`fs_search::graph`]); `contains` and `shares_tag` are derived from it,
//! and `version_of` from the live versions. So graph traversal needs search
//! to be enabled on the bucket.
//!
//! `POST /flashscribe/graph/v1/<op>` (signed like any S3 request):
//! - `neighbors` `{bucket, node | key, kinds?, limit?}`;
//! - `path` `{bucket, from, to, kinds?, maxDepth?}` (fewest hops);
//! - `subgraph` `{bucket, seeds | node | key, depth?, kinds?, limit?}`;
//! - `suggest` `{bucket, key, k?}`: objects no edge joins to `key` yet that
//!   the GNN ([`fs_search::gnn`]) predicts are related, and near duplicates.
//!
//! **Permissions.** Every node is checked against live metadata and IAM
//! before it is returned *or traversed through*, as search hits are: an
//! object must exist (not a delete marker) and the caller must be allowed
//! `s3:GetObject` on it; a prefix needs `s3:ListBucket` for it; a version
//! `s3:GetObjectVersion`. A hidden node is never stepped over, so a path
//! never leaks through an object the caller cannot read. An object whose
//! current version is not the one indexed is shown, but the edges its old
//! content produced are not followed until it is indexed again.

use std::cell::RefCell;
use std::collections::HashMap;

use http::HeaderMap;
use serde_json::{Value, json};

use fs_core_io::Disk;
use fs_search::graph::{self, Access, Checker, Dir, Hop, Node};
use fs_search::index::{Candidate, Index};

use super::S3Service;
use super::authz::Caller;
use super::search::version_of;
use crate::error::S3Error;

/// The graph API's path.
pub const PREFIX: &str = "/flashscribe/graph/v1/";
/// Most nodes a request may examine.
const MAX_EXAMINED: usize = 20_000;
/// Most versions listed for one object.
const MAX_VERSIONS: usize = 100;

/// Retrain a node's GNN at most this often (ms) while the index changes.
const GNN_RETRAIN_MS: u64 = 60_000;

/// Seeds taken from the hits for expansion.
pub const EXPAND_SEEDS: usize = 5;

/// A search hit after expansion: the chunk, the object, and (seed, edge
/// kind) for an object added by expansion.
pub(super) type ExpandedHit = (Candidate, fs_store::ObjectRecord, Option<(String, String)>);

/// What a request learnt about the nodes it checked.
type Info = RefCell<HashMap<String, Value>>;

fn kinds_of(req: &Value) -> Result<Vec<&'static str>, S3Error> {
    match &req["kinds"] {
        Value::Null => Ok(graph::DEFAULT_KINDS.to_vec()),
        Value::Array(a) => a
            .iter()
            .map(|k| {
                let k = k.as_str().unwrap_or_default();
                graph::KINDS
                    .iter()
                    .find(|x| **x == k)
                    .copied()
                    .ok_or_else(|| {
                        S3Error::invalid_argument(format!(
                            "unknown edge kind {k} (kinds: {})",
                            graph::KINDS.join(", ")
                        ))
                    })
            })
            .collect(),
        _ => Err(S3Error::invalid_argument("kinds is a list of edge kinds")),
    }
}

/// A node named by id, or an object by key.
fn node_arg(req: &Value, id: &str, key: &str) -> Result<Option<String>, S3Error> {
    let n = match (req[id].as_str(), req[key].as_str()) {
        (Some(n), _) => n.to_string(),
        (None, Some(k)) => graph::object(k),
        (None, None) => return Ok(None),
    };
    if Node::parse(&n).is_none() {
        return Err(S3Error::invalid_argument(format!(
            "{n} is not a node id (o:KEY, p:PREFIX/, v:KEY@VERSION, t:NAME=VALUE, e:NAME)"
        )));
    }
    Ok(Some(n))
}

fn node_json(id: &str, info: &Info) -> Value {
    let mut v = match Node::parse(id) {
        Some(Node::Object(k)) => json!({"key": k}),
        Some(Node::Prefix(p)) => json!({"prefix": p}),
        Some(Node::Version(k, ver)) => json!({"key": k, "versionId": ver}),
        Some(Node::Tag(n, val)) => json!({"tag": n, "value": val}),
        Some(Node::Entity(e)) => json!({"name": e}),
        None => json!({}),
    };
    v["id"] = json!(id);
    v["kind"] = json!(Node::parse(id).map_or("unknown", |n| n.kind()));
    if let (Some(o), Some(Value::Object(extra))) = (v.as_object_mut(), info.borrow().get(id)) {
        o.extend(extra.clone());
    }
    v
}

fn hop_json(h: &Hop) -> Value {
    json!({"kind": h.kind, "weight": h.weight, "dir": h.dir.name()})
}

impl<D> S3Service<D>
where
    D: Disk + Clone + 'static,
    D::File: std::fmt::Debug + 'static,
{
    /// What `caller` may see of `node`, recording what was found in `info`.
    #[allow(clippy::too_many_arguments)]
    fn graph_access(
        &self,
        caller: &Caller,
        bucket: &str,
        b: &fs_store::BucketRecord,
        ix: &Index,
        node: &str,
        info: &Info,
    ) -> Access {
        let skip = self.search_skips_recheck();
        let allowed = |action: &'static str,
                       key: &str,
                       rec: Option<&fs_store::ObjectRecord>,
                       q: Vec<(String, String)>| {
            if skip {
                return true;
            }
            let ctx = self.context(caller, &HeaderMap::new(), &super::Query(q), None, rec);
            let op = if key.is_empty() {
                super::authz::bop(action)
            } else {
                super::authz::oop(action)
            };
            self.authorize(caller, op, bucket, key, Some(b), rec, &ctx)
                .is_ok()
        };
        match Node::parse(node) {
            Some(Node::Object(k)) => {
                let rec = if skip {
                    // The canary: whatever version the index has.
                    ix.indexed(k)
                        .and_then(|(v, _)| self.store.head_version(bucket, k, Some(v)).ok())
                } else {
                    self.store.head_object(bucket, k).ok()
                };
                let Some(rec) = rec.filter(|r| !r.delete_marker) else {
                    return Access::Hidden;
                };
                if !allowed("s3:GetObject", k, Some(&rec), Vec::new()) {
                    return Access::Hidden;
                }
                let fresh = skip || ix.indexed(k) == Some((version_of(&rec), rec.etag.as_str()));
                info.borrow_mut().insert(
                    node.to_string(),
                    json!({
                        "versionId": version_of(&rec),
                        "etag": rec.etag,
                        "size": rec.size,
                        "lastModifiedMs": rec.last_modified_ms,
                        "indexed": fresh,
                    }),
                );
                if fresh { Access::Fresh } else { Access::Stale }
            }
            Some(Node::Prefix(p)) => {
                if allowed(
                    "s3:ListBucket",
                    "",
                    None,
                    vec![("prefix".into(), p.to_string())],
                ) {
                    Access::Fresh
                } else {
                    Access::Hidden
                }
            }
            Some(Node::Version(k, v)) => match self.store.head_version(bucket, k, Some(v)) {
                Ok(rec) if allowed("s3:GetObjectVersion", k, Some(&rec), Vec::new()) => {
                    info.borrow_mut().insert(
                        node.to_string(),
                        json!({"etag": rec.etag, "size": rec.size, "lastModifiedMs": rec.last_modified_ms}),
                    );
                    Access::Fresh
                }
                _ => Access::Hidden,
            },
            // Names only; what they lead to is checked node by node.
            Some(Node::Tag(..) | Node::Entity(_)) => Access::Fresh,
            None => Access::Hidden,
        }
    }

    /// Steps from `node`: the index's, plus `version_of` from the live
    /// versions.
    fn graph_adjacent(&self, bucket: &str, ix: &Index, node: &str, kinds: &[&str]) -> Vec<Hop> {
        let mut hops = ix.adjacent(node, kinds);
        if kinds.contains(&graph::VERSION_OF) {
            match Node::parse(node) {
                Some(Node::Object(k)) => {
                    let q = fs_store::VersionQuery {
                        prefix: k.to_string(),
                        max_keys: MAX_VERSIONS + 1,
                        ..fs_store::VersionQuery::default()
                    };
                    if let Ok(page) = self.store.list_versions(bucket, &q) {
                        for e in page.entries {
                            if let fs_store::VersionEntry::Version(key, rec, _) = e
                                && key == k
                                && !rec.delete_marker
                            {
                                hops.push(Hop {
                                    node: graph::version(k, version_of(&rec)),
                                    kind: graph::VERSION_OF.into(),
                                    weight: 0.3,
                                    dir: Dir::In,
                                    owner: None,
                                });
                            }
                        }
                    }
                }
                Some(Node::Version(k, _)) => hops.push(Hop {
                    node: graph::object(k),
                    kind: graph::VERSION_OF.into(),
                    weight: 0.3,
                    dir: Dir::Out,
                    owner: None,
                }),
                _ => {}
            }
        }
        hops
    }

    /// Runs a graph request as the identity with `access_key` (empty:
    /// anonymous), as the API does after authenticating it.
    pub async fn graph_as(
        &self,
        access_key: &str,
        op: &str,
        req: &Value,
    ) -> Result<Value, S3Error> {
        let caller = self.caller_for(access_key)?;
        self.graph_query(&caller, access_key, op, req).await
    }

    /// Answers `POST /flashscribe/graph/v1/<op>`.
    pub(crate) async fn graph_query(
        &self,
        caller: &Caller,
        access_key: &str,
        op: &str,
        req: &Value,
    ) -> Result<Value, S3Error> {
        if !matches!(op, "neighbors" | "path" | "subgraph" | "suggest") {
            return Err(S3Error::invalid_request(format!(
                "unknown graph operation {op} (neighbors, path, subgraph, suggest)"
            )));
        }
        let bucket = req["bucket"]
            .as_str()
            .ok_or_else(|| S3Error::invalid_request("bucket is required"))?
            .to_string();
        let brec = self.store.head_bucket(&bucket)?;
        if self.search_config(&bucket)?.is_none() {
            return Err(S3Error::invalid_argument(format!(
                "{bucket} has no search (the graph is built with its index)"
            )));
        }
        let kinds = kinds_of(req)?;
        let manifest = self
            .manifest(&bucket)
            .await
            .map_err(|e| S3Error::internal().with_message(e))?
            .unwrap_or_default();
        let loaded = if manifest.dims == 0 {
            None
        } else {
            Some(
                self.loaded(&bucket, &manifest)
                    .await
                    .map_err(|e| S3Error::internal().with_message(e))?,
            )
        };
        let (out, examined, returned) = {
            let model = match (&loaded, op) {
                (Some(l), "suggest") => Some(self.gnn_for(l).await),
                _ => None,
            };
            let empty = Index::new(1);
            let guard = loaded
                .as_ref()
                .map(|l| l.index.read().unwrap_or_else(|e| e.into_inner()));
            let ix: &Index = guard.as_deref().unwrap_or(&empty);
            let info: Info = RefCell::new(HashMap::new());
            let mut access =
                Checker::new(|n: &str| self.graph_access(caller, &bucket, &brec, ix, n, &info));
            let adj = |n: &str| self.graph_adjacent(&bucket, ix, n, &kinds);
            let mut shown: Vec<String> = Vec::new();
            let out = match op {
                "neighbors" => {
                    let node = node_arg(req, "node", "key")?
                        .ok_or_else(|| S3Error::invalid_request("node or key is required"))?;
                    let limit = req["limit"].as_u64().unwrap_or(50).clamp(1, 1000) as usize;
                    let hops = graph::neighbors(&adj, &mut access, &node, limit);
                    let visible = access.check(&node) != Access::Hidden;
                    if visible {
                        shown.push(node.clone());
                    }
                    shown.extend(hops.iter().map(|h| h.node.clone()));
                    json!({
                        "node": visible.then(|| node_json(&node, &info)),
                        "neighbors": hops.iter().map(|h| {
                            let mut v = hop_json(h);
                            v["node"] = node_json(&h.node, &info);
                            v
                        }).collect::<Vec<_>>(),
                    })
                }
                "path" => {
                    let from = node_arg(req, "from", "fromKey")?
                        .ok_or_else(|| S3Error::invalid_request("from is required"))?;
                    let to = node_arg(req, "to", "toKey")?
                        .ok_or_else(|| S3Error::invalid_request("to is required"))?;
                    let depth = req["maxDepth"].as_u64().unwrap_or(4).clamp(1, 8) as usize;
                    match graph::path(&adj, &mut access, &from, &to, depth, MAX_EXAMINED) {
                        None => json!({"found": false, "path": []}),
                        Some(p) => {
                            shown.extend(p.iter().map(|(n, _)| n.clone()));
                            json!({
                                "found": true,
                                "path": p.iter().map(|(n, h)| json!({
                                    "node": node_json(n, &info),
                                    "via": h.as_ref().map(hop_json),
                                })).collect::<Vec<_>>(),
                            })
                        }
                    }
                }
                "suggest" => {
                    let key = req["key"]
                        .as_str()
                        .ok_or_else(|| S3Error::invalid_request("key is required"))?;
                    let k = req["k"].as_u64().unwrap_or(10).clamp(1, 100) as usize;
                    let node = graph::object(key);
                    let mut out = Vec::new();
                    if access.check(&node) == Access::Fresh
                        && let Some(m) = &model
                    {
                        let mut skip: std::collections::HashSet<String> = ix
                            .adjacent(&node, graph::KINDS)
                            .into_iter()
                            .filter_map(|h| h.node.strip_prefix("o:").map(str::to_string))
                            .collect();
                        skip.insert(key.to_string());
                        let own = ix.key_vector(key);
                        for (o, p) in m.predict(key, k * 4 + 8, &skip) {
                            let id = graph::object(&o);
                            if access.check(&id) != Access::Fresh {
                                continue;
                            }
                            let dup = match (&own, ix.key_vector(&o)) {
                                (Some(a), Some(b)) => graph::cosine(a, &b) >= 0.98,
                                _ => false,
                            };
                            shown.push(id.clone());
                            let mut v = json!({"node": node_json(&id, &info), "probability": p});
                            if dup {
                                v["nearDuplicate"] = json!(true);
                            }
                            out.push(v);
                            if out.len() >= k {
                                break;
                            }
                        }
                        shown.push(node.clone());
                    }
                    json!({
                        "node": shown.contains(&node).then(|| node_json(&node, &info)),
                        "suggestions": out,
                        "model": model.as_ref().map(|m| json!({"objects": m.len(), "loss": m.loss})),
                    })
                }
                _ => {
                    let mut seeds: Vec<String> = match &req["seeds"] {
                        Value::Array(a) => a
                            .iter()
                            .filter_map(|s| s.as_str().map(str::to_string))
                            .collect(),
                        _ => Vec::new(),
                    };
                    if let Some(n) = node_arg(req, "node", "key")? {
                        seeds.push(n);
                    }
                    if seeds.is_empty() || seeds.iter().any(|s| Node::parse(s).is_none()) {
                        return Err(S3Error::invalid_argument(
                            "seeds (node ids), node or key is required",
                        ));
                    }
                    let depth = req["depth"].as_u64().unwrap_or(2).clamp(1, 4) as usize;
                    let limit = req["limit"].as_u64().unwrap_or(100).clamp(1, 5000) as usize;
                    let (nodes, edges) = graph::subgraph(&adj, &mut access, &seeds, depth, limit);
                    shown.extend(nodes.iter().cloned());
                    json!({
                        "nodes": nodes.iter().map(|n| node_json(n, &info)).collect::<Vec<_>>(),
                        "edges": edges.iter().map(|(from, h)| {
                            let (src, dst) = if h.dir == Dir::Out { (from, &h.node) } else { (&h.node, from) };
                            json!({"src": src, "dst": dst, "kind": h.kind, "weight": h.weight})
                        }).collect::<Vec<_>>(),
                    })
                }
            };
            let examined = access.checked();
            // Audit the objects returned, as for search.
            let mut returned: Vec<(String, String)> = {
                let info = info.borrow();
                shown
                    .iter()
                    .filter_map(|n| {
                        let k = n.strip_prefix("o:")?;
                        Some((
                            k.to_string(),
                            info.get(n)?["versionId"].as_str()?.to_string(),
                        ))
                    })
                    .collect()
            };
            returned.sort();
            returned.dedup();
            (out, examined, returned)
        };
        let mut audit_req = req.clone();
        audit_req["graph"] = json!(op);
        self.search_audit(access_key, &bucket, &audit_req, &returned)
            .await
            .map_err(|e| S3Error::internal().with_message(e))?;
        let mut out = out;
        out["bucket"] = json!(bucket);
        out["examined"] = json!(examined);
        Ok(out)
    }

    /// This node's GNN for the loaded index, trained if there is none or
    /// the index has moved on and the last training is over a minute old.
    pub(super) async fn gnn_for(
        &self,
        l: &super::search::Loaded,
    ) -> std::sync::Arc<fs_search::gnn::Gnn> {
        let applied = l.state.lock().unwrap_or_else(|e| e.into_inner()).applied;
        let now = self.now_ms();
        if let Some((at, when, m)) = l.gnn.lock().unwrap_or_else(|e| e.into_inner()).clone()
            && (at == applied || now.saturating_sub(when) < GNN_RETRAIN_MS)
        {
            return m;
        }
        let data = {
            let ix = l.index.read().unwrap_or_else(|e| e.into_inner());
            fs_search::gnn::GraphData::from_index(&ix, graph::MAX_TAG_FANOUT)
        };
        let m = std::sync::Arc::new(
            fs_core_io::real::offload(move || {
                fs_search::gnn::Gnn::train(&data, &fs_search::gnn::Train::default())
            })
            .await,
        );
        *l.gnn.lock().unwrap_or_else(|e| e.into_inner()) = Some((applied, now, m.clone()));
        m
    }

    /// Graph-expanded retrieval: adds to `hits` (rechecked, best first) the
    /// objects their top [`EXPAND_SEEDS`] reach, reranked
    /// ([`graph::merge`]); at most `k`. Expanded objects are checked like
    /// hits (current indexed version, readable now); each comes with the
    /// seed and edge kind it came through.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn search_expand(
        &self,
        caller: &Caller,
        bucket: &str,
        brec: &fs_store::BucketRecord,
        ix: &Index,
        hits: Vec<(Candidate, fs_store::ObjectRecord)>,
        x: &graph::Expansion,
        query: (Option<&str>, Option<&[f32]>),
        prefix: &str,
        k: usize,
        gnn: Option<&fs_search::gnn::Gnn>,
    ) -> Vec<ExpandedHit> {
        let info: Info = RefCell::new(HashMap::new());
        let mut access =
            Checker::new(|n: &str| self.graph_access(caller, bucket, brec, ix, n, &info));
        let adj = |n: &str, kinds: &[&str]| self.graph_adjacent(bucket, ix, n, kinds);
        let seeds: Vec<(String, f32)> = hits
            .iter()
            .take(EXPAND_SEEDS)
            .enumerate()
            .map(|(i, (c, _))| (c.key.clone(), graph::rank_score(i)))
            .collect();
        let mut expanded = graph::expand(&adj, &mut access, &seeds, x);
        if let Some(m) = gnn {
            m.rerank(&mut expanded);
        }
        let expanded: Vec<graph::Expanded> = expanded
            .into_iter()
            // Returned like a hit: only the version indexed, still current.
            .filter(|e| {
                e.key.starts_with(prefix) && access.check(&graph::object(&e.key)) == Access::Fresh
            })
            .collect();
        let order: Vec<String> = hits.iter().map(|(c, _)| c.key.clone()).collect();
        let mut by_key: HashMap<String, (Candidate, fs_store::ObjectRecord)> = hits
            .into_iter()
            .map(|(c, r)| (c.key.clone(), (c, r)))
            .collect();
        let mut out = Vec::new();
        for (key, score, via) in graph::merge(&order, &expanded, k) {
            if let Some((mut c, r)) = by_key.remove(&key) {
                c.score = score;
                out.push((c, r, None));
                continue;
            }
            let Some(rec) = self.store.head_object(bucket, &key).ok() else {
                continue;
            };
            if let Some(c) = ix.best_chunk(&key, query.0, query.1, score) {
                out.push((c, rec, via));
            }
        }
        out
    }
}
