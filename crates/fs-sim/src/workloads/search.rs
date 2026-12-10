//! Search (I2): queries never return a deleted, overwritten or unauthorised
//! object, however far the index lags.
//!
//! One site, an [`ObjectStore`] on simulated drives under the S3 layer, with
//! search on for bucket `docs` (hash embedder; versioned or not, per seed).
//! Random operations, interleaved:
//! * writes of `public/…` and `secret/…` text objects built from a small
//!   vocabulary (so most queries match many keys) plus a word unique to
//!   the key;
//! * deletes (a delete marker when versioned), and removal of a specific
//!   version, the current one included (an older version becomes current
//!   again);
//! * attaching and detaching a policy that lets user `reader` read
//!   `public/*`; user `nobody` has no policy;
//! * index passes, run at random so the index lags by any amount, and
//!   sometimes interrupted after a few marks;
//! * queries (text, vector and hybrid, sometimes with a prefix) as root,
//!   `reader` or `nobody`.
//!
//! Invariants:
//! * **Safety** (every query): each hit's key exists, is not deleted, its
//!   current version is the hit's version, and the caller may read it
//!   (root always; `reader` only `public/*` while the policy is attached;
//!   `nobody` never). The target is 0 such hits.
//! * **Completeness** (at the end, once passes have caught up): root finds
//!   every live key by its unique word, and nothing else under it.
//!
//! Graph (I3): contents link to other keys (`s3://docs/KEY`), some queries
//! expand their hits along the graph, and graph traversals (`neighbors`,
//! `path`, `subgraph`) run as the same users. Every object node returned
//! must be live, at its current version, and readable by the caller (so
//! is every expanded hit, as any hit); users without `s3:ListBucket` never
//! see a prefix node; and every `references` edge shown is in the current
//! content of the object it came from (an overwritten object's old links
//! are not followed).
//!
//! LLM graph and GNN (I4): a deterministic model names the first three
//! vocabulary words of each document as entities (budget-governed, on the
//! whole bucket; the budget runs out and is restored at random); traversals also start at entity nodes, and some requests
//! are `suggest` or rerank expansions with the GNN. Every `mentions` edge
//! shown must name a word in the object's *current* content (an
//! overwritten object's old extraction is not followed), and suggested
//! objects obey the object-node rule above.
//!
//! `--bug skip-recheck` turns off the query-time recheck against live
//! metadata and IAM, proving the checker sees stale and unauthorised hits.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use fs_core_io::{EntropyExt, block_on};
use fs_iam::{Status, User};
use fs_s3::handler::search::Embedder;
use fs_s3::{S3Config, S3Service};
use fs_store::{ChunkedBody, ObjectStore, PutOptions, StoreConfig, Versioning};
use serde_json::{Value, json};

/// The simulator's model: the first three distinct vocabulary words of the
/// document are its entities, chained as relations.
struct VocabLlm;

impl fs_s3::handler::ai::Llm for VocabLlm {
    fn model(&self) -> String {
        "vocab".into()
    }
    fn complete(&self, req: fs_s3::handler::ai::ChatRequest) -> fs_s3::handler::ai::LlmFuture {
        let text = req
            .messages
            .last()
            .map(|m| m.content.clone())
            .unwrap_or_default();
        let mut names: Vec<&str> = Vec::new();
        for w in text.split_whitespace() {
            if WORDS.contains(&w) && !names.contains(&w) && names.len() < 3 {
                names.push(w);
            }
        }
        let rel: Vec<Value> = names
            .windows(2)
            .map(|p| json!({"source": p[0], "target": p[1], "type": "near"}))
            .collect();
        let text = json!({"entities": names, "relations": rel}).to_string();
        Box::pin(async move {
            Ok(fs_s3::handler::ai::ChatResponse {
                text,
                prompt_tokens: 50,
                completion_tokens: 10,
            })
        })
    }
}

use crate::clock::SimClock;
use crate::disk::{FaultConfig, SimDisk};
use crate::rng::SimRng;

const BUCKET: &str = "docs";
const POLICY: &str = "pub-reader";
const WORDS: &[&str] = &[
    "river", "copper", "lantern", "orbit", "meadow", "falcon", "harbor", "violet", "granite",
    "ember", "tundra", "cobalt",
];

/// Event trace for debugging a seed: `FS_SIM_TRACE=1 fs-sim search --seed N`.
macro_rules! trace {
    ($($arg:tt)*) => {
        if std::env::var_os("FS_SIM_TRACE").is_some() {
            eprintln!($($arg)*);
        }
    };
}

/// Workload parameters.
#[derive(Debug, Clone)]
pub struct SearchOptions {
    /// Operations per seed.
    pub ops: u32,
    /// Keys under each of `public/` and `secret/`.
    pub keys: u32,
    /// Injected bug: queries skip the recheck.
    pub skip_recheck: bool,
}

impl Default for SearchOptions {
    fn default() -> Self {
        Self {
            ops: 200,
            keys: 5,
            skip_recheck: false,
        }
    }
}

/// Bugs `--bug` can inject.
pub const BUGS: &[&str] = &["skip-recheck"];

/// What a seed did.
#[derive(Debug, Clone, Default)]
pub struct SearchOutcome {
    /// Versions written.
    pub puts: u64,
    /// Deletes (markers or removals of the only version).
    pub deletes: u64,
    /// Specific versions removed.
    pub removed: u64,
    /// Policy attaches and detaches.
    pub policy_changes: u64,
    /// Index passes that did work.
    pub passes: u64,
    /// Queries run.
    pub queries: u64,
    /// Hits returned and checked.
    pub hits: u64,
    /// Candidates the server examined (rejected ones included).
    pub examined: u64,
    /// Queries answered while the index was behind the latest write.
    pub lagging: u64,
    /// Graph requests checked.
    pub graph: u64,
    /// Graph nodes and edges checked.
    pub graph_items: u64,
    /// Of those, `mentions` edges (from the LLM graph).
    pub mentions: u64,
}

/// A version in the model: its id and content (`None`: a delete marker).
type Version = (String, Option<String>);

/// The model: per key, its versions oldest first.
#[derive(Default)]
struct Model {
    keys: BTreeMap<String, Vec<Version>>,
    attached: bool,
}

impl Model {
    /// The key's current version and content, if it is live.
    fn current(&self, key: &str) -> Option<(&str, &str)> {
        let (vid, content) = self.keys.get(key)?.last()?;
        Some((vid.as_str(), content.as_deref()?))
    }
}

fn unique_word(key: &str) -> String {
    // Letters only (the tokenizer folds plurals and splits on digits).
    let n: u32 = key.bytes().map(u32::from).sum::<u32>() * 31 + key.len() as u32;
    let mut w = String::from("zq");
    let mut x = n;
    for _ in 0..6 {
        w.push(char::from(b'a' + (x % 26) as u8));
        x /= 26;
    }
    w.push_str(
        &key.replace(['/', '.'], "x")
            .replace(|c: char| c.is_ascii_digit(), "j"),
    );
    w
}

/// Runs one seed.
pub fn run(seed: u64, opts: &SearchOptions) -> Result<SearchOutcome, String> {
    let rng = SimRng::new(seed);
    let disks: Vec<SimDisk> = (0..4)
        .map(|_| SimDisk::new(rng.fork(), FaultConfig::CRASH_ONLY))
        .collect();
    let clock = Arc::new(SimClock::new());
    let store = Arc::new(
        block_on(ObjectStore::open(
            disks,
            clock.clone(),
            Arc::new(rng.fork()),
            StoreConfig::default(),
        ))
        .map_err(|e| format!("open: {e}"))?
        .0,
    );
    let svc = S3Service::new(
        store.clone(),
        ("root".into(), "rootsecret1".into()),
        clock.clone(),
        Arc::new(rng.fork()),
        S3Config::default(),
    )
    .map_err(|e| format!("service: {}", e.message))?
    .with_llm(Arc::new(VocabLlm));
    svc.search_skip_recheck_for_testing(opts.skip_recheck);

    let versioned = rng.gen_range(0, 3) != 0;
    store.create_bucket(BUCKET).map_err(|e| e.to_string())?;
    if versioned {
        store
            .set_versioning(BUCKET, Versioning::Enabled)
            .map_err(|e| e.to_string())?;
    }
    block_on(svc.search_enable(BUCKET, Embedder::Hash { dims: 32 }, None))
        .map_err(|e| format!("enable: {}", e.message))?;
    svc.ai_set_budget(
        BUCKET,
        fs_s3::handler::ai::Budget {
            tokens_per_day: 1 << 40,
            max_tokens_per_call: 1 << 20,
        },
    )
    .map_err(|e| format!("budget: {}", e.message))?;
    svc.aigraph_set_config(
        BUCKET,
        Some(&fs_s3::handler::aigraph::AiGraphConfig {
            prefixes: vec![String::new()],
            per_pass: rng.gen_range(1, 6),
            last_error: None,
        }),
    )
    .map_err(|e| format!("aigraph: {}", e.message))?;
    // The first build waits until every node marks the bucket.
    clock.advance(2 * fs_store::changes::REFRESH + Duration::from_secs(1));
    let doc = format!(
        r#"{{"Version":"2012-10-17","Statement":[{{"Effect":"Allow","Action":["s3:GetObject"],"Resource":["arn:aws:s3:::{BUCKET}/public/*"]}}]}}"#
    );
    let user = |name: &str| User {
        access_key: name.into(),
        secret_key: format!("{name}secret123"),
        status: Status::Enabled,
        policies: Vec::new(),
        canonical_id: format!("{:064x}", name.len()),
        display_name: name.into(),
        email: String::new(),
    };
    svc.iam_change(|d| {
        Ok(vec![
            d.set_policy(POLICY, &doc)?,
            d.add_user(user("reader"))?,
            d.add_user(user("nobody"))?,
        ])
    })
    .map_err(|e| format!("iam: {}", e.message))?;

    let keys: Vec<String> = (0..opts.keys)
        .flat_map(|i| [format!("public/k{i}.txt"), format!("secret/k{i}.txt")])
        .collect();
    let mut m = Model::default();
    let mut out = SearchOutcome::default();
    let mut dirty = false;

    let pass = |out: &mut SearchOutcome| {
        let worked = block_on(svc.search_pass());
        if worked {
            out.passes += 1;
        }
        worked
    };

    for _ in 0..opts.ops {
        clock.advance(Duration::from_millis(rng.gen_range(1, 400)));
        let key = &keys[rng.gen_range(0, keys.len() as u64) as usize];
        match rng.gen_range(0, 20) {
            0..=5 => {
                let n = rng.gen_range(3, 40) as usize;
                let mut words: Vec<&str> = (0..n)
                    .map(|_| WORDS[rng.gen_range(0, WORDS.len() as u64) as usize])
                    .collect();
                let u = unique_word(key);
                words.insert(rng.gen_range(0, n as u64 + 1) as usize, &u);
                let links: Vec<String> = (0..rng.gen_range(0, 3))
                    .map(|_| {
                        format!(
                            "s3://{BUCKET}/{}",
                            keys[rng.gen_range(0, keys.len() as u64) as usize]
                        )
                    })
                    .collect();
                for l in &links {
                    words.insert(rng.gen_range(0, words.len() as u64 + 1) as usize, l);
                }
                let content = words.join(" ");
                let put = block_on(store.put_object(
                    BUCKET,
                    key,
                    &mut ChunkedBody::whole(content.clone().into_bytes()),
                    PutOptions {
                        content_type: Some("text/plain".into()),
                        ..PutOptions::default()
                    },
                ))
                .map_err(|e| format!("put {key}: {e}"))?;
                let vid = match put.record.version_id.as_str() {
                    "" => "null".to_string(),
                    v => v.to_string(),
                };
                trace!("put {key} {vid}");
                let vs = m.keys.entry(key.clone()).or_default();
                if !versioned {
                    vs.clear();
                }
                vs.push((vid, Some(content)));
                out.puts += 1;
                dirty = true;
            }
            6..=7 => {
                if m.current(key).is_none() && !versioned {
                    continue;
                }
                let d = block_on(store.delete_version(BUCKET, key, None, false))
                    .map_err(|e| format!("delete {key}: {e}"))?;
                trace!("delete {key} -> {:?}", d.version_id);
                let vs = m.keys.entry(key.clone()).or_default();
                match d.version_id.filter(|_| versioned && d.delete_marker) {
                    Some(vid) => vs.push((vid, None)),
                    None => vs.clear(),
                }
                out.deletes += 1;
                dirty = true;
            }
            8 => {
                if !versioned {
                    continue;
                }
                let vs: Vec<String> = m
                    .keys
                    .get(key)
                    .map(|v| v.iter().map(|(id, _)| id.clone()).collect())
                    .unwrap_or_default();
                if vs.is_empty() {
                    continue;
                }
                // Mostly the newest (an older version becomes current).
                let i = if rng.gen_range(0, 2) == 0 {
                    vs.len() - 1
                } else {
                    rng.gen_range(0, vs.len() as u64) as usize
                };
                let vid = vs[i].clone();
                block_on(store.delete_version(BUCKET, key, Some(&vid), true))
                    .map_err(|e| format!("remove {key}@{vid}: {e}"))?;
                trace!("remove {key} {vid}");
                let mv = m.keys.entry(key.clone()).or_default();
                mv.remove(i);
                out.removed += 1;
                dirty = true;
            }
            9 => {
                let attach = !m.attached;
                svc.iam_change(|d| {
                    Ok(vec![d.attach(
                        &[POLICY.to_string()],
                        Some("reader"),
                        None,
                        attach,
                    )?])
                })
                .map_err(|e| format!("attach: {}", e.message))?;
                trace!("policy attached: {attach}");
                m.attached = attach;
                out.policy_changes += 1;
            }
            10..=12 => {
                if rng.gen_range(0, 5) == 0 {
                    // The model's budget runs out, or is restored: without
                    // it, changed objects keep no extraction for a while.
                    let on = rng.gen_range(0, 2) == 0;
                    svc.ai_set_budget(
                        BUCKET,
                        fs_s3::handler::ai::Budget {
                            tokens_per_day: if on { 1 << 40 } else { 0 },
                            max_tokens_per_call: 1 << 20,
                        },
                    )
                    .map_err(|e| format!("budget: {}", e.message))?;
                    trace!("budget {on}");
                }
                if rng.gen_range(0, 4) == 0 {
                    // A partial pass: the index lags part-way.
                    pass(&mut out);
                } else {
                    while pass(&mut out) {}
                    dirty = false;
                }
            }
            _ => {
                let who = ["", "root", "reader", "nobody"][rng.gen_range(0, 4) as usize];
                let who = if who.is_empty() { "root" } else { who };
                let q = if rng.gen_range(0, 3) == 0 {
                    unique_word(&keys[rng.gen_range(0, keys.len() as u64) as usize])
                } else {
                    (0..rng.gen_range(1, 4))
                        .map(|_| WORDS[rng.gen_range(0, WORDS.len() as u64) as usize])
                        .collect::<Vec<_>>()
                        .join(" ")
                };
                let mode = ["hybrid", "text", "vector"][rng.gen_range(0, 3) as usize];
                let mut req = json!({
                    "bucket": BUCKET,
                    "query": q,
                    "mode": mode,
                    "k": rng.gen_range(1, 2 * keys.len() as u64 + 2),
                });
                if rng.gen_range(0, 4) == 0 {
                    let prefix = ["public/", "secret/"][rng.gen_range(0, 2) as usize];
                    req["prefix"] = json!(prefix);
                }
                if rng.gen_range(0, 3) == 0 {
                    req["expand"] = match rng.gen_range(0, 3) {
                        0 => json!(true),
                        1 => json!({"hops": 2}),
                        _ => json!({"rerank": "gnn"}),
                    };
                }
                if rng.gen_range(0, 3) == 0 {
                    // A graph request instead.
                    let node = |rng: &SimRng| {
                        if rng.gen_range(0, 4) == 0 {
                            format!("e:{}", WORDS[rng.gen_range(0, WORDS.len() as u64) as usize])
                        } else {
                            format!("o:{}", keys[rng.gen_range(0, keys.len() as u64) as usize])
                        }
                    };
                    let (op, greq) = match rng.gen_range(0, 4) {
                        3 => (
                            "suggest",
                            json!({"bucket": BUCKET, "k": rng.gen_range(1, 6),
                                   "key": keys[rng.gen_range(0, keys.len() as u64) as usize]}),
                        ),
                        0 => ("neighbors", json!({"bucket": BUCKET, "node": node(&rng)})),
                        1 => (
                            "path",
                            json!({"bucket": BUCKET, "from": node(&rng), "to": node(&rng)}),
                        ),
                        _ => (
                            "subgraph",
                            json!({"bucket": BUCKET, "node": node(&rng),
                                   "depth": rng.gen_range(1, 4)}),
                        ),
                    };
                    let r = block_on(svc.graph_as(who, op, &greq))
                        .map_err(|e| format!("graph {op} {greq} as {who}: {}", e.message))?;
                    out.graph += 1;
                    check_graph(&m, who, op, &greq, &r, &mut out)?;
                    continue;
                }
                let r = block_on(svc.search_as(who, &req))
                    .map_err(|e| format!("query {req} as {who}: {}", e.message))?;
                out.queries += 1;
                if dirty {
                    out.lagging += 1;
                }
                check(&m, who, &req, &r, &mut out)?;
            }
        }
    }

    // Catch up, then every live key is found by its unique word.
    clock.advance(Duration::from_secs(1));
    while pass(&mut out) {}
    for key in &keys {
        let req = json!({"bucket": BUCKET, "query": unique_word(key), "mode": "text", "k": 5});
        let r = block_on(svc.search_as("root", &req))
            .map_err(|e| format!("final query: {}", e.message))?;
        check(&m, "root", &req, &r, &mut out)?;
        let found: Vec<&str> = r["hits"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|h| h["key"].as_str())
            .collect();
        let want: Vec<&str> = m.current(key).map(|_| key.as_str()).into_iter().collect();
        if found != want {
            return Err(format!(
                "completeness: the unique word of {key} finds {found:?}, expected {want:?} ({r})"
            ));
        }
    }
    Ok(out)
}

/// Checks every hit of a query against the model.
fn check(
    m: &Model,
    who: &str,
    req: &Value,
    r: &Value,
    out: &mut SearchOutcome,
) -> Result<(), String> {
    out.examined += r["examined"].as_u64().unwrap_or(0);
    let prefix = req["prefix"].as_str().unwrap_or("");
    for h in r["hits"].as_array().into_iter().flatten() {
        out.hits += 1;
        let key = h["key"].as_str().unwrap_or_default();
        let vid = h["versionId"].as_str().unwrap_or_default();
        let Some((cur, content)) = m.current(key) else {
            return Err(format!("{who} got a hit for deleted {key} ({req})"));
        };
        if cur != vid {
            return Err(format!(
                "{who} got stale {key}@{vid}, current is {cur} ({req})"
            ));
        }
        // The text shown is the current content's (an unversioned
        // overwrite keeps the version id).
        let snippet = h["snippet"].as_str().unwrap_or_default().trim_matches('…');
        if !content.contains(snippet) {
            return Err(format!(
                "{who} got stale content for {key}: {snippet:?} is not in {content:?} ({req})"
            ));
        }
        let allowed = match who {
            "root" => true,
            "reader" => m.attached && key.starts_with("public/"),
            _ => false,
        };
        if !allowed {
            return Err(format!(
                "{who} got unauthorised {key} (policy attached: {}) ({req})",
                m.attached
            ));
        }
        if !key.starts_with(prefix) {
            return Err(format!("{who} got {key} outside prefix {prefix:?}"));
        }
    }
    Ok(())
}

/// Checks a graph answer against the model.
fn check_graph(
    m: &Model,
    who: &str,
    op: &str,
    req: &Value,
    r: &Value,
    out: &mut SearchOutcome,
) -> Result<(), String> {
    let mut nodes: Vec<&Value> = Vec::new();
    // (from, to, kind, dir) as reported.
    let mut edges: Vec<(String, String, String)> = Vec::new();
    match op {
        "neighbors" => {
            nodes.extend(r.get("node").filter(|n| !n.is_null()));
            let from = r["node"]["id"].as_str().unwrap_or_default().to_string();
            for h in r["neighbors"].as_array().into_iter().flatten() {
                nodes.push(&h["node"]);
                let to = h["node"]["id"].as_str().unwrap_or_default().to_string();
                let (s, d) = if h["dir"] == "out" {
                    (from.clone(), to)
                } else {
                    (to, from.clone())
                };
                edges.push((s, d, h["kind"].as_str().unwrap_or_default().into()));
            }
        }
        "path" => {
            let p: Vec<&Value> = r["path"].as_array().into_iter().flatten().collect();
            for (i, step) in p.iter().enumerate() {
                nodes.push(&step["node"]);
                if i > 0 {
                    let from = p[i - 1]["node"]["id"]
                        .as_str()
                        .unwrap_or_default()
                        .to_string();
                    let to = step["node"]["id"].as_str().unwrap_or_default().to_string();
                    let (s, d) = if step["via"]["dir"] == "out" {
                        (from, to)
                    } else {
                        (to, from)
                    };
                    edges.push((
                        s,
                        d,
                        step["via"]["kind"].as_str().unwrap_or_default().into(),
                    ));
                }
            }
        }
        "suggest" => {
            nodes.extend(r.get("node").filter(|n| !n.is_null()));
            for s in r["suggestions"].as_array().into_iter().flatten() {
                nodes.push(&s["node"]);
            }
        }
        _ => {
            nodes.extend(r["nodes"].as_array().into_iter().flatten());
            for e in r["edges"].as_array().into_iter().flatten() {
                edges.push((
                    e["src"].as_str().unwrap_or_default().into(),
                    e["dst"].as_str().unwrap_or_default().into(),
                    e["kind"].as_str().unwrap_or_default().into(),
                ));
            }
        }
    }
    for n in nodes {
        out.graph_items += 1;
        let id = n["id"].as_str().unwrap_or_default();
        if let Some(key) = id.strip_prefix("o:") {
            let Some((cur, _)) = m.current(key) else {
                return Err(format!("graph {op}: {who} got deleted {key} ({req}) {r}"));
            };
            if n["versionId"].as_str() != Some(cur) {
                return Err(format!(
                    "graph {op}: {who} got {key}@{}, current is {cur} ({req})",
                    n["versionId"]
                ));
            }
            let allowed = match who {
                "root" => true,
                "reader" => m.attached && key.starts_with("public/"),
                _ => false,
            };
            if !allowed {
                return Err(format!(
                    "graph {op}: {who} got unauthorised {key} (attached: {}) ({req})",
                    m.attached
                ));
            }
        } else if id.starts_with("p:") && who != "root" {
            return Err(format!(
                "graph {op}: {who} may not list, got prefix {id} ({req})"
            ));
        }
    }
    for (src, dst, kind) in edges {
        out.graph_items += 1;
        if kind == "mentions" {
            out.mentions += 1;
            let (Some(s), Some(e)) = (src.strip_prefix("o:"), dst.strip_prefix("e:")) else {
                return Err(format!("graph {op}: a mentions edge {src} -> {dst}"));
            };
            let content = m.current(s).map(|(_, c)| c).unwrap_or_default();
            if !content.split_whitespace().any(|w| w == e) {
                return Err(format!(
                    "graph {op}: {who} followed {s} mentions {e}, not in {s}'s current content ({req}) {content:?}"
                ));
            }
            continue;
        }
        if kind != "references" {
            continue;
        }
        let (Some(s), Some(d)) = (src.strip_prefix("o:"), dst.strip_prefix("o:")) else {
            return Err(format!("graph {op}: a references edge {src} -> {dst}"));
        };
        let content = m.current(s).map(|(_, c)| c).unwrap_or_default();
        if !content
            .split_whitespace()
            .any(|w| w == format!("s3://{BUCKET}/{d}"))
        {
            return Err(format!(
                "graph {op}: {who} followed {s} -> {d}, which {s}'s current content does not link ({req}) {content:?}"
            ));
        }
    }
    Ok(())
}
