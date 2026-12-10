//! The structural graph (I3): edges between a bucket's objects, and the
//! traversals over them.
//!
//! **Nodes** are named by typed ids:
//! - `o:<key>` an object (its current version);
//! - `p:<prefix>` a prefix, ending in `/` (`p:` alone is the bucket);
//! - `v:<key>@<version id>` one version of an object;
//! - `t:<name>=<value>` an object tag;
//! - `e:<name>` an entity (named by the LLM graph, I4).
//!
//! **Edges** are *owned* by the object whose version produced them: the
//! indexer computes an object's edges with its chunks, and indexing a newer
//! version replaces them, as it replaces the chunks. Stored kinds:
//! - `references`: a link, path or `s3://` URL in the content that names
//!   another object of the bucket;
//! - `derived_from`: the object's `derived-from` metadata (lineage, which
//!   pipelines declare);
//! - `similar_to`: nearest objects by mean embedding, above a threshold
//!   (sparse: a few per object; undirected);
//! - `tagged`: the object to each of its tags' nodes;
//! - `mentions`, `relates`: object to entity and entity to entity (I4).
//!
//! Kinds derived when traversing, never stored: `contains` (the prefix
//! hierarchy, from the keys), `shares_tag` (two objects with a tag in
//! common: kept as object→tag edges so it stays sparse) and `version_of`
//! (from the live versions, added by the server).
//!
//! Nothing here checks permissions: every traversal takes an `access`
//! callback, which the server answers from live metadata and IAM, and a
//! node it hides is neither returned nor traversed through.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};

/// `references`.
pub const REFERENCES: &str = "references";
/// `derived_from`.
pub const DERIVED_FROM: &str = "derived_from";
/// `similar_to`.
pub const SIMILAR_TO: &str = "similar_to";
/// `tagged`.
pub const TAGGED: &str = "tagged";
/// `mentions` (object → entity).
pub const MENTIONS: &str = "mentions";
/// `relates` (entity → entity).
pub const RELATES: &str = "relates";
/// `contains` (derived).
pub const CONTAINS: &str = "contains";
/// `shares_tag` (derived).
pub const SHARES_TAG: &str = "shares_tag";
/// `version_of` (derived by the server).
pub const VERSION_OF: &str = "version_of";

/// Every kind a traversal may ask for.
pub const KINDS: &[&str] = &[
    REFERENCES,
    DERIVED_FROM,
    SIMILAR_TO,
    TAGGED,
    MENTIONS,
    RELATES,
    CONTAINS,
    SHARES_TAG,
    VERSION_OF,
];

/// Kinds followed by default (all but the version history).
pub const DEFAULT_KINDS: &[&str] = &[
    REFERENCES,
    DERIVED_FROM,
    SIMILAR_TO,
    TAGGED,
    MENTIONS,
    RELATES,
    CONTAINS,
    SHARES_TAG,
];

/// Most objects joined to one tag through `shares_tag`.
pub const MAX_TAG_FANOUT: usize = 64;
/// Most children listed for one prefix through `contains`.
pub const MAX_CHILDREN: usize = 256;

/// The node id of an object.
pub fn object(key: &str) -> String {
    format!("o:{key}")
}

/// The node id of a prefix (`""` is the bucket).
pub fn prefix(p: &str) -> String {
    format!("p:{p}")
}

/// The node id of a tag.
pub fn tag(name: &str, value: &str) -> String {
    format!("t:{name}={value}")
}

/// The node id of an entity (names are case-folded and trimmed).
pub fn entity(name: &str) -> String {
    let n: Vec<&str> = name.split_whitespace().collect();
    format!("e:{}", n.join(" ").to_lowercase())
}

/// The owner of the edges a language model extracted from `key` (a layer
/// beside the content's own edges: re-indexing the key drops it).
pub fn llm_owner(key: &str) -> String {
    format!("{key}{LLM_LAYER}")
}

/// Suffix of an LLM layer's owner.
pub const LLM_LAYER: &str = "\u{1}llm";

/// The object key an owner stands for (a layer's owner is its key's).
pub fn owner_key(owner: &str) -> &str {
    owner.strip_suffix(LLM_LAYER).unwrap_or(owner)
}

/// Most entities kept from one extraction.
pub const MAX_ENTITIES: usize = 32;
/// Most relations kept from one extraction.
pub const MAX_RELATIONS: usize = 48;
/// Longest entity name kept (characters).
pub const MAX_ENTITY_CHARS: usize = 80;

/// What a language model found in one object: named entities and the
/// relations between them.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Extraction {
    /// Entity names (case-folded, deduplicated).
    pub entities: Vec<String>,
    /// `(source, target, label)` between entities above.
    pub relations: Vec<(String, String, String)>,
}

fn clean_name(s: &str) -> Option<String> {
    let n: Vec<&str> = s.split_whitespace().collect();
    let n = n.join(" ").to_lowercase();
    let n: String = n.chars().filter(|c| !c.is_control()).collect();
    (!n.is_empty() && n.chars().count() <= MAX_ENTITY_CHARS).then_some(n)
}

/// Parses a model's answer: a JSON object (possibly inside a code fence or
/// prose) with `entities` (strings or `{name}`) and `relations`
/// (`{source, target, type|label}`). Invalid parts are dropped; relations
/// must join two listed entities. `None` if no JSON object is found.
pub fn parse_extraction(text: &str) -> Option<Extraction> {
    let start = text.find('{')?;
    let end = text.rfind('}')?;
    if end < start {
        return None;
    }
    let v: serde_json::Value = serde_json::from_str(&text[start..=end]).ok()?;
    let mut out = Extraction::default();
    for e in v["entities"].as_array().into_iter().flatten() {
        let name = e.as_str().or_else(|| e["name"].as_str());
        if let Some(n) = name.and_then(clean_name)
            && !out.entities.contains(&n)
            && out.entities.len() < MAX_ENTITIES
        {
            out.entities.push(n);
        }
    }
    for r in v["relations"].as_array().into_iter().flatten() {
        let get = |a: &str, b: &str| r[a].as_str().or_else(|| r[b].as_str()).and_then(clean_name);
        let (Some(s), Some(t)) = (get("source", "src"), get("target", "dst")) else {
            continue;
        };
        if s == t || !out.entities.contains(&s) || !out.entities.contains(&t) {
            continue;
        }
        let label = get("type", "label").unwrap_or_else(|| "related".into());
        let rel = (s, t, label);
        if !out.relations.contains(&rel) && out.relations.len() < MAX_RELATIONS {
            out.relations.push(rel);
        }
    }
    Some(out)
}

/// The edges of an extraction from `key`: the object `mentions` each
/// entity, and each relation `relates` its entities.
pub fn llm_edges(key: &str, model: &str, x: &Extraction) -> Vec<Edge> {
    let provenance = format!("llm:{model}");
    let o = object(key);
    let mut out: Vec<Edge> = x
        .entities
        .iter()
        .map(|e| Edge {
            src: o.clone(),
            dst: entity(e),
            kind: MENTIONS.into(),
            weight: 0.5,
            provenance: provenance.clone(),
        })
        .collect();
    out.extend(x.relations.iter().map(|(s, t, _)| Edge {
        src: entity(s),
        dst: entity(t),
        kind: RELATES.into(),
        weight: 0.5,
        provenance: provenance.clone(),
    }));
    out
}

/// The node id of an object version.
pub fn version(key: &str, version_id: &str) -> String {
    format!("v:{key}@{version_id}")
}

/// What a node id names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Node<'a> {
    /// An object, by key.
    Object(&'a str),
    /// A prefix (`""`: the bucket).
    Prefix(&'a str),
    /// A version: key and version id.
    Version(&'a str, &'a str),
    /// A tag: name and value.
    Tag(&'a str, &'a str),
    /// An entity.
    Entity(&'a str),
}

impl<'a> Node<'a> {
    /// Parses a node id.
    pub fn parse(id: &'a str) -> Option<Self> {
        let (t, rest) = id.split_at_checked(2)?;
        match t {
            "o:" if !rest.is_empty() => Some(Node::Object(rest)),
            "p:" if rest.is_empty() || rest.ends_with('/') => Some(Node::Prefix(rest)),
            "v:" => rest.rsplit_once('@').map(|(k, v)| Node::Version(k, v)),
            "t:" => rest.split_once('=').map(|(n, v)| Node::Tag(n, v)),
            "e:" if !rest.is_empty() => Some(Node::Entity(rest)),
            _ => None,
        }
    }

    /// The node's kind name.
    pub fn kind(&self) -> &'static str {
        match self {
            Node::Object(_) => "object",
            Node::Prefix("") => "bucket",
            Node::Prefix(_) => "prefix",
            Node::Version(..) => "version",
            Node::Tag(..) => "tag",
            Node::Entity(_) => "entity",
        }
    }
}

/// The prefix directly holding `key` (`""` at the top).
pub fn parent_prefix(key: &str) -> &str {
    let k = key.strip_suffix('/').unwrap_or(key);
    match k.rfind('/') {
        Some(i) => &key[..=i],
        None => "",
    }
}

/// A stored edge, owned by the object (key) whose content produced it.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Edge {
    /// Source node id.
    pub src: String,
    /// Destination node id.
    pub dst: String,
    /// Kind.
    pub kind: String,
    /// Weight in (0, 1].
    pub weight: f32,
    /// Where it came from: `content`, `metadata`, `knn`, `tags`, or
    /// `llm:<model>`.
    pub provenance: String,
}

/// Which way an edge was followed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Dir {
    /// From its source.
    Out,
    /// From its destination.
    In,
}

impl Dir {
    /// `out` or `in`.
    pub fn name(self) -> &'static str {
        match self {
            Dir::Out => "out",
            Dir::In => "in",
        }
    }
}

/// One step from a node.
#[derive(Debug, Clone, PartialEq)]
pub struct Hop {
    /// The node reached.
    pub node: String,
    /// The edge's kind.
    pub kind: String,
    /// The edge's weight.
    pub weight: f32,
    /// The way it was followed.
    pub dir: Dir,
    /// The object whose content the edge came from (none for derived
    /// edges): its version must still be current for the edge to count.
    pub owner: Option<String>,
}

/// Every stored edge of a bucket, by owner, source and destination.
#[derive(Debug, Clone, Default)]
pub struct Graph {
    owned: HashMap<String, Vec<Edge>>,
    out: HashMap<String, Vec<(String, usize)>>,
    inn: HashMap<String, Vec<(String, usize)>>,
    edges: usize,
}

impl Graph {
    /// An empty graph.
    pub fn new() -> Self {
        Self::default()
    }

    /// Stored edges.
    pub fn len(&self) -> usize {
        self.edges
    }

    /// Whether there are none.
    pub fn is_empty(&self) -> bool {
        self.edges == 0
    }

    /// The edges `owner` (an object key) produced.
    pub fn owned(&self, owner: &str) -> &[Edge] {
        self.owned.get(owner).map_or(&[], Vec::as_slice)
    }

    /// Every owner and its edges.
    pub fn all(&self) -> impl Iterator<Item = (&str, &[Edge])> {
        self.owned.iter().map(|(k, v)| (k.as_str(), v.as_slice()))
    }

    /// Replaces the edges `owner` produced (none: removes them).
    pub fn set(&mut self, owner: &str, edges: Vec<Edge>) {
        if let Some(old) = self.owned.remove(owner) {
            self.edges -= old.len();
            for e in &old {
                for (map, id) in [(&mut self.out, &e.src), (&mut self.inn, &e.dst)] {
                    if let Some(list) = map.get_mut(id) {
                        list.retain(|(o, _)| o != owner);
                        if list.is_empty() {
                            map.remove(id);
                        }
                    }
                }
            }
        }
        if edges.is_empty() {
            return;
        }
        for (i, e) in edges.iter().enumerate() {
            for (map, id) in [(&mut self.out, &e.src), (&mut self.inn, &e.dst)] {
                let list = map.entry(id.clone()).or_default();
                if !list.iter().any(|(o, j)| o == owner && *j == i) {
                    list.push((owner.to_string(), i));
                }
            }
        }
        self.edges += edges.len();
        self.owned.insert(owner.to_string(), edges);
    }

    /// Stored edges at `node`, both ways, of the given kinds.
    pub fn stored(&self, node: &str, kinds: &dyn Fn(&str) -> bool) -> Vec<Hop> {
        let mut out = Vec::new();
        for (map, dir) in [(&self.out, Dir::Out), (&self.inn, Dir::In)] {
            for (owner, i) in map.get(node).map_or(&[][..], Vec::as_slice) {
                let Some(e) = self.owned.get(owner).and_then(|v| v.get(*i)) else {
                    continue;
                };
                if !kinds(&e.kind) {
                    continue;
                }
                out.push(Hop {
                    node: if dir == Dir::Out {
                        e.dst.clone()
                    } else {
                        e.src.clone()
                    },
                    kind: e.kind.clone(),
                    weight: e.weight,
                    dir,
                    owner: Some(owner.clone()),
                });
            }
        }
        out
    }
}

/// Every step from `node`: stored edges, plus `contains` (from `keys`, the
/// bucket's indexed keys) and `shares_tag`. Each neighbour appears once per
/// kind and direction, with the highest weight.
pub fn adjacent(
    graph: &Graph,
    keys: &BTreeMap<String, impl Sized>,
    node: &str,
    kinds: &[&str],
) -> Vec<Hop> {
    let want = |k: &str| kinds.contains(&k);
    let mut hops = graph.stored(node, &|k| want(k));
    let parsed = Node::parse(node);
    if want(CONTAINS) {
        match parsed {
            Some(Node::Object(k)) => hops.push(Hop {
                node: prefix(parent_prefix(k)),
                kind: CONTAINS.into(),
                weight: 0.5,
                dir: Dir::In,
                owner: None,
            }),
            Some(Node::Prefix(p)) => {
                if !p.is_empty() {
                    hops.push(Hop {
                        node: prefix(parent_prefix(p)),
                        kind: CONTAINS.into(),
                        weight: 0.5,
                        dir: Dir::In,
                        owner: None,
                    });
                }
                let mut seen = HashSet::new();
                for k in keys
                    .range::<str, _>((std::ops::Bound::Included(p), std::ops::Bound::Unbounded))
                    .map(|(k, _)| k)
                    .take_while(|k| k.starts_with(p))
                {
                    let rest = &k[p.len()..];
                    let child = match rest.find('/') {
                        Some(i) => prefix(&k[..p.len() + i + 1]),
                        None => object(k),
                    };
                    if seen.insert(child.clone()) {
                        hops.push(Hop {
                            node: child,
                            kind: CONTAINS.into(),
                            weight: 0.5,
                            dir: Dir::Out,
                            owner: None,
                        });
                        if seen.len() >= MAX_CHILDREN {
                            break;
                        }
                    }
                }
            }
            _ => {}
        }
    }
    if want(SHARES_TAG) && matches!(parsed, Some(Node::Object(_))) {
        for t in graph.stored(node, &|k| k == TAGGED) {
            let mut n = 0;
            for o in graph.stored(&t.node, &|k| k == TAGGED) {
                if o.node != node && o.dir == Dir::In {
                    hops.push(Hop {
                        node: o.node,
                        kind: SHARES_TAG.into(),
                        weight: 0.6,
                        dir: Dir::Out,
                        owner: o.owner,
                    });
                    n += 1;
                    if n >= MAX_TAG_FANOUT {
                        break;
                    }
                }
            }
        }
    }
    // Symmetric kinds are reported as outgoing.
    for h in &mut hops {
        if h.kind == SIMILAR_TO || h.kind == SHARES_TAG {
            h.dir = Dir::Out;
        }
    }
    let mut best: HashMap<(String, String, Dir), usize> = HashMap::new();
    let mut out: Vec<Hop> = Vec::new();
    for h in hops {
        if h.node == node {
            continue;
        }
        let k = (h.node.clone(), h.kind.clone(), h.dir);
        match best.get(&k) {
            Some(&i) if out[i].weight >= h.weight => {}
            Some(&i) => out[i] = h,
            None => {
                best.insert(k, out.len());
                out.push(h);
            }
        }
    }
    out
}

/// What the caller may see of a node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Access {
    /// Not at all: neither returned nor traversed through.
    Hidden,
    /// The node, but not the edges its content produced (an object whose
    /// current version is not the one indexed).
    Stale,
    /// The node and its edges.
    Fresh,
}

/// Remembers each node's access for one request.
pub struct Checker<'a> {
    f: Box<dyn FnMut(&str) -> Access + 'a>,
    seen: HashMap<String, Access>,
}

impl std::fmt::Debug for Checker<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Checker").field("seen", &self.seen).finish()
    }
}

impl<'a> Checker<'a> {
    /// Wraps the server's check.
    pub fn new(f: impl FnMut(&str) -> Access + 'a) -> Self {
        Self {
            f: Box::new(f),
            seen: HashMap::new(),
        }
    }

    /// `node`'s access.
    pub fn check(&mut self, node: &str) -> Access {
        if let Some(a) = self.seen.get(node) {
            return *a;
        }
        let a = (self.f)(node);
        self.seen.insert(node.to_string(), a);
        a
    }

    /// Whether the hop may be taken: its node visible, and the object its
    /// edge came from (if any) current.
    pub fn allows(&mut self, h: &Hop) -> bool {
        if self.check(&h.node) == Access::Hidden {
            return false;
        }
        match &h.owner {
            None => true,
            Some(o) => self.check(&object(owner_key(o))) == Access::Fresh,
        }
    }

    /// Nodes checked so far.
    pub fn checked(&self) -> usize {
        self.seen.len()
    }
}

/// The visible steps from a visible node.
pub fn neighbors(
    adj: &dyn Fn(&str) -> Vec<Hop>,
    access: &mut Checker<'_>,
    node: &str,
    limit: usize,
) -> Vec<Hop> {
    if access.check(node) == Access::Hidden {
        return Vec::new();
    }
    let mut hops = adj(node);
    hops.sort_by(|a, b| b.weight.total_cmp(&a.weight).then(a.node.cmp(&b.node)));
    let mut out = Vec::new();
    for h in hops {
        if access.allows(&h) {
            out.push(h);
            if out.len() >= limit {
                break;
            }
        }
    }
    out
}

/// The shortest path (fewest hops) from `from` to `to` through visible
/// nodes, at most `max_depth` hops and `max_nodes` nodes examined: each
/// step is (node, the hop that reached it; none for `from`).
pub fn path(
    adj: &dyn Fn(&str) -> Vec<Hop>,
    access: &mut Checker<'_>,
    from: &str,
    to: &str,
    max_depth: usize,
    max_nodes: usize,
) -> Option<Vec<(String, Option<Hop>)>> {
    if access.check(from) == Access::Hidden || access.check(to) == Access::Hidden {
        return None;
    }
    if from == to {
        return Some(vec![(from.to_string(), None)]);
    }
    let mut prev: HashMap<String, (String, Hop)> = HashMap::new();
    let mut depth: HashMap<String, usize> = HashMap::from([(from.to_string(), 0)]);
    let mut queue = VecDeque::from([from.to_string()]);
    while let Some(n) = queue.pop_front() {
        let d = depth[&n];
        if d >= max_depth {
            continue;
        }
        let mut hops = adj(&n);
        hops.sort_by(|a, b| a.node.cmp(&b.node).then(b.weight.total_cmp(&a.weight)));
        for h in hops {
            if depth.contains_key(&h.node) || !access.allows(&h) {
                continue;
            }
            depth.insert(h.node.clone(), d + 1);
            prev.insert(h.node.clone(), (n.clone(), h.clone()));
            if h.node == to {
                let mut out = vec![(to.to_string(), Some(h))];
                let mut at = n.clone();
                while at != from {
                    let (p, hop) = prev[&at].clone();
                    out.push((at, Some(hop)));
                    at = p;
                }
                out.push((from.to_string(), None));
                out.reverse();
                return Some(out);
            }
            if depth.len() >= max_nodes {
                return None;
            }
            queue.push_back(h.node);
        }
    }
    None
}

/// A subgraph: visible nodes within `depth` hops of the seeds, at most
/// `max_nodes`, with the edges followed (from, hop).
pub fn subgraph(
    adj: &dyn Fn(&str) -> Vec<Hop>,
    access: &mut Checker<'_>,
    seeds: &[String],
    depth: usize,
    max_nodes: usize,
) -> (Vec<String>, Vec<(String, Hop)>) {
    let mut nodes: Vec<String> = Vec::new();
    let mut at: HashMap<String, usize> = HashMap::new();
    let mut queue = VecDeque::new();
    for s in seeds {
        if access.check(s) != Access::Hidden && !at.contains_key(s) && nodes.len() < max_nodes {
            at.insert(s.clone(), 0);
            nodes.push(s.clone());
            queue.push_back(s.clone());
        }
    }
    let mut edges = Vec::new();
    let mut seen_edges = HashSet::new();
    while let Some(n) = queue.pop_front() {
        let d = at[&n];
        if d >= depth {
            continue;
        }
        let mut hops = adj(&n);
        hops.sort_by(|a, b| b.weight.total_cmp(&a.weight).then(a.node.cmp(&b.node)));
        for h in hops {
            if !access.allows(&h) {
                continue;
            }
            if !at.contains_key(&h.node) {
                if nodes.len() >= max_nodes {
                    continue;
                }
                at.insert(h.node.clone(), d + 1);
                nodes.push(h.node.clone());
                queue.push_back(h.node.clone());
            }
            // Each edge once, whichever end it was found from.
            let (a, b) = if h.dir == Dir::Out {
                (n.clone(), h.node.clone())
            } else {
                (h.node.clone(), n.clone())
            };
            if seen_edges.insert((a, b, h.kind.clone())) {
                edges.push((n.clone(), h));
            }
        }
    }
    (nodes, edges)
}

/// How graph-expanded retrieval spreads scores.
#[derive(Debug, Clone)]
pub struct Expansion {
    /// Hops from the seeds (1 or 2).
    pub hops: usize,
    /// Kinds followed.
    pub kinds: Vec<String>,
    /// Each hop multiplies a score by this and the edge's weight.
    pub decay: f32,
    /// Most nodes reached from one node.
    pub fanout: usize,
}

impl Default for Expansion {
    fn default() -> Self {
        Self {
            hops: 1,
            kinds: [REFERENCES, DERIVED_FROM, SIMILAR_TO, SHARES_TAG, MENTIONS]
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
            decay: 0.5,
            fanout: 32,
        }
    }
}

/// One object reached by expansion.
#[derive(Debug, Clone, PartialEq)]
pub struct Expanded {
    /// Its key.
    pub key: String,
    /// Score, summed over every path from a seed.
    pub score: f32,
    /// The seed (key) of its strongest path.
    pub via: String,
    /// The first edge kind of that path.
    pub kind: String,
}

/// Spreading activation from scored seed objects (key, score): each hop
/// passes `score × weight × decay` to the next node; an object's score is
/// the sum over its paths. Entities and tags are passed through but only
/// objects are returned, seeds excluded, best first.
pub fn expand(
    adj: &dyn Fn(&str, &[&str]) -> Vec<Hop>,
    access: &mut Checker<'_>,
    seeds: &[(String, f32)],
    x: &Expansion,
) -> Vec<Expanded> {
    let kinds: Vec<&str> = x.kinds.iter().map(String::as_str).collect();
    // Entities and tags are stepping stones: follow their edges back too.
    let mut frontier: Vec<(String, f32, String, String)> = seeds
        .iter()
        .map(|(k, s)| (object(k), *s, k.clone(), String::new()))
        .collect();
    let seed_set: HashSet<String> = seeds.iter().map(|(k, _)| object(k)).collect();
    let mut acc: HashMap<String, (f32, f32, String, String)> = HashMap::new();
    for _ in 0..x.hops {
        let mut next: HashMap<String, (f32, String, String)> = HashMap::new();
        for (node, score, via, first) in &frontier {
            let mut hops = adj(node, &kinds);
            hops.sort_by(|a, b| b.weight.total_cmp(&a.weight).then(a.node.cmp(&b.node)));
            // The node's score is shared among its visible edges (a hub
            // passes little to each), as in personalised PageRank.
            let mut taken = Vec::new();
            for h in hops {
                if taken.len() >= x.fanout {
                    break;
                }
                if !access.allows(&h) {
                    continue;
                }
                taken.push(h);
            }
            let share = 1.0 / (taken.len().max(1) as f32).sqrt();
            for h in taken {
                if seed_set.contains(&h.node) {
                    continue;
                }
                let s = score * h.weight * x.decay * share;
                let kind = if first.is_empty() {
                    h.kind.clone()
                } else {
                    first.clone()
                };
                if h.node.starts_with("o:") {
                    let e = acc.entry(h.node.clone()).or_insert((
                        0.0,
                        0.0,
                        String::new(),
                        String::new(),
                    ));
                    e.0 += s;
                    if s > e.1 {
                        e.1 = s;
                        e.2.clone_from(via);
                        e.3.clone_from(&kind);
                    }
                }
                let n = next
                    .entry(h.node.clone())
                    .or_insert((0.0, via.clone(), kind.clone()));
                if s > n.0 {
                    *n = (s, via.clone(), kind);
                }
            }
        }
        frontier = next
            .into_iter()
            .map(|(n, (s, via, kind))| (n, s, via, kind))
            .collect();
        frontier.sort_by(|a, b| b.1.total_cmp(&a.1).then(a.0.cmp(&b.0)));
    }
    let mut out: Vec<Expanded> = acc
        .into_iter()
        .map(|(n, (score, _, via, kind))| Expanded {
            key: n[2..].to_string(),
            score,
            via,
            kind,
        })
        .collect();
    out.sort_by(|a, b| b.score.total_cmp(&a.score).then(a.key.cmp(&b.key)));
    out
}

/// Default cosine threshold for `similar_to` edges.
pub const SIMILAR_THRESHOLD: f32 = 0.6;
/// `similar_to` edges per object.
pub const SIMILAR_PER_OBJECT: usize = 3;

/// `similar_to` edges from `key` to its nearest objects (key, cosine) at
/// or above `threshold`, at most `k`, weighted by similarity.
pub fn similar_edges(key: &str, nearest: &[(String, f32)], threshold: f32, k: usize) -> Vec<Edge> {
    nearest
        .iter()
        .filter(|(n, c)| n != key && *c >= threshold)
        .take(k)
        .map(|(n, c)| Edge {
            src: object(key),
            dst: object(n),
            kind: SIMILAR_TO.into(),
            weight: c.clamp(0.0, 1.0),
            provenance: "knn".into(),
        })
        .collect()
}

/// A merged result: key, score, and (seed, edge kind) for an object that
/// came through expansion.
pub type Merged = (String, f32, Option<(String, String)>);

/// The score of rank `i` (from 0) in a ranking: `1 / (i + 1)`. Seeds and
/// hits are scored by rank, so that expansion behaves the same whatever
/// the ranker's own scale.
pub fn rank_score(i: usize) -> f32 {
    1.0 / (i as f32 + 1.0)
}

/// Merges ranked hits (best first) with expanded objects: a hit scores
/// [`rank_score`] of its rank, an expanded object its activation (added to
/// its hit score if it was a hit too); best first, at most `k`. Each
/// result is (key, score, the seed it came through and the edge kind, for
/// an object that was not a hit).
pub fn merge(hits: &[String], expanded: &[Expanded], k: usize) -> Vec<Merged> {
    let mut out: Vec<Merged> = hits
        .iter()
        .enumerate()
        .map(|(i, h)| (h.clone(), rank_score(i), None))
        .collect();
    let at: HashMap<String, usize> = out
        .iter()
        .enumerate()
        .map(|(i, (h, _, _))| (h.clone(), i))
        .collect();
    for e in expanded {
        match at.get(&e.key) {
            Some(&i) => out[i].1 += e.score,
            None => out.push((
                e.key.clone(),
                e.score,
                Some((e.via.clone(), e.kind.clone())),
            )),
        }
    }
    out.sort_by(|a, b| b.1.total_cmp(&a.1).then(a.0.cmp(&b.0)));
    out.truncate(k);
    out
}

// --- edges from content ---------------------------------------------------------

fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        let hex = b
            .get(i + 1..i + 3)
            .and_then(|h| std::str::from_utf8(h).ok())
            .and_then(|h| u8::from_str_radix(h, 16).ok());
        match (b[i], hex) {
            (b'%', Some(v)) => {
                out.push(v);
                i += 3;
            }
            (c, _) => {
                out.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8(out).unwrap_or_else(|_| s.to_string())
}

/// Resolves `target` (relative or absolute, `.`/`..` allowed) against the
/// prefix holding `from`; `None` if it climbs above the bucket.
pub fn resolve(from: &str, target: &str) -> Option<String> {
    let (base, rel) = match target.strip_prefix('/') {
        Some(t) => ("", t),
        None => (parent_prefix(from), target),
    };
    let mut parts: Vec<&str> = base.split('/').filter(|s| !s.is_empty()).collect();
    for seg in rel.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop()?;
            }
            s => parts.push(s),
        }
    }
    let joined = parts.join("/");
    (!joined.is_empty()).then_some(joined)
}

fn clean_target(t: &str) -> &str {
    let t = t
        .trim()
        .trim_matches(|c| c == '<' || c == '>' || c == '"' || c == '\'');
    let t = t.split(['#', '?']).next().unwrap_or("");
    // A Markdown link title: `(path "title")`.
    t.split_whitespace().next().unwrap_or("")
}

/// The keys of `bucket` that `text` (the content of `key`) refers to:
/// Markdown and HTML links, `s3://bucket/key` URLs, path-style URLs
/// (`http(s)://host/bucket/key`), and bare paths that `exists` knows.
/// Links to other buckets and to the object itself are dropped.
pub fn references(
    bucket: &str,
    key: &str,
    text: &str,
    exists: &dyn Fn(&str) -> bool,
) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut add = |k: String| {
        if k != key && !k.is_empty() && !out.contains(&k) {
            out.push(k);
        }
    };
    let from_url = |u: &str| -> Option<String> {
        if let Some(rest) = u.strip_prefix("s3://") {
            let (b, k) = rest.split_once('/')?;
            return (b == bucket).then(|| percent_decode(k));
        }
        let rest = u
            .strip_prefix("https://")
            .or_else(|| u.strip_prefix("http://"))?;
        let (_, path) = rest.split_once('/')?;
        let (b, k) = path.split_once('/')?;
        (b == bucket && !k.is_empty()).then(|| percent_decode(k))
    };
    let link = |raw: &str, add: &mut dyn FnMut(String)| {
        let t = clean_target(raw);
        if t.is_empty() || t.starts_with("mailto:") || t.starts_with("data:") {
            return;
        }
        if t.contains("://") {
            if let Some(k) = from_url(t) {
                add(k);
            }
        } else if let Some(k) = resolve(key, &percent_decode(t)) {
            add(k);
        }
    };
    // Markdown: ](target)
    let mut rest = text;
    while let Some(i) = rest.find("](") {
        let after = &rest[i + 2..];
        let end = after.find(')').unwrap_or(after.len());
        link(&after[..end], &mut add);
        rest = &after[end.min(after.len())..];
    }
    // HTML attributes.
    for attr in ["href=", "src="] {
        let mut rest = text;
        while let Some(i) = rest.find(attr) {
            let after = &rest[i + attr.len()..];
            let (q, body) = match after.chars().next() {
                Some(c @ ('"' | '\'')) => (Some(c), &after[1..]),
                _ => (None, after),
            };
            let end = match q {
                Some(c) => body.find(c).unwrap_or(body.len()),
                None => body
                    .find(|c: char| c.is_whitespace() || c == '>')
                    .unwrap_or(body.len()),
            };
            link(&body[..end], &mut add);
            rest = &body[end.min(body.len())..];
        }
    }
    // URLs and bare paths in running text.
    for word in text.split(|c: char| {
        c.is_whitespace()
            || matches!(
                c,
                '(' | ')' | '<' | '>' | '"' | '\'' | '[' | ']' | '`' | ',' | ';'
            )
    }) {
        let w = word.trim_end_matches(['.', ':', '!', '?']);
        if w.contains("://") {
            if let Some(k) = from_url(w.split(['#', '?']).next().unwrap_or("")) {
                add(k);
            }
        } else if w.contains('/') || w.contains('.') {
            if let Some(k) = resolve(key, w).filter(|k| exists(k)) {
                add(k);
            } else if exists(w) {
                add(w.to_string());
            }
        }
    }
    out
}

/// The keys named by an object's `derived-from` metadata: comma-separated
/// keys or `s3://` URLs of the same bucket.
pub fn derived_from(bucket: &str, value: &str) -> Vec<String> {
    value
        .split(',')
        .filter_map(|v| {
            let v = v.trim();
            if let Some(rest) = v.strip_prefix("s3://") {
                let (b, k) = rest.split_once('/')?;
                (b == bucket && !k.is_empty()).then(|| k.to_string())
            } else {
                (!v.is_empty()).then(|| v.trim_start_matches('/').to_string())
            }
        })
        .collect()
}

/// An object's stored edges, except `similar_to`: references, lineage and
/// tags.
pub fn content_edges(
    bucket: &str,
    key: &str,
    text: &str,
    derived: Option<&str>,
    tags: &[(String, String)],
    exists: &dyn Fn(&str) -> bool,
) -> Vec<Edge> {
    let src = object(key);
    let mut out = Vec::new();
    for k in references(bucket, key, text, exists) {
        out.push(Edge {
            src: src.clone(),
            dst: object(&k),
            kind: REFERENCES.into(),
            weight: 1.0,
            provenance: "content".into(),
        });
    }
    for k in derived.map(|d| derived_from(bucket, d)).unwrap_or_default() {
        if k != key {
            out.push(Edge {
                src: src.clone(),
                dst: object(&k),
                kind: DERIVED_FROM.into(),
                weight: 1.0,
                provenance: "metadata".into(),
            });
        }
    }
    for (n, v) in tags {
        out.push(Edge {
            src: src.clone(),
            dst: tag(n, v),
            kind: TAGGED.into(),
            weight: 1.0,
            provenance: "tags".into(),
        });
    }
    out
}

/// The mean of vectors (`None` if there are none), normalised.
pub fn mean_vector<'a>(vs: impl IntoIterator<Item = &'a [f32]>) -> Option<Vec<f32>> {
    let mut sum: Vec<f32> = Vec::new();
    let mut n = 0;
    for v in vs {
        if v.is_empty() {
            continue;
        }
        if sum.is_empty() {
            sum = vec![0.0; v.len()];
        }
        if v.len() != sum.len() {
            continue;
        }
        for (s, x) in sum.iter_mut().zip(v) {
            *s += x;
        }
        n += 1;
    }
    if n == 0 {
        return None;
    }
    let norm = sum.iter().map(|x| x * x).sum::<f32>().sqrt();
    if norm == 0.0 {
        return None;
    }
    Some(sum.into_iter().map(|x| x / norm).collect())
}

/// Cosine similarity of two normalised vectors.
pub fn cosine(a: &[f32], b: &[f32]) -> f32 {
    a.iter().zip(b).map(|(x, y)| x * y).sum()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keys(ks: &[&str]) -> BTreeMap<String, ()> {
        ks.iter().map(|k| ((*k).to_string(), ())).collect()
    }

    #[test]
    fn node_ids_parse() {
        assert_eq!(Node::parse("o:a/b.txt"), Some(Node::Object("a/b.txt")));
        assert_eq!(Node::parse("p:"), Some(Node::Prefix("")));
        assert_eq!(Node::parse("p:a/"), Some(Node::Prefix("a/")));
        assert_eq!(Node::parse("p:a"), None);
        assert_eq!(Node::parse("v:a@b@3"), Some(Node::Version("a@b", "3")));
        assert_eq!(Node::parse("t:team=x=y"), Some(Node::Tag("team", "x=y")));
        assert_eq!(entity("  Ada   Lovelace "), "e:ada lovelace");
        assert_eq!(Node::parse("x:1"), None);
        assert_eq!(parent_prefix("a/b/c"), "a/b/");
        assert_eq!(parent_prefix("a/b/"), "a/");
        assert_eq!(parent_prefix("c"), "");
    }

    #[test]
    fn references_are_found_and_resolved() {
        let have = |k: &str| matches!(k, "docs/setup.md" | "data/x.csv" | "top.txt");
        let text = "See [setup](./setup.md \"Setup\") and [api](../api/index.html#auth), \
                    <a href='/img/logo.png'>logo</a>, s3://b/raw/in.json and \
                    s3://other/nope, https://minio.local:9000/b/reports/q1%20final.pdf?x=1, \
                    https://example.com/somewhere/else, data/x.csv, ../top.txt. \
                    Also [self](guide.md) and mailto:x@y.z and [far](../../../x).";
        let r = references("b", "docs/guide.md", text, &have);
        assert_eq!(
            r,
            vec![
                "docs/setup.md",
                "api/index.html",
                "img/logo.png",
                "raw/in.json",
                "reports/q1 final.pdf",
                "data/x.csv",
                "top.txt",
            ]
        );
        assert_eq!(
            derived_from("b", "a.csv, s3://b/c/d.parquet, s3://z/q"),
            vec!["a.csv", "c/d.parquet"]
        );
    }

    fn sample() -> (Graph, BTreeMap<String, ()>) {
        let mut g = Graph::new();
        let tags = vec![("team".to_string(), "x".to_string())];
        g.set(
            "a",
            content_edges("b", "a", "[b](b) [c](c)", None, &tags, &|_| false),
        );
        g.set(
            "b",
            content_edges("b", "b", "", Some("d/e"), &tags, &|_| false),
        );
        g.set("c", content_edges("b", "c", "", None, &[], &|_| false));
        (g, keys(&["a", "b", "c", "d/e", "d/f"]))
    }

    fn all(_: &str) -> Access {
        Access::Fresh
    }

    #[test]
    fn adjacency_has_stored_and_derived_edges() {
        let (g, ks) = sample();
        assert_eq!(g.len(), 5);
        let hops = adjacent(&g, &ks, "o:a", KINDS);
        let names: Vec<(String, String, Dir)> = hops
            .iter()
            .map(|h| (h.node.clone(), h.kind.clone(), h.dir))
            .collect();
        assert!(names.contains(&("o:b".into(), REFERENCES.into(), Dir::Out)));
        assert!(names.contains(&("o:c".into(), REFERENCES.into(), Dir::Out)));
        assert!(names.contains(&("t:team=x".into(), TAGGED.into(), Dir::Out)));
        assert!(names.contains(&("o:b".into(), SHARES_TAG.into(), Dir::Out)));
        assert!(names.contains(&("p:".into(), CONTAINS.into(), Dir::In)));
        let b = adjacent(&g, &ks, "o:b", &[REFERENCES, DERIVED_FROM]);
        assert!(b.iter().any(|h| h.node == "o:a" && h.dir == Dir::In));
        assert!(
            b.iter()
                .any(|h| h.node == "o:d/e" && h.kind == DERIVED_FROM)
        );
        let root = adjacent(&g, &ks, "p:", &[CONTAINS]);
        let kids: Vec<&str> = root.iter().map(|h| h.node.as_str()).collect();
        assert_eq!(kids, vec!["o:a", "o:b", "o:c", "p:d/"]);
        // Replacing an owner's edges drops the old ones.
        let mut g = g;
        g.set("a", Vec::new());
        assert_eq!(g.len(), 2);
        assert!(adjacent(&g, &ks, "o:b", &[REFERENCES]).is_empty());
    }

    #[test]
    fn traversals_skip_hidden_nodes_and_stale_edges() {
        let (g, ks) = sample();
        let adj = |n: &str| adjacent(&g, &ks, n, DEFAULT_KINDS);
        let mut open = Checker::new(all);
        let p = path(&adj, &mut open, "o:a", "o:d/e", 4, 1000).expect("path");
        let ids: Vec<&str> = p.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(ids, vec!["o:a", "o:b", "o:d/e"]);
        // b hidden: the path goes through the prefixes instead.
        let mut no_b = Checker::new(|n: &str| {
            if n == "o:b" {
                Access::Hidden
            } else {
                Access::Fresh
            }
        });
        let p = path(&adj, &mut no_b, "o:a", "o:d/e", 4, 1000).expect("path");
        assert!(p.iter().all(|(n, _)| n != "o:b"));
        assert_eq!(p.len(), 4, "{p:?}");
        // b stale: its own edges (derived_from) do not count, a's do.
        let mut stale = Checker::new(|n: &str| {
            if n == "o:b" {
                Access::Stale
            } else {
                Access::Fresh
            }
        });
        let n = neighbors(&adj, &mut stale, "o:b", 100);
        assert!(n.iter().all(|h| h.kind != DERIVED_FROM));
        assert!(n.iter().any(|h| h.node == "o:a" && h.kind == REFERENCES));
        let mut hidden = Checker::new(|_: &str| Access::Hidden);
        assert!(neighbors(&adj, &mut hidden, "o:a", 100).is_empty());
        let (nodes, edges) = subgraph(&adj, &mut Checker::new(all), &["o:a".into()], 1, 100);
        assert!(nodes.contains(&"o:b".to_string()) && nodes.contains(&"t:team=x".to_string()));
        assert!(edges.iter().all(|(f, _)| f == "o:a"));
        let (nodes, _) = subgraph(&adj, &mut Checker::new(all), &["o:a".into()], 3, 3);
        assert_eq!(nodes.len(), 3);
    }

    #[test]
    fn expansion_scores_neighbours_of_the_seeds() {
        let (g, ks) = sample();
        let adj = |n: &str, k: &[&str]| adjacent(&g, &ks, n, k);
        let x = Expansion {
            hops: 2,
            ..Expansion::default()
        };
        let out = expand(&adj, &mut Checker::new(all), &[("a".into(), 1.0)], &x);
        let keys: Vec<&str> = out.iter().map(|e| e.key.as_str()).collect();
        assert_eq!(keys[..2], ["b", "c"]);
        assert!(keys.contains(&"d/e"), "{out:?}");
        assert!(out[0].score > out.last().map_or(0.0, |e| e.score));
        assert_eq!(out[0].via, "a");
        let mut no_c = Checker::new(|n: &str| {
            if n == "o:c" {
                Access::Hidden
            } else {
                Access::Fresh
            }
        });
        let out = expand(&adj, &mut no_c, &[("a".into(), 1.0)], &x);
        assert!(out.iter().all(|e| e.key != "c"));
    }

    #[test]
    fn llm_extraction_parses_and_owns_a_layer() {
        let x = parse_extraction(
            "Here you go:\n```json\n{\"entities\": [\"Ada  Lovelace\", {\"name\": \"Analytical Engine\"}, \"ada lovelace\", \"\"],\n\"relations\": [{\"source\": \"Ada Lovelace\", \"target\": \"analytical engine\", \"type\": \"programmed\"}, {\"source\": \"Ada Lovelace\", \"target\": \"Babbage\"}, {\"source\": \"ada lovelace\", \"target\": \"ada lovelace\"}]}\n```",
        )
        .expect("parsed");
        assert_eq!(x.entities, vec!["ada lovelace", "analytical engine"]);
        assert_eq!(
            x.relations,
            vec![(
                "ada lovelace".into(),
                "analytical engine".into(),
                "programmed".into()
            )]
        );
        assert!(parse_extraction("no json here").is_none());
        let edges = llm_edges("notes/ada.md", "m", &x);
        assert_eq!(edges.len(), 3);
        assert!(edges.iter().all(|e| e.provenance == "llm:m"));
        assert_eq!(owner_key(&llm_owner("a/b")), "a/b");
        assert_eq!(owner_key("a/b"), "a/b");
        let mut g = Graph::new();
        g.set("notes/ada.md", Vec::new());
        g.set(&llm_owner("notes/ada.md"), edges);
        let hops = g.stored(&entity("analytical engine"), &|_| true);
        assert!(
            hops.iter()
                .any(|h| h.owner.as_deref().map(owner_key) == Some("notes/ada.md"))
        );
    }
}
