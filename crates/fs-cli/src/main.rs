//! `fsc`: the Flashscribe client. Command names follow MinIO's `mc`, so
//! moving a script over means replacing `mc` with `fsc`:
//!
//! ```text
//! fsc alias set local http://127.0.0.1:9000 ACCESS SECRET
//! fsc admin user add local alice alice-secret
//! fsc admin policy attach local readwrite --user alice
//! ```
//!
//! Aliases live in `~/.fsc/config.json` (or `$FSC_CONFIG_DIR`, or
//! `--config-dir DIR`), and `FSC_HOST_<ALIAS>=http://ACCESS:SECRET@host:port`
//! overrides one (`MC_HOST_<alias>` works too). Add `--json` for
//! machine-readable output.
//!
//! MinIO init scripts run unchanged with `mc` replaced by `fsc`: mc's global
//! flags (`--quiet`, `--insecure`, `--config-dir`, ...) are accepted, `local`
//! is `http://localhost:9000` unless defined, `alias set` checks the server
//! is up (as mc does; `--api` skips the check), and the older command forms
//! that compose files still use (`config host add`, `policy set`,
//! `admin policy set ... user=NAME`, `ilm add --expiry-days`) map to the
//! current ones.

mod bench;
mod cmds;
mod mcp;
mod migrate;
mod minio_iam;
mod ops;
mod sts;
mod update;
mod yaml;

use fs_client::sign;

use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};

const USAGE: &str = "usage: fsc [--json] <command>   (fsc --version)

  ls [--recursive] [--versions] ALIAS[/BUCKET[/PREFIX]]   list buckets and objects
  mb [--with-lock] [--with-versioning] [--region R] [--ignore-existing] ALIAS/BUCKET
  rb [--force] ALIAS/BUCKET                 remove a bucket (--force: and everything in it)
  cp | mv [--recursive] [--attr K=V;...] SOURCE... TARGET   local <-> remote <-> remote
  cat ALIAS/BUCKET/KEY...                   print objects
  pipe ALIAS/BUCKET/KEY                     upload stdin
  rm [--recursive --force] [--versions] [--version-id ID] ALIAS/BUCKET/KEY
  stat [--version-id ID] ALIAS/BUCKET[/KEY]
  du [--versions] ALIAS/BUCKET[/PREFIX]
  mirror [--overwrite] [--remove] [--dry-run] SOURCE TARGET
  share download [--expire 7d] ALIAS/BUCKET/KEY   presigned URL
  tag set|list|remove ALIAS/BUCKET[/KEY] [k=v&k2=v2]
  version enable|suspend|info ALIAS/BUCKET
  anonymous set none|download|upload|public ALIAS/BUCKET[/PREFIX] | anonymous get ...
  retention set [--default] [--bypass] MODE VALIDITY ALIAS/BUCKET[/KEY] | retention info ...
  legalhold set|clear|info ALIAS/BUCKET/KEY
  encrypt set sse-s3 ALIAS/BUCKET | encrypt set sse-kms KEY ALIAS/BUCKET | encrypt info|clear ALIAS/BUCKET
  ilm export|import ALIAS/BUCKET | ilm rule add|ls|rm ...
  event add ALIAS/BUCKET ARN [--event put,delete,get] [--prefix P] [--suffix S]
  event ls ALIAS/BUCKET | event rm ALIAS/BUCKET [ARN] [--force]
  watch [--events put,delete,get] [--prefix P] [--suffix S] ALIAS[/BUCKET]   stream events
  ping ALIAS
  ready ALIAS                               wait until the server is ready (`fsc ready local`: health checks)
  bench ALIAS[,ALIAS...]/BUCKET [--duration 30s] [--concurrency 16] [--size 1MiB] [--objects 100]
        [--mix get=60,stat=15,put=20,delete=5] [--retry-hosts]   mixed load (warp-style), GETs verified
  quota set ALIAS/BUCKET --size 1GiB       hard quota on a bucket's size
  quota info ALIAS/BUCKET | quota clear ALIAS/BUCKET

  migrate [--bucket B]... [--parallel N] [--iam] [--no-configs] [--dry-run] [--state FILE] SOURCE TARGET
                                            copy buckets, versions, tags, retention, metadata (resumable);
                                            SOURCE and TARGET are aliases or http://ACCESS:SECRET@host:port

  alias set ALIAS URL ACCESSKEY SECRETKEY [--ca FILE] [--session-token TOKEN] [--api S3v4]
                                            save a server alias after checking the server answers
                                            (--ca: extra CA to trust; --api: skip the check, as mc)
  alias list | ls                           list aliases
  alias remove | rm ALIAS                   forget an alias

  admin info ALIAS                          server information
  admin telemetry show ALIAS                the exact anonymous usage report (sent only if opted in)
  admin trace ALIAS [--errors] [--api NAME] [--bucket B] [--prefix P] [--method M] [--min 100ms]
                    [--internal] [--node URL]   live requests on every node, until interrupted
  admin speedtest [object] ALIAS [--size 64MiB] [--concurrent 32] [--duration 10s] [--node URL]
                                            PUT and GET throughput, every node at once
  admin speedtest drive ALIAS [--size 1GiB] [--block 4MiB] [--serial] [--node URL]
                                            write and read throughput of each drive
  admin profile ALIAS [--duration 10s] [--frequency 99] [--out DIR] [--node URL]
                                            CPU profile of every node (pprof files)
  admin heal ALIAS [--deep]                 run a heal pass now
  admin prometheus generate ALIAS           print a Prometheus scrape config
  admin cluster status ALIAS                nodes and ranges of the cluster
  admin cluster pool add ALIAS              add the nodes waiting to join as a new pool
  admin update ALIAS [--url URL --sha256 HEX | --base RELEASE-URL]   rolling upgrade, one node at a time
  admin update rollback ALIAS               put every node back on its previous binary
  admin pool list ALIAS                     pools, erasure sets, free space, jobs
  admin decommission start|cancel ALIAS POOL | admin decommission status ALIAS
                                            move a pool's objects to the other pools
  admin rebalance start|stop|status ALIAS   even out free space across pools
  admin cluster token ALIAS [--expire 24h]  a join token for a new node
  admin cluster kv put|get|ls ALIAS ...     the cluster's key-value store (checks)
  admin iam export ALIAS FILE | admin iam import ALIAS FILE   all IAM records (root only;
                                            import also takes MinIO's `mc admin cluster iam export` zip)
  admin cutover set ALIAS/BUCKET SOURCE-ALIAS [--source-bucket B] [--no-copy-on-read]
  admin cutover clear ALIAS/BUCKET | admin cutover status ALIAS
                                            serve not-yet-migrated objects from the old server

  admin user add ALIAS ACCESSKEY SECRETKEY [--canonical-id ID] [--display-name NAME] [--email EMAIL]
  admin user remove | rm ALIAS ACCESSKEY
  admin user enable | disable ALIAS ACCESSKEY
  admin user list | ls ALIAS
  admin user info ALIAS ACCESSKEY
  admin user svcacct add ALIAS USER [--access-key AK] [--secret-key SK] [--policy FILE]
                                    [--name NAME] [--description TEXT] [--expiry-ms MS]
  admin user svcacct list | ls ALIAS USER
  admin user svcacct remove | rm ALIAS ACCESSKEY
  admin user svcacct info ALIAS ACCESSKEY

  admin policy create ALIAS NAME FILE
  admin policy remove | rm ALIAS NAME
  admin policy list | ls ALIAS
  admin policy info ALIAS NAME
  admin policy attach | detach ALIAS POLICY [POLICY...] (--user USER | --group GROUP)

  admin group add ALIAS GROUP MEMBER [MEMBER...]
  admin group remove | rm ALIAS GROUP [MEMBER...]
  admin group enable | disable ALIAS GROUP
  admin group list | ls ALIAS
  admin group info ALIAS GROUP

  replicate add ALIAS/BUCKET --remote-bucket ALIAS2/BUCKET2 [--sync] [--prefix P] [--priority N]
        [--replicate delete,delete-marker,existing-objects]   replicate a bucket (versioning on both)
  replicate ls | status ALIAS/BUCKET        targets, rules and queued changes
  replicate rm ALIAS/BUCKET --arn ARN | replicate resync ALIAS/BUCKET --arn ARN
  admin replicate reroll-salt ALIAS        new version-order salt (if two sites share one)
  admin replicate add ALIAS1 ALIAS2 [ALIAS3...]   site replication: every bucket, its configuration
        and IAM on every site, objects replicated both ways (site names are the alias names)
  admin replicate info | status ALIAS      the group, and changes queued per site
  admin replicate resync ALIAS             send this site's buckets, IAM and objects again
  admin replicate rm ALIAS                 end site replication (on every site)
  sts assume-role ALIAS [--duration S] [--policy FILE] [--save NEW]   temporary credentials
  sts web-identity URL TOKEN | sts ldap URL USER PASSWORD | sts certificate URL --cert F --key F
                                           ... from an OpenID token, LDAP login or client certificate
  idp info ALIAS                           the identity providers and policy agent configured
  idp ldap policy attach|detach ALIAS POLICY... --user DN|--group DN   policies for LDAP identities
  idp ldap policy ls ALIAS
  admin sts ls ALIAS | admin sts revoke ALIAS ACCESSKEY   temporary credentials issued
  admin kms status ALIAS | admin kms key create ALIAS NAME | admin kms key list ALIAS [PREFIX]
  admin kms key status ALIAS [NAME]        the KMS, its keys, and whether a key works
  batch generate ALIAS replicate|expire|keyrotate|reencrypt   a job file to fill in (MinIO's format)
  batch start ALIAS FILE                   run a job (YAML or JSON; MinIO job files work)
  batch ls | status ALIAS [ID] | cancel ALIAS ID | rm ALIAS ID   jobs and their progress
  index enable ALIAS/BUCKET [--rows-per-file N]   keep the bucket's versions in an Iceberg metadata table
  index disable | rebuild ALIAS/BUCKET     stop and remove the table, or reconcile it with the metadata
  index status ALIAS[/BUCKET]              tables, rows, lag behind changes, pending changes
  index catalog ALIAS                      how to query the tables (Iceberg REST catalog; DuckDB, Spark)
  search enable ALIAS/BUCKET [--embedder hash|http --endpoint URL --model NAME --dims N] [--max-object-bytes N]
                                                 index the bucket's objects for search (text and vectors)
  search disable|rebuild ALIAS/BUCKET           stop search (removes the index) | reconcile it with the bucket
  search status ALIAS[/BUCKET]                   index progress: keys, chunks, lag, pending changes
  search query ALIAS/BUCKET WORDS [--mode hybrid|text|vector] [-k N] [--prefix P] [--min-seq SEQ]
               [--expand [--hops 1|2] [--rerank gnn]]
                                                 search; every hit is one the caller may read now
                                                 (--expand: add objects linked to the top hits;
                                                  --rerank gnn: order them by the learned link model)
  graph neighbors ALIAS/BUCKET/KEY [--kind K]... [--limit N]
                                                 an object's links, lineage, similar objects, tags...
  graph path ALIAS/BUCKET FROM_KEY TO_KEY [--kind K]... [--max-depth N]
                                                 the shortest chain of edges between two objects
  graph subgraph ALIAS/BUCKET/KEY [--depth N] [--kind K]... [--limit N]
                                                 the objects and edges around one (JSON with --json)
  graph llm enable ALIAS/BUCKET PREFIX... [--per-pass N]
                                                 a language model names the entities and relations in
                                                 the objects under PREFIX (empty = all); budget-governed
  graph llm disable ALIAS/BUCKET | graph llm status ALIAS[/BUCKET]
  graph suggest ALIAS/BUCKET/KEY [-k N]          objects the learned link model (GNN) predicts are
                                                 related to KEY but not yet linked; near duplicates
  search audit ALIAS [BUCKET]                    recent queries and their results (hash-chained)
  ai prompt ALIAS/BUCKET/KEY QUESTION [--version-id V] [--max-tokens N]
                                                 ask the model about one object you may read
  ai remember ALIAS/BUCKET NAMESPACE TEXT [--tag T]... [--importance 0..1]   store an agent memory
  ai recall ALIAS/BUCKET NAMESPACE QUERY [-k N] [--min-seq SEQ]   the most relevant memories
  ai forget ALIAS/BUCKET/KEY                     delete a memory
  ai consolidate ALIAS/BUCKET NAMESPACE [--older-than-days D] [--delete-originals]
                                                 merge memories into one (derived-from lineage)
  ai budget ALIAS/BUCKET --tokens-per-day N [--max-tokens-per-call N]   the bucket's token budget
  ai status ALIAS[/BUCKET]                       the model, budgets and today's usage
  mcp ALIAS                                      the MCP server over stdio, as the alias's user (for MCP clients)";

#[derive(Clone)]
struct Alias {
    url: String,
    access_key: String,
    secret_key: String,
    /// Extra CA certificate (PEM) to trust, e.g. the one `flashscribe up` made.
    ca_file: Option<String>,
    /// The session token of temporary credentials.
    session_token: Option<String>,
}

/// An HTTP agent trusting the public roots plus the alias's CA, if any.
fn agent(a: &Alias) -> Result<ureq::Agent, String> {
    if a.url.starts_with("https:") && INSECURE.swap(false, std::sync::atomic::Ordering::Relaxed) {
        eprintln!(
            "fsc: --insecure is accepted but certificates are still verified; trust a CA with --ca or FSC_CA_FILE"
        );
    }
    let ca = a
        .ca_file
        .clone()
        .or_else(|| std::env::var("FSC_CA_FILE").ok());
    fs_client::agent(ca.as_deref())
}

/// `--config-dir DIR` (mc's global flag), when given.
static CONFIG_DIR: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();

/// mc's `--insecure`, when given (accepted; certificates are still checked).
static INSECURE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

fn config_path() -> PathBuf {
    if let Some(d) = CONFIG_DIR.get() {
        return d.join("config.json");
    }
    let dir = std::env::var_os("FSC_CONFIG_DIR").map_or_else(
        || PathBuf::from(std::env::var_os("HOME").unwrap_or_else(|| ".".into())).join(".fsc"),
        PathBuf::from,
    );
    dir.join("config.json")
}

fn load_config() -> Value {
    std::fs::read(config_path())
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_else(|| json!({"version": "1", "aliases": {}}))
}

fn save_config(cfg: &Value) -> Result<(), String> {
    let p = config_path();
    if let Some(d) = p.parent() {
        std::fs::create_dir_all(d).map_err(|e| format!("{}: {e}", d.display()))?;
    }
    let tmp = p.with_extension("json.tmp");
    std::fs::write(&tmp, serde_json::to_vec_pretty(cfg).unwrap_or_default())
        .map_err(|e| format!("{}: {e}", tmp.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
    }
    std::fs::rename(&tmp, &p).map_err(|e| format!("{}: {e}", p.display()))
}

fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%'
            && i + 2 < b.len()
            && let Ok(v) = u8::from_str_radix(&s[i + 1..i + 3], 16)
        {
            out.push(v);
            i += 3;
            continue;
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// `scheme://ACCESS:SECRET@host[:port]` as an alias (`what` names its source
/// in errors).
fn alias_from_url(what: &str, v: &str) -> Result<Alias, String> {
    let (scheme, rest) = v
        .split_once("://")
        .ok_or_else(|| format!("{what} must look like http://ACCESS:SECRET@host:port"))?;
    let (creds, host) = rest
        .rsplit_once('@')
        .ok_or_else(|| format!("{what} has no credentials (http://ACCESS:SECRET@host:port)"))?;
    let (ak, sk) = creds
        .split_once(':')
        .ok_or_else(|| format!("{what} credentials must be ACCESS:SECRET"))?;
    Ok(Alias {
        url: format!("{scheme}://{}", host.trim_end_matches('/')),
        access_key: percent_decode(ak),
        secret_key: percent_decode(sk),
        ca_file: None,
        session_token: None,
    })
}

/// How to name an alias in output and file names: a URL given in its place
/// is shown as its host, never with its credentials.
pub(crate) fn alias_label(name: &str) -> String {
    match name.split_once("://") {
        Some((_, rest)) => rest
            .rsplit_once('@')
            .map_or(rest, |(_, h)| h)
            .trim_end_matches('/')
            .to_string(),
        None => name.to_string(),
    }
}

fn alias(name: &str) -> Result<Alias, String> {
    // A URL with credentials in place of an alias name, so one command
    // needs no `alias set` first: `fsc migrate http://a:b@old:9000 http://c:d@new:9000`.
    if name.starts_with("http://") || name.starts_with("https://") {
        return alias_from_url("a server URL", name);
    }
    let fsc_name = format!("FSC_HOST_{}", name.replace('-', "_"));
    // mc's `MC_HOST_<alias>`, as MinIO compose files set it.
    let mc_name = format!("MC_HOST_{name}");
    let found = std::env::var(&fsc_name)
        .map(|v| (fsc_name.clone(), v))
        .or_else(|_| std::env::var(&mc_name).map(|v| (mc_name.clone(), v)));
    if let Ok((env_name, v)) = found {
        return alias_from_url(&env_name, &v);
    }
    let cfg = load_config();
    let Some(a) = cfg["aliases"].get(name) else {
        if name == "local" {
            return Ok(local_alias());
        }
        return Err(format!(
            "no alias {name}; add one with `fsc alias set {name} URL ACCESSKEY SECRETKEY`"
        ));
    };
    Ok(Alias {
        url: a["url"].as_str().unwrap_or_default().to_string(),
        access_key: a["accessKey"].as_str().unwrap_or_default().to_string(),
        secret_key: a["secretKey"].as_str().unwrap_or_default().to_string(),
        ca_file: a["caFile"].as_str().map(str::to_string),
        session_token: a["sessionToken"].as_str().map(str::to_string),
    })
}

/// mc's predefined `local` alias: this machine's port 9000, with the root
/// credentials when the environment has them (as in the server's container,
/// so `fsc ready local` works as a health check).
fn local_alias() -> Alias {
    let var = |names: &[&str]| {
        names
            .iter()
            .find_map(|n| std::env::var(n).ok().filter(|v| !v.is_empty()))
            .unwrap_or_default()
    };
    Alias {
        url: "http://localhost:9000".into(),
        access_key: var(&["FLASHSCRIBE_ROOT_USER", "MINIO_ROOT_USER"]),
        secret_key: var(&["FLASHSCRIBE_ROOT_PASSWORD", "MINIO_ROOT_PASSWORD"]),
        ca_file: None,
        session_token: None,
    }
}

/// Whether `name` is an alias (configured, from the environment, or `local`).
pub(crate) fn is_alias(name: &str) -> bool {
    alias(name).is_ok()
}

/// As `mc alias set` without `--api`: a signed `GET ?location` on a bucket
/// that does not exist must get an S3 answer, NoSuchBucket or AccessDenied
/// (a key without that right). No answer, a key or signature the server
/// rejects, or 5xx while it is starting is an error, so
/// `until fsc alias set ...; do sleep 1; done` waits for the server.
fn check_alias(a: &Alias) -> Result<(), String> {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let c = fs_client::Client::new(agent(a)?, &a.url, &a.access_key, &a.secret_key)
        .with_session_token(a.session_token.clone());
    let probe = format!("probe-bsign-{:x}", nanos % (1 << 48));
    match c.call(
        "GET",
        &probe,
        "",
        &[("location", "")],
        &[],
        fs_client::Body::Empty,
    ) {
        Ok(_) => Ok(()),
        Err(e) if matches!(e.code.as_str(), "NoSuchBucket" | "AccessDenied") => Ok(()),
        Err(e) if e.status == 0 => Err(format!(
            "unable to initialize new alias: cannot reach {}: {}",
            a.url, e.message
        )),
        Err(e) => Err(format!(
            "unable to initialize new alias from the provided credentials: {e}"
        )),
    }
}

/// Older mc command forms that MinIO compose files still use, rewritten to
/// the current ones.
fn legacy(words: &[&str]) -> Option<Vec<String>> {
    let v = |w: &[&str]| Some(w.iter().map(ToString::to_string).collect());
    match words {
        // `mc config host add ALIAS URL AK SK` (before `mc alias`).
        ["config", "host", "add", rest @ ..] => v(&[&["alias", "set"], rest].concat()),
        ["config", "host", "remove" | "rm", rest @ ..] => v(&[&["alias", "rm"], rest].concat()),
        ["config", "host", "list" | "ls", rest @ ..] => v(&[&["alias", "ls"], rest].concat()),
        // `mc policy` became `mc anonymous`.
        [
            "policy",
            sub @ ("set" | "set-json" | "get" | "get-json" | "list" | "links"),
            rest @ ..,
        ] => v(&[&["anonymous", sub], rest].concat()),
        // `mc admin policy set ALIAS POLICY[,POLICY] user=NAME|group=NAME`.
        ["admin", "policy", sub @ ("set" | "unset"), al, policy, who] => {
            let (kind, name) = who.split_once('=')?;
            let flag = match kind {
                "user" => "--user",
                "group" => "--group",
                _ => return None,
            };
            let verb = if *sub == "set" { "attach" } else { "detach" };
            let mut out = vec!["admin", "policy", verb, al];
            out.extend(policy.split(','));
            out.extend([flag, name]);
            v(&out)
        }
        // `mc ilm add --expiry-days N` (before `mc ilm rule add`).
        ["ilm", "add", rest @ ..] => {
            let mut out = vec!["ilm".to_string(), "rule".into(), "add".into()];
            for w in rest {
                let (flag, inline) = w.split_once('=').map_or((*w, None), |(f, x)| (f, Some(x)));
                let flag = match flag {
                    "--expiry-days" => "--expire-days",
                    "--noncurrentversion-expiration-days" => "--noncurrent-expire-days",
                    "--transition-days" => "--transition-days",
                    "--storage-class" => "--transition-tier",
                    "--noncurrentversion-transition-days" => "--noncurrent-transition-days",
                    "--noncurrentversion-transition-storage-class" => {
                        "--noncurrent-transition-tier"
                    }
                    f => f,
                };
                out.push(inline.map_or_else(|| flag.to_string(), |x| format!("{flag}={x}")));
            }
            Some(out)
        }
        _ => None,
    }
}

/// Takes mc's global flags out of `args`, wherever they are.
fn global_flags(args: &[String]) -> Result<Vec<String>, String> {
    let mut out = Vec::with_capacity(args.len());
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--quiet" | "-q" | "--no-color" | "--disable-pager" | "--debug" | "--dp"
            | "--resolve-ipv4" => {}
            "--insecure" => INSECURE.store(true, std::sync::atomic::Ordering::Relaxed),
            "--config-dir" | "-C" => {
                let d = it.next().ok_or_else(|| format!("{a} needs a directory"))?;
                let _ = CONFIG_DIR.set(PathBuf::from(d));
            }
            s if s.starts_with("--config-dir=") => {
                let _ = CONFIG_DIR.set(PathBuf::from(&s["--config-dir=".len()..]));
            }
            _ => out.push(a.clone()),
        }
    }
    Ok(out)
}

/// `fsc ready ALIAS`: wait until the server says it is ready.
fn ready(name: &str, json_out: bool) -> Result<(), String> {
    let a = alias(name)?;
    let c = fs_client::Client::new(agent(&a)?, &a.url, &a.access_key, &a.secret_key);
    let mut said = false;
    loop {
        if matches!(c.probe("/minio/health/cluster"), Ok(200)) {
            print(json_out, &json!({"alias": name, "healthy": true}), |_| {
                format!("The cluster '{name}' is ready")
            });
            return Ok(());
        }
        if !said && !json_out {
            println!("Waiting for the cluster to be ready...");
            said = true;
        }
        std::thread::sleep(std::time::Duration::from_secs(1));
    }
}

/// Calls the admin API.
fn admin(
    a: &Alias,
    method: &str,
    op: &str,
    query: &[(&str, &str)],
    body: Option<&Value>,
) -> Result<Value, String> {
    let r = admin_response(a, method, op, query, body)?;
    let text = r.into_string().map_err(|e| e.to_string())?;
    Ok(serde_json::from_str(&text).unwrap_or(Value::String(text)))
}

/// Calls the admin API; the response, unread (for streams).
fn admin_response(
    a: &Alias,
    method: &str,
    op: &str,
    query: &[(&str, &str)],
    body: Option<&Value>,
) -> Result<ureq::Response, String> {
    api_response(
        a,
        method,
        &format!("/flashscribe/admin/v1/{op}"),
        query,
        body,
    )
}

/// Calls one of the server's JSON APIs at `path`, signed.
fn api_response(
    a: &Alias,
    method: &str,
    path: &str,
    query: &[(&str, &str)],
    body: Option<&Value>,
) -> Result<ureq::Response, String> {
    let url = a.url.trim_end_matches('/');
    let host = url
        .split_once("://")
        .map_or(url, |(_, h)| h)
        .split('/')
        .next()
        .unwrap_or_default()
        .to_string();
    let q: Vec<(String, String)> = query
        .iter()
        .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
        .collect();
    let bytes = body
        .map(|b| serde_json::to_vec(b).unwrap_or_default())
        .unwrap_or_default();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let extra: Vec<(String, String)> = a
        .session_token
        .iter()
        .map(|t| ("x-amz-security-token".to_string(), t.clone()))
        .collect();
    let headers = sign::sign_service(
        "s3",
        method,
        &host,
        path,
        &q,
        &extra,
        &bytes,
        &a.access_key,
        &a.secret_key,
        "us-east-1",
        now,
    );
    let qs = q
        .iter()
        .map(|(k, v)| {
            format!(
                "{}={}",
                sign::uri_encode(k, true),
                sign::uri_encode(v, true)
            )
        })
        .collect::<Vec<_>>()
        .join("&");
    let full = if qs.is_empty() {
        format!("{url}{path}")
    } else {
        format!("{url}{path}?{qs}")
    };
    let mut req = agent(a)?.request(method, &full);
    for (k, v) in &headers {
        if k != "host" {
            req = req.set(k, v);
        }
    }
    let resp = if bytes.is_empty() {
        req.call()
    } else {
        req.set("content-type", "application/json")
            .send_bytes(&bytes)
    };
    match resp {
        Ok(r) => Ok(r),
        Err(ureq::Error::Status(code, r)) => {
            let text = r.into_string().unwrap_or_default();
            let msg = text
                .split("<Message>")
                .nth(1)
                .and_then(|m| m.split("</Message>").next())
                .map_or_else(|| text.clone(), str::to_string);
            Err(format!("server returned {code}: {msg}"))
        }
        Err(e) => Err(format!("cannot reach {url}: {e}")),
    }
}

/// Positional arguments and `(flag, value)` options.
type Parsed = (Vec<String>, Vec<(String, String)>);

/// Splits `--flag value` options from positional arguments.
fn split_flags(args: &[String], flags: &[&str], switches: &[&str]) -> Result<Parsed, String> {
    let mut pos = Vec::new();
    let mut opts = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if let Some(name) = a.strip_prefix("--") {
            let (name, inline) = name
                .split_once('=')
                .map_or((name, None), |(n, v)| (n, Some(v.to_string())));
            if switches.contains(&name) {
                opts.push((name.to_string(), "true".into()));
            } else if flags.contains(&name) {
                let v = match inline {
                    Some(v) => v,
                    None => {
                        i += 1;
                        args.get(i)
                            .cloned()
                            .ok_or_else(|| format!("--{name} needs a value"))?
                    }
                };
                opts.push((name.to_string(), v));
            } else {
                return Err(format!("unknown option --{name}"));
            }
        } else {
            pos.push(a.clone());
        }
        i += 1;
    }
    Ok((pos, opts))
}

fn opt<'a>(opts: &'a [(String, String)], name: &str) -> Option<&'a str> {
    opts.iter()
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.as_str())
}

fn need(pos: &[String], n: usize) -> Result<(), String> {
    if pos.len() < n {
        Err(format!("missing arguments\n\n{USAGE}"))
    } else {
        Ok(())
    }
}

fn print(json_out: bool, v: &Value, text: impl FnOnce(&Value) -> String) {
    use std::io::Write;
    // A reader that stops early (`| head`, `| grep -q`) is not an error.
    let mut out = std::io::stdout().lock();
    let _ = if json_out {
        writeln!(out, "{}", serde_json::to_string(v).unwrap_or_default())
    } else {
        let t = text(v);
        if t.is_empty() {
            Ok(())
        } else {
            writeln!(out, "{t}")
        }
    };
}

/// The text output of `fsc ai prompt|remember|recall|forget|consolidate`.
fn ai_text(op: &str, v: &Value) -> String {
    let s = |k: &str| v[k].as_str().unwrap_or_default().to_string();
    match op {
        "prompt" => format!(
            "{}\n\n({} v{}, {} passages, {}+{} tokens)",
            s("answer").trim(),
            s("key"),
            s("versionId"),
            v["passages"].as_array().map_or(0, Vec::len),
            v["usage"]["promptTokens"],
            v["usage"]["completionTokens"]
        ),
        "remember" => format!("Remembered as `{}`.", s("key")),
        "forget" => format!("Forgot `{}`.", s("key")),
        "recall" => {
            let list = v["memories"].as_array().cloned().unwrap_or_default();
            if list.is_empty() {
                return "Nothing recalled.".into();
            }
            list.iter()
                .map(|m| {
                    format!(
                        "{:.3} {} {}",
                        m["score"].as_f64().unwrap_or(0.0),
                        m["key"].as_str().unwrap_or_default(),
                        m["text"].as_str().unwrap_or_default()
                    )
                })
                .collect::<Vec<_>>()
                .join("\n")
        }
        _ if v["consolidated"] == true => format!(
            "{} memories merged into `{}` ({} deleted).",
            v["sources"].as_array().map_or(0, Vec::len),
            s("key"),
            v["deleted"].as_array().map_or(0, Vec::len)
        ),
        _ => format!("Nothing consolidated: {}.", s("reason")),
    }
}

/// One line about a batch job.
fn batch_line(j: &Value) -> String {
    let n = |k: &str| j[k].as_u64().unwrap_or(0);
    format!(
        "{:<28} {:<10} {:<9} {} objects, {} bytes, {} failed",
        j["id"].as_str().unwrap_or_default(),
        j["type"].as_str().unwrap_or_default(),
        j["status"].as_str().unwrap_or_default(),
        n("objects"),
        n("bytes"),
        n("failed")
    )
}

/// A job file to fill in.
fn batch_template(kind: &str) -> Result<&'static str, String> {
    Ok(match kind {
        "replicate" => {
            r#"replicate:
  apiVersion: v1
  # One side is this server (no endpoint), the other a remote S3 service.
  source:
    bucket: BUCKET
    prefix: PREFIX          # optional
    # endpoint: "https://HOST:PORT"
    # credentials:
    #   accessKey: ACCESS-KEY
    #   secretKey: SECRET-KEY
  target:
    bucket: BUCKET
    prefix: PREFIX          # optional
    endpoint: "https://HOST:PORT"
    credentials:
      accessKey: ACCESS-KEY
      secretKey: SECRET-KEY
  flags:
    filter:
      # newerThan: "7d"     # written within the last 7 days
      # olderThan: "7d"
      # createdAfter: "2024-01-01T00:00:00Z"
      # createdBefore: "2024-01-01T00:00:00Z"
      # tags:
      #   - key: "name"
      #     value: "pick*"  # globs
      # metadata:
      #   - key: "content-type"
      #     value: "image/*"
"#
        }
        "expire" => {
            r#"expire:
  apiVersion: v1
  bucket: BUCKET
  prefix: PREFIX            # optional
  rules:
    # Objects (their latest version): without purge.retainVersions, deleted
    # as a DELETE would (a delete marker in a versioned bucket); with it,
    # every version but the newest N is removed.
    - type: object
      name: "*.log"         # optional glob
      olderThan: 7d
      # createdBefore: "2024-01-01T00:00:00Z"
      # tags:
      #   - key: "name"
      #     value: "pick*"
      # metadata:
      #   - key: "content-type"
      #     value: "image/*"
      # size:
      #   lessThan: 10MiB
      #   greaterThan: 1MiB
      # purge:
      #   retainVersions: 0
    # Keys whose latest version is a delete marker: every version goes.
    - type: deleted
      olderThan: 30d
"#
        }
        "keyrotate" => {
            r#"keyrotate:
  apiVersion: v1
  bucket: BUCKET
  prefix: PREFIX            # optional
  encryption:
    type: sse-kms           # sse-s3 or sse-kms
    key: KEY-NAME           # the KMS key to rewrap under (sse-kms)
  flags:
    filter:
      # newerThan: "7d"
      # olderThan: "7d"
      # tags:
      #   - key: "name"
      #     value: "pick*"
"#
        }
        "reencrypt" => {
            r#"# Rewrites SSE-S3 and SSE-KMS objects stored in the older,
# unauthenticated encryption format in the current one, in place.
reencrypt:
  apiVersion: v1
  bucket: BUCKET
  prefix: PREFIX            # optional
  flags:
    filter:
      # newerThan: "7d"
      # olderThan: "7d"
      # tags:
      #   - key: "name"
      #     value: "pick*"
"#
        }
        _ => return Err(format!("{kind}: replicate, expire, keyrotate or reencrypt")),
    })
}

fn strs(v: &Value) -> Vec<String> {
    v.as_array()
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

fn run(args: &[String]) -> Result<(), String> {
    let json_out = args.iter().any(|a| a == "--json");
    let args: Vec<String> = args.iter().filter(|a| *a != "--json").cloned().collect();
    let args = global_flags(&args)?;
    let words: Vec<&str> = args.iter().map(String::as_str).collect();
    if let Some(mut new) = legacy(&words) {
        if json_out {
            new.push("--json".into());
        }
        return run(&new);
    }
    if let ["ready", name, ..] = words.as_slice() {
        // `--cluster-read`, `--maintenance`: one server is the cluster here.
        return ready(name.split('/').next().unwrap_or(name), json_out);
    }
    if matches!(words.as_slice(), ["--version" | "-v"]) {
        println!("fsc {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }
    if let Some((&"bench", rest)) = words.split_first() {
        return bench::run(rest, json_out);
    }
    if let ["admin", "profile", rest @ ..] = words.as_slice() {
        return ops::profile(rest, json_out);
    }
    if let ["admin", "speedtest", rest @ ..] = words.as_slice() {
        return ops::speedtest(rest, json_out);
    }
    if let ["admin", "trace", rest @ ..] = words.as_slice() {
        return ops::trace(rest, json_out);
    }
    if let ["admin", "update", rest @ ..] = words.as_slice() {
        return update::run(rest, json_out);
    }
    if sts::run(&words, json_out)?.is_some() {
        return Ok(());
    }
    if let Some((cmd, rest)) = words.split_first()
        && cmds::run(cmd, rest, json_out)?.is_some()
    {
        return Ok(());
    }
    let ok = |msg: String| {
        print(json_out, &json!({"status": "success"}), |_| msg);
    };
    match words.as_slice() {
        ["alias", "set", name, url, ak, sk, rest @ ..] => {
            let (mut ca, mut token, mut api) = (None, None, None);
            let mut it = rest.iter();
            while let Some(arg) = it.next() {
                let (flag, v) = match arg.split_once('=') {
                    Some((f, v)) => (f, v),
                    None => (
                        *arg,
                        *it.next().ok_or_else(|| format!("{arg} needs a value"))?,
                    ),
                };
                match flag {
                    // mc's signature version and bucket lookup style: S3v4
                    // and either style are what this client does.
                    "--api" => api = Some(v.to_string()),
                    "--path" => {}
                    "--ca" => {
                        ca = Some(
                            std::fs::canonicalize(v)
                                .map_err(|e| format!("{v}: {e}"))?
                                .display()
                                .to_string(),
                        );
                    }
                    "--session-token" => token = Some(v.to_string()),
                    _ => return Err(format!("unknown argument {flag}")),
                }
            }
            if api.is_none() {
                check_alias(&Alias {
                    url: url.to_string(),
                    access_key: ak.to_string(),
                    secret_key: sk.to_string(),
                    ca_file: ca.clone(),
                    session_token: token.clone(),
                })?;
            }
            let mut cfg = load_config();
            cfg["aliases"][*name] = json!({"url": url, "accessKey": ak, "secretKey": sk, "api": "s3v4", "path": "auto"});
            if let Some(c) = ca {
                cfg["aliases"][*name]["caFile"] = json!(c);
            }
            if let Some(t) = token {
                cfg["aliases"][*name]["sessionToken"] = json!(t);
            }
            save_config(&cfg)?;
            ok(format!("Added `{name}` successfully."));
            Ok(())
        }
        ["alias", "list" | "ls"] => {
            let cfg = load_config();
            print(json_out, &cfg["aliases"], |a| {
                a.as_object()
                    .map(|m| {
                        m.iter()
                            .map(|(n, v)| {
                                format!(
                                    "{n}\n  URL       : {}\n  AccessKey : {}",
                                    v["url"].as_str().unwrap_or(""),
                                    v["accessKey"].as_str().unwrap_or("")
                                )
                            })
                            .collect::<Vec<_>>()
                            .join("\n")
                    })
                    .unwrap_or_default()
            });
            Ok(())
        }
        ["alias", "remove" | "rm", name] => {
            let mut cfg = load_config();
            let removed = cfg["aliases"].as_object_mut().and_then(|m| m.remove(*name));
            if removed.is_none() {
                return Err(format!("no alias {name}"));
            }
            save_config(&cfg)?;
            ok(format!("Removed `{name}` successfully."));
            Ok(())
        }
        ["migrate", rest @ ..] => migrate::run(rest, json_out),
        ["admin", "cutover", "set", target, source, rest @ ..] => {
            let (name, bucket) = target.split_once('/').ok_or("usage: fsc admin cutover set ALIAS/BUCKET SOURCE-ALIAS [--source-bucket B] [--no-copy-on-read]")?;
            let src = alias(source)?;
            let mut remote = json!({
                "endpoint": src.url, "accessKey": src.access_key, "secretKey": src.secret_key,
                "caFile": src.ca_file, "copyOnRead": !rest.contains(&"--no-copy-on-read"),
            });
            if let Some(i) = rest.iter().position(|a| *a == "--source-bucket") {
                remote["sourceBucket"] =
                    json!(rest.get(i + 1).ok_or("--source-bucket needs a value")?);
            }
            admin(
                &alias(name)?,
                "POST",
                "cutover/set",
                &[],
                Some(&json!({"bucket": bucket, "remote": remote})),
            )?;
            ok(format!(
                "Bucket `{bucket}` on `{name}` now reads missing objects from `{source}`. Run `fsc migrate {source} {name} --bucket {bucket}` to copy the rest, then `fsc admin cutover clear {target}`."
            ));
            Ok(())
        }
        ["replicate", "add", target, rest @ ..] => {
            let (name, bucket) = target.split_once('/').ok_or(
                "usage: fsc replicate add ALIAS/BUCKET --remote-bucket ALIAS2/BUCKET2 [...]",
            )?;
            let mut remote = None;
            let (mut sync, mut prefix, mut priority) = (false, String::new(), 1i64);
            let mut what = "delete,delete-marker,existing-objects".to_string();
            let mut it = rest.iter();
            while let Some(a) = it.next() {
                let mut val = || {
                    it.next()
                        .map(|v| v.to_string())
                        .ok_or(format!("{a} needs a value"))
                };
                match *a {
                    "--remote-bucket" => remote = Some(val()?),
                    "--sync" => sync = true,
                    "--prefix" => prefix = val()?,
                    "--priority" => {
                        priority = val()?.parse().map_err(|_| "--priority is a number")?
                    }
                    "--replicate" => what = val()?,
                    other => return Err(format!("unknown flag {other}")),
                }
            }
            let remote = remote.ok_or("--remote-bucket ALIAS2/BUCKET2 is required")?;
            let (rname, rbucket) = remote
                .split_once('/')
                .ok_or("--remote-bucket is ALIAS/BUCKET")?;
            let (src, dst) = (alias(name)?, alias(rname)?);
            let v = admin(
                &src,
                "POST",
                "replication/target/add",
                &[],
                Some(
                    &json!({"bucket": bucket, "endpoint": dst.url, "accessKey": dst.access_key,
                             "secretKey": dst.secret_key, "targetBucket": rbucket, "sync": sync}),
                ),
            )?;
            let arn = v["arn"].as_str().unwrap_or_default().to_string();
            let c =
                fs_client::Client::new(agent(&src)?, &src.url, &src.access_key, &src.secret_key);
            let existing = c
                .text(
                    "GET",
                    bucket,
                    "",
                    &[("replication", "")],
                    &[],
                    fs_client::Body::Empty,
                )
                .unwrap_or_default();
            let flag = |w: &str| {
                if what.split(',').any(|x| x.trim() == w) {
                    "Enabled"
                } else {
                    "Disabled"
                }
            };
            let rule = format!(
                "<Rule><ID>{id}</ID><Status>Enabled</Status><Priority>{priority}</Priority><Filter><Prefix>{prefix}</Prefix></Filter><DeleteMarkerReplication><Status>{dm}</Status></DeleteMarkerReplication><DeleteReplication><Status>{d}</Status></DeleteReplication><ExistingObjectReplication><Status>{e}</Status></ExistingObjectReplication><Destination><Bucket>{arn}</Bucket></Destination></Rule>",
                id = arn.rsplit(':').nth(1).unwrap_or("rule"),
                prefix = cmds::xml_escape(&prefix),
                dm = flag("delete-marker"),
                d = flag("delete"),
                e = flag("existing-objects"),
            );
            let doc = match existing.find("</ReplicationConfiguration>") {
                Some(i) if existing.contains("<Rule>") => {
                    format!("{}{rule}</ReplicationConfiguration>", &existing[..i])
                }
                _ => format!(
                    "<ReplicationConfiguration><Role></Role>{rule}</ReplicationConfiguration>"
                ),
            };
            c.call(
                "PUT",
                bucket,
                "",
                &[("replication", "")],
                &[],
                fs_client::Body::Bytes(doc.into_bytes()),
            )
            .map_err(|e| e.to_string())?;
            let mut msg = format!("Replication of `{target}` to `{remote}` added ({arn}).");
            if flag("existing-objects") == "Enabled" {
                let r = admin(
                    &src,
                    "POST",
                    "replication/resync",
                    &[],
                    Some(&json!({"bucket": bucket, "arn": arn})),
                )?;
                msg.push_str(&format!(
                    " {} existing version(s) queued.",
                    r["queued"].as_u64().unwrap_or(0)
                ));
            }
            ok(msg);
            Ok(())
        }
        ["replicate", "ls" | "status", target] => {
            let (name, bucket) = target
                .split_once('/')
                .ok_or("usage: fsc replicate ls ALIAS/BUCKET")?;
            let a = alias(name)?;
            let v = admin(
                &a,
                "GET",
                "replication/target/list",
                &[("bucket", bucket)],
                None,
            )?;
            let c = fs_client::Client::new(agent(&a)?, &a.url, &a.access_key, &a.secret_key);
            let rules = c
                .text(
                    "GET",
                    bucket,
                    "",
                    &[("replication", "")],
                    &[],
                    fs_client::Body::Empty,
                )
                .unwrap_or_default();
            print(
                json_out,
                &json!({"targets": v["targets"], "configuration": rules}),
                |v| {
                    let mut out = String::new();
                    for t in v["targets"].as_array().cloned().unwrap_or_default() {
                        out.push_str(&format!(
                            "{}  -> {}/{}  {}  pending {}\n",
                            t["arn"].as_str().unwrap_or(""),
                            t["endpoint"].as_str().unwrap_or(""),
                            t["bucket"].as_str().unwrap_or(""),
                            if t["sync"].as_bool() == Some(true) {
                                "sync"
                            } else {
                                "async"
                            },
                            t["pending"].as_u64().unwrap_or(0)
                        ));
                    }
                    if out.is_empty() {
                        format!("`{target}` is not replicated.")
                    } else {
                        out.trim_end().to_string()
                    }
                },
            );
            Ok(())
        }
        ["replicate", "queue", target] => {
            let (name, bucket) = target
                .split_once('/')
                .ok_or("usage: fsc replicate queue ALIAS/BUCKET")?;
            let v = admin(
                &alias(name)?,
                "GET",
                "replication/queue",
                &[("bucket", bucket)],
                None,
            )?;
            print(json_out, &v, |v| {
                v["tasks"]
                    .as_array()
                    .cloned()
                    .unwrap_or_default()
                    .iter()
                    .map(|t| {
                        format!(
                            "{} {} {} {}",
                            t["op"].as_str().unwrap_or(""),
                            t["key"].as_str().unwrap_or(""),
                            t["versionId"].as_str().unwrap_or(""),
                            t["arn"].as_str().unwrap_or("")
                        )
                    })
                    .collect::<Vec<_>>()
                    .join("\n")
            });
            Ok(())
        }
        ["replicate", "rm", target, "--arn", arn] => {
            let (name, bucket) = target
                .split_once('/')
                .ok_or("usage: fsc replicate rm ALIAS/BUCKET --arn ARN")?;
            let a = alias(name)?;
            let c = fs_client::Client::new(agent(&a)?, &a.url, &a.access_key, &a.secret_key);
            let existing = c
                .text(
                    "GET",
                    bucket,
                    "",
                    &[("replication", "")],
                    &[],
                    fs_client::Body::Empty,
                )
                .unwrap_or_default();
            // Keep the rules for other targets.
            let mut kept = String::new();
            let mut rest = existing.as_str();
            while let Some(i) = rest.find("<Rule>") {
                let Some(j) = rest[i..].find("</Rule>") else {
                    break;
                };
                let rule = &rest[i..i + j + 7];
                if !rule.contains(&format!("<Bucket>{arn}</Bucket>")) {
                    kept.push_str(rule);
                }
                rest = &rest[i + j + 7..];
            }
            if kept.is_empty() {
                c.call(
                    "DELETE",
                    bucket,
                    "",
                    &[("replication", "")],
                    &[],
                    fs_client::Body::Empty,
                )
                .map_err(|e| e.to_string())?;
            } else {
                let doc = format!(
                    "<ReplicationConfiguration><Role></Role>{kept}</ReplicationConfiguration>"
                );
                c.call(
                    "PUT",
                    bucket,
                    "",
                    &[("replication", "")],
                    &[],
                    fs_client::Body::Bytes(doc.into_bytes()),
                )
                .map_err(|e| e.to_string())?;
            }
            admin(
                &a,
                "POST",
                "replication/target/remove",
                &[],
                Some(&json!({"bucket": bucket, "arn": arn})),
            )?;
            ok(format!("Replication of `{target}` to {arn} removed."));
            Ok(())
        }
        ["replicate", "resync", target, "--arn", arn] => {
            let (name, bucket) = target
                .split_once('/')
                .ok_or("usage: fsc replicate resync ALIAS/BUCKET --arn ARN")?;
            let v = admin(
                &alias(name)?,
                "POST",
                "replication/resync",
                &[],
                Some(&json!({"bucket": bucket, "arn": arn})),
            )?;
            ok(format!(
                "{} version(s) of `{target}` queued for {arn}.",
                v["queued"].as_u64().unwrap_or(0)
            ));
            Ok(())
        }
        ["admin", "replicate", "add", first, more @ ..] if !more.is_empty() => {
            let mut sites = Vec::new();
            for n in std::iter::once(first).chain(more.iter()) {
                let a = alias(n)?;
                sites.push(
                    json!({"name": n, "endpoint": a.url, "accessKey": a.access_key,
                                  "secretKey": a.secret_key}),
                );
            }
            let v = admin(
                &alias(first)?,
                "POST",
                "site-replication/add",
                &[],
                Some(&json!({"self": first, "sites": sites})),
            )?;
            ok(format!(
                "Site replication set up between {} sites. Buckets, their configuration and IAM now follow on every site; {} existing object version(s) queued from `{first}`.",
                sites.len(),
                v["objectsQueued"].as_u64().unwrap_or(0)
            ));
            Ok(())
        }
        ["admin", "replicate", "info" | "status", name] => {
            let v = admin(&alias(name)?, "GET", "site-replication/info", &[], None)?;
            print(json_out, &v, |v| {
                if v["enabled"] != true {
                    return "Site replication is not set up.".to_string();
                }
                let mut out = String::new();
                for s in v["sites"].as_array().cloned().unwrap_or_default() {
                    out.push_str(&format!(
                        "{}{}  {}  changes queued: {}\n",
                        s["name"].as_str().unwrap_or_default(),
                        if s["self"] == true {
                            " (this site)"
                        } else {
                            ""
                        },
                        s["endpoint"].as_str().unwrap_or_default(),
                        s["pending"].as_u64().unwrap_or(0)
                    ));
                }
                out.trim_end().to_string()
            });
            Ok(())
        }
        ["admin", "replicate", "resync", name] => {
            let v = admin(
                &alias(name)?,
                "POST",
                "site-replication/resync",
                &[],
                Some(&json!({})),
            )?;
            ok(format!(
                "Queued `{name}`'s buckets, IAM and {} object version(s) for the other sites.",
                v["objectsQueued"].as_u64().unwrap_or(0)
            ));
            Ok(())
        }
        ["admin", "replicate", "rm" | "remove", name] => {
            admin(
                &alias(name)?,
                "POST",
                "site-replication/remove",
                &[],
                Some(&json!({})),
            )?;
            ok("Site replication removed; buckets and data stay on every site.".to_string());
            Ok(())
        }
        ["admin", "replicate", "reroll-salt", name] => {
            let v = admin(
                &alias(name)?,
                "POST",
                "replication/salt/reroll",
                &[],
                Some(&json!({})),
            )?;
            ok(format!(
                "New version-order salt on `{name}`: {}.",
                v["salt"].as_u64().unwrap_or(0)
            ));
            Ok(())
        }
        ["admin", "kms", "status", name] => {
            let v = admin(&alias(name)?, "GET", "kms/status", &[], None)?;
            print(json_out, &v, |v| {
                let mut t = format!(
                    "KMS: {} at {}\nDefault key: {}\nStatus: {}",
                    v["kind"].as_str().unwrap_or_default(),
                    v["endpoint"].as_str().unwrap_or_default(),
                    v["defaultKey"].as_str().unwrap_or_default(),
                    if v["online"].as_bool() == Some(true) {
                        "online"
                    } else {
                        "offline"
                    }
                );
                if let Some(e) = v["error"].as_str() {
                    t.push_str(&format!("\nError: {e}"));
                }
                t
            });
            Ok(())
        }
        ["admin", "kms", "key", "create", name, key] => {
            admin(
                &alias(name)?,
                "POST",
                "kms/key/create",
                &[("name", key)],
                None,
            )?;
            ok(format!("Key {key} created."));
            Ok(())
        }
        ["admin", "kms", "key", "list" | "ls", name, rest @ ..] => {
            let prefix = rest.first().copied().unwrap_or("");
            let v = admin(
                &alias(name)?,
                "GET",
                "kms/key/list",
                &[("prefix", prefix)],
                None,
            )?;
            print(json_out, &v, |v| strs(&v["keys"]).join("\n"));
            Ok(())
        }
        ["admin", "kms", "key", "status", name, rest @ ..] => {
            let q: Vec<(&str, &str)> = rest.first().map(|k| ("name", *k)).into_iter().collect();
            let v = admin(&alias(name)?, "GET", "kms/key/status", &q, None)?;
            print(json_out, &v, |v| {
                let mark = |b: bool| if b { "✔" } else { "✗" };
                let mut t = format!(
                    "Key: {}\n   - Encryption {}\n   - Decryption {}",
                    v["key"].as_str().unwrap_or_default(),
                    mark(v["encrypt"].as_bool() == Some(true)),
                    mark(v["decrypt"].as_bool() == Some(true))
                );
                if let Some(e) = v["error"].as_str() {
                    t.push_str(&format!("\n   Error: {e}"));
                }
                t
            });
            Ok(())
        }
        [
            "index",
            op @ ("enable" | "disable" | "rebuild"),
            target,
            rest @ ..,
        ] => {
            let (name, bucket) = target
                .split_once('/')
                .filter(|(_, b)| !b.is_empty())
                .ok_or_else(|| format!("usage: fsc index {op} ALIAS/BUCKET"))?;
            let mut q: Vec<(&str, &str)> = vec![("bucket", bucket)];
            match rest {
                [] => {}
                ["--rows-per-file", n] if *op == "enable" => q.push(("rowsPerFile", n)),
                _ => return Err(format!("unexpected arguments: {}", rest.join(" "))),
            }
            let v = admin(&alias(name)?, "POST", &format!("index/{op}"), &q, None)?;
            print(json_out, &v, |v| match *op {
                "enable" => format!(
                    "Indexing `{bucket}`: its metadata table is {} (Iceberg catalog: fsc index catalog {name}).",
                    v["table"].as_str().unwrap_or_default()
                ),
                "disable" if v["removed"] == true => {
                    format!("Indexing of `{bucket}` stopped; its table was removed.")
                }
                "disable" => format!("`{bucket}` was not indexed."),
                _ => format!("The table of `{bucket}` will be reconciled with the metadata."),
            });
            Ok(())
        }
        ["index", "status" | "ls" | "list", target] => {
            let (name, bucket) = target.split_once('/').unwrap_or((target, ""));
            let q: Vec<(&str, &str)> = if bucket.is_empty() {
                vec![]
            } else {
                vec![("bucket", bucket)]
            };
            let v = admin(&alias(name)?, "GET", "index/status", &q, None)?;
            print(json_out, &v, index_text);
            Ok(())
        }
        [
            "search",
            op @ ("enable" | "disable" | "rebuild"),
            target,
            rest @ ..,
        ] => {
            let (name, bucket) = target
                .split_once('/')
                .filter(|(_, b)| !b.is_empty())
                .ok_or_else(|| format!("usage: fsc search {op} ALIAS/BUCKET"))?;
            let mut q: Vec<(&str, &str)> = vec![("bucket", bucket)];
            let mut it = rest.iter();
            while let Some(flag) = it.next() {
                let key = match (*op, *flag) {
                    ("enable", "--embedder") => "embedder",
                    ("enable", "--endpoint") => "endpoint",
                    ("enable", "--model") => "model",
                    ("enable", "--dims") => "dims",
                    ("enable", "--max-object-bytes") => "maxObjectBytes",
                    _ => return Err(format!("unexpected argument: {flag}")),
                };
                let v = it.next().ok_or_else(|| format!("{flag} needs a value"))?;
                q.push((key, v));
            }
            let v = admin(&alias(name)?, "POST", &format!("search/{op}"), &q, None)?;
            print(json_out, &v, |v| match *op {
                "enable" => format!(
                    "Search on `{bucket}` ({}): fsc search query {name}/{bucket} \"WORDS\".",
                    v["config"]["embedder"]["kind"].as_str().unwrap_or("hash")
                ),
                "disable" if v["removed"] == true => {
                    format!("Search on `{bucket}` stopped; its index was removed.")
                }
                "disable" => format!("`{bucket}` had no search."),
                _ => format!("The search index of `{bucket}` will be reconciled with the bucket."),
            });
            Ok(())
        }
        ["search", "status" | "ls" | "list", target] => {
            let (name, bucket) = target.split_once('/').unwrap_or((target, ""));
            let q: Vec<(&str, &str)> = if bucket.is_empty() {
                vec![]
            } else {
                vec![("bucket", bucket)]
            };
            let v = admin(&alias(name)?, "GET", "search/status", &q, None)?;
            print(json_out, &v, |v| {
                let list = v["buckets"].as_array().cloned().unwrap_or_default();
                if list.is_empty() {
                    return "No bucket has search.".into();
                }
                list.iter()
                    .map(|b| {
                        let mut t = format!(
                            "{}: {} keys, {} chunks, {} segments, lag {} ms, pending {}",
                            b["bucket"].as_str().unwrap_or_default(),
                            b["keys"],
                            b["chunks"],
                            b["segments"],
                            b["lagMs"],
                            b["pendingMarks"]
                        );
                        if let Some(e) = b["error"].as_str() {
                            t.push_str(&format!("\n  error: {e}"));
                        }
                        t
                    })
                    .collect::<Vec<_>>()
                    .join("\n")
            });
            Ok(())
        }
        ["search", "audit", name, rest @ ..] => {
            let q: Vec<(&str, &str)> = rest.first().map(|b| ("bucket", *b)).into_iter().collect();
            let v = admin(&alias(name)?, "GET", "search/audit", &q, None)?;
            print(json_out, &v, |v| {
                let recs = v["records"].as_array().cloned().unwrap_or_default();
                let mut t: Vec<String> = recs
                    .iter()
                    .map(|r| {
                        format!(
                            "{} {} {} {} hits",
                            r["timeMs"],
                            r["accessKey"].as_str().unwrap_or_default(),
                            r["bucket"].as_str().unwrap_or_default(),
                            r["results"].as_array().map_or(0, Vec::len)
                        )
                    })
                    .collect();
                t.push(if v["verified"] == true {
                    "chain: verified".into()
                } else {
                    format!("chain: BROKEN at {}", v["broken"])
                });
                t.join("\n")
            });
            Ok(())
        }
        ["mcp", name] => mcp::run(&alias(name)?),
        ["search", "query", target, words, rest @ ..] => {
            let (name, bucket) = target
                .split_once('/')
                .filter(|(_, b)| !b.is_empty())
                .ok_or("usage: fsc search query ALIAS/BUCKET WORDS")?;
            let mut req = json!({"bucket": bucket, "query": words});
            if rest.contains(&"--expand") {
                req["expand"] = json!(true);
            }
            let rest: Vec<&str> = rest.iter().copied().filter(|a| *a != "--expand").collect();
            let mut it = rest.iter();
            while let Some(flag) = it.next() {
                let v = it.next().ok_or_else(|| format!("{flag} needs a value"))?;
                match *flag {
                    "--mode" => req["mode"] = json!(v),
                    "--prefix" => req["prefix"] = json!(v),
                    "-k" | "--k" => {
                        req["k"] = json!(v.parse::<u64>().map_err(|_| "-k takes a number")?);
                    }
                    "--min-seq" => {
                        req["minSeq"] =
                            json!(v.parse::<u64>().map_err(|_| "--min-seq takes a number")?);
                    }
                    "--hops" => {
                        if !req["expand"].is_object() {
                            req["expand"] = json!({});
                        }
                        req["expand"]["hops"] =
                            json!(v.parse::<u64>().map_err(|_| "--hops takes 1 or 2")?);
                    }
                    "--rerank" => {
                        if !req["expand"].is_object() {
                            req["expand"] = json!({});
                        }
                        req["expand"]["rerank"] = json!(v);
                    }
                    _ => return Err(format!("unexpected argument: {flag}")),
                }
            }
            let r = api_response(
                &alias(name)?,
                "POST",
                "/flashscribe/search/v1/query",
                &[],
                Some(&req),
            )?;
            let text = r.into_string().map_err(|e| e.to_string())?;
            let v: Value = serde_json::from_str(&text).map_err(|e| e.to_string())?;
            print(json_out, &v, |v| {
                let hits = v["hits"].as_array().cloned().unwrap_or_default();
                if hits.is_empty() {
                    return "No match.".into();
                }
                hits.iter()
                    .map(|h| {
                        let via = match h["via"]["key"].as_str() {
                            Some(k) => {
                                format!("  [{} of {k}]", h["via"]["kind"].as_str().unwrap_or(""))
                            }
                            None => String::new(),
                        };
                        format!(
                            "{}  ({:.4}){via}\n    {}",
                            h["key"].as_str().unwrap_or_default(),
                            h["score"].as_f64().unwrap_or(0.0),
                            h["snippet"].as_str().unwrap_or_default()
                        )
                    })
                    .collect::<Vec<_>>()
                    .join("\n")
            });
            Ok(())
        }
        [
            "graph",
            "llm",
            op @ ("enable" | "disable" | "status"),
            target,
            rest @ ..,
        ] => {
            let (name, bucket) = target.split_once('/').unwrap_or((target, ""));
            let a = alias(name)?;
            let v: Value = match *op {
                "status" => {
                    let q: Vec<(&str, &str)> = if bucket.is_empty() {
                        vec![]
                    } else {
                        vec![("bucket", bucket)]
                    };
                    let r =
                        api_response(&a, "GET", "/flashscribe/admin/v1/aigraph/status", &q, None)?;
                    serde_json::from_str(&r.into_string().map_err(|e| e.to_string())?)
                        .map_err(|e| e.to_string())?
                }
                _ => {
                    if bucket.is_empty() {
                        return Err(format!("usage: fsc graph llm {op} ALIAS/BUCKET"));
                    }
                    let mut req = json!({"bucket": bucket});
                    if *op == "enable" {
                        let mut prefixes: Vec<&str> = Vec::new();
                        let mut it = rest.iter();
                        while let Some(x) = it.next() {
                            match *x {
                                "--per-pass" => {
                                    let n: u64 = it
                                        .next()
                                        .and_then(|v| v.parse().ok())
                                        .ok_or("--per-pass takes a number")?;
                                    req["maxObjectsPerPass"] = json!(n);
                                }
                                p => prefixes.push(p),
                            }
                        }
                        if prefixes.is_empty() {
                            return Err(
                                "usage: fsc graph llm enable ALIAS/BUCKET PREFIX... (\"\" for all)"
                                    .into(),
                            );
                        }
                        req["prefixes"] = json!(prefixes);
                    }
                    let r = api_response(
                        &a,
                        "POST",
                        &format!("/flashscribe/admin/v1/aigraph/{op}"),
                        &[],
                        Some(&req),
                    )?;
                    serde_json::from_str(&r.into_string().map_err(|e| e.to_string())?)
                        .map_err(|e| e.to_string())?
                }
            };
            print(json_out, &v, |v| match *op {
                "status" => {
                    let mut out = vec![format!(
                        "Model: {}",
                        v["model"]
                            .as_str()
                            .unwrap_or("none configured (FLASHSCRIBE_LLM_ENDPOINT)")
                    )];
                    for b in v["buckets"].as_array().into_iter().flatten() {
                        out.push(format!(
                            "{}  prefixes {}  extracted {}  pending {}  entities {}  relations {}  tokens today {}{}",
                            b["bucket"].as_str().unwrap_or_default(),
                            b["config"]["prefixes"],
                            b["extracted"],
                            b["pending"],
                            b["entities"],
                            b["relations"],
                            b["today"]["tokens"],
                            b["config"]["lastError"]
                                .as_str()
                                .map(|e| format!("\n  stopped: {e}"))
                                .unwrap_or_default()
                        ));
                    }
                    out.join("\n")
                }
                "enable" => format!("LLM graph enabled on {bucket}."),
                _ => format!("LLM graph disabled on {bucket}."),
            });
            Ok(())
        }
        [
            "graph",
            op @ ("neighbors" | "path" | "subgraph" | "suggest"),
            target,
            rest @ ..,
        ] => {
            let (name, path) = target
                .split_once('/')
                .ok_or_else(|| format!("usage: fsc graph {op} ALIAS/BUCKET..."))?;
            let (bucket, key) = path.split_once('/').unwrap_or((path, ""));
            let mut req = json!({"bucket": bucket});
            let mut it = rest.iter();
            let mut kinds: Vec<String> = Vec::new();
            let mut free: Vec<&str> = Vec::new();
            while let Some(a) = it.next() {
                let mut val = |f: &str| -> Result<u64, String> {
                    it.next()
                        .and_then(|v| v.parse().ok())
                        .ok_or_else(|| format!("{f} takes a number"))
                };
                match *a {
                    "--kind" => kinds.push(it.next().ok_or("--kind needs a value")?.to_string()),
                    "--limit" => req["limit"] = json!(val("--limit")?),
                    "--depth" => req["depth"] = json!(val("--depth")?),
                    "--max-depth" => req["maxDepth"] = json!(val("--max-depth")?),
                    "-k" | "--k" => req["k"] = json!(val("-k")?),
                    f if f.starts_with("--") => return Err(format!("unexpected argument: {f}")),
                    f => free.push(f),
                }
            }
            if !kinds.is_empty() {
                req["kinds"] = json!(kinds);
            }
            let as_node = |k: &str| {
                if k.len() > 2 && k.as_bytes()[1] == b':' {
                    k.to_string()
                } else {
                    format!("o:{k}")
                }
            };
            match *op {
                "path" => {
                    let [from, to] = free[..] else {
                        return Err("usage: fsc graph path ALIAS/BUCKET FROM_KEY TO_KEY".into());
                    };
                    req["from"] = json!(as_node(from));
                    req["to"] = json!(as_node(to));
                }
                "suggest" => {
                    let k = if key.is_empty() {
                        free.first().copied().unwrap_or("")
                    } else {
                        key
                    };
                    if k.is_empty() {
                        return Err("usage: fsc graph suggest ALIAS/BUCKET/KEY [-k N]".into());
                    }
                    req["key"] = json!(k);
                }
                _ => {
                    let k = if key.is_empty() {
                        free.first().copied().unwrap_or("")
                    } else {
                        key
                    };
                    if k.is_empty() {
                        return Err(format!("usage: fsc graph {op} ALIAS/BUCKET/KEY"));
                    }
                    req["node"] = json!(as_node(k));
                }
            }
            let r = api_response(
                &alias(name)?,
                "POST",
                &format!("/flashscribe/graph/v1/{op}"),
                &[],
                Some(&req),
            )?;
            let text = r.into_string().map_err(|e| e.to_string())?;
            let v: Value = serde_json::from_str(&text).map_err(|e| e.to_string())?;
            print(json_out, &v, |v| graph_text(op, v));
            Ok(())
        }
        ["ai", "budget", target, rest @ ..] => {
            let (name, bucket) = target
                .split_once('/')
                .filter(|(_, b)| !b.is_empty())
                .ok_or("usage: fsc ai budget ALIAS/BUCKET --tokens-per-day N")?;
            let mut q: Vec<(&str, &str)> = vec![("bucket", bucket)];
            let mut it = rest.iter();
            while let Some(a) = it.next() {
                let k = match *a {
                    "--tokens-per-day" => "tokensPerDay",
                    "--max-tokens-per-call" => "maxTokensPerCall",
                    f => return Err(format!("unexpected argument: {f}")),
                };
                q.push((k, it.next().ok_or_else(|| format!("{a} takes a number"))?));
            }
            if !q.iter().any(|(k, _)| *k == "tokensPerDay") {
                return Err("--tokens-per-day is required (0 turns AI off)".into());
            }
            let v = admin(&alias(name)?, "POST", "ai/budget", &q, None)?;
            print(json_out, &v, |v| match &v["budget"] {
                Value::Null => format!("AI is off for `{bucket}`."),
                b => format!(
                    "`{bucket}`: {} tokens a day, at most {} a call.",
                    b["tokensPerDay"], b["maxTokensPerCall"]
                ),
            });
            Ok(())
        }
        ["ai", "status", target] => {
            let (name, bucket) = target.split_once('/').unwrap_or((target, ""));
            let q: Vec<(&str, &str)> = if bucket.is_empty() {
                vec![]
            } else {
                vec![("bucket", bucket)]
            };
            let v = admin(&alias(name)?, "GET", "ai/status", &q, None)?;
            print(json_out, &v, |v| {
                let mut t = vec![format!(
                    "model: {}",
                    v["model"].as_str().unwrap_or("(none configured)")
                )];
                for b in v["buckets"].as_array().into_iter().flatten() {
                    let d = &b["today"];
                    t.push(format!(
                        "{}: {}/{} tokens today, {} calls, {} refused (max {} a call)",
                        b["bucket"].as_str().unwrap_or_default(),
                        d["tokens"],
                        b["budget"]["tokensPerDay"],
                        d["calls"],
                        d["refused"],
                        b["budget"]["maxTokensPerCall"]
                    ));
                }
                t.join("\n")
            });
            Ok(())
        }
        [
            "ai",
            op @ ("prompt" | "remember" | "recall" | "forget" | "consolidate"),
            target,
            rest @ ..,
        ] => {
            let usage =
                || format!("missing or unexpected arguments: see `fsc ai {op}` in\n\n{USAGE}");
            let (name, path) = target.split_once('/').ok_or_else(usage)?;
            let (bucket, key) = path.split_once('/').unwrap_or((path, ""));
            if bucket.is_empty() {
                return Err(usage());
            }
            let mut req = json!({"bucket": bucket});
            let mut tags: Vec<String> = Vec::new();
            let mut free: Vec<&str> = Vec::new();
            let mut it = rest.iter();
            while let Some(a) = it.next() {
                let mut val = |f: &str| -> Result<String, String> {
                    it.next()
                        .map(|v| v.to_string())
                        .ok_or_else(|| format!("{f} needs a value"))
                };
                let num = |f: &str, v: String| -> Result<Value, String> {
                    serde_json::from_str::<Value>(&v)
                        .ok()
                        .filter(Value::is_number)
                        .ok_or_else(|| format!("{f} takes a number"))
                };
                match *a {
                    "--version-id" => req["versionId"] = json!(val(a)?),
                    "--max-tokens" => req["maxTokens"] = num(a, val(a)?)?,
                    "--tag" => tags.push(val(a)?),
                    "--importance" => req["importance"] = num(a, val(a)?)?,
                    "-k" => req["k"] = num(a, val(a)?)?,
                    "--min-seq" => req["minSeq"] = num(a, val(a)?)?,
                    "--older-than-days" => req["olderThanDays"] = num(a, val(a)?)?,
                    "--delete-originals" => req["deleteOriginals"] = json!(true),
                    f if f.starts_with("--") => return Err(format!("unexpected argument: {f}")),
                    f => free.push(f),
                }
            }
            if !tags.is_empty() {
                req["tags"] = json!(tags);
            }
            let path = match (*op, key.is_empty(), &free[..]) {
                ("prompt", false, [q]) => {
                    req["key"] = json!(key);
                    req["prompt"] = json!(q);
                    "prompt-object"
                }
                ("remember", true, [ns, text]) => {
                    req["namespace"] = json!(ns);
                    req["text"] = json!(text);
                    "memory/remember"
                }
                ("recall", true, [ns, q]) => {
                    req["namespace"] = json!(ns);
                    req["query"] = json!(q);
                    "memory/recall"
                }
                ("forget", false, []) => {
                    req["key"] = json!(key);
                    "memory/forget"
                }
                ("consolidate", true, [ns]) => {
                    req["namespace"] = json!(ns);
                    "memory/consolidate"
                }
                _ => return Err(usage()),
            };
            let r = api_response(
                &alias(name)?,
                "POST",
                &format!("/flashscribe/ai/v1/{path}"),
                &[],
                Some(&req),
            )?;
            let text = r.into_string().map_err(|e| e.to_string())?;
            let v: Value = serde_json::from_str(&text).map_err(|e| e.to_string())?;
            print(json_out, &v, |v| ai_text(op, v));
            Ok(())
        }
        ["index", "catalog", name] => {
            let a = alias(name)?;
            let url = format!("{}/flashscribe/iceberg", a.url.trim_end_matches('/'));
            let v = json!({"uri": url, "namespace": "metadata", "credential": format!("{}:<secret key>", a.access_key)});
            print(json_out, &v, |_| catalog_text(&url, &a.access_key));
            Ok(())
        }
        ["batch", "generate", name, kind] => {
            alias(name)?;
            print!("{}", batch_template(kind)?);
            Ok(())
        }
        ["batch", "start", name, file] => {
            let doc = std::fs::read_to_string(file).map_err(|e| format!("{file}: {e}"))?;
            let job = yaml::parse(&doc).map_err(|e| format!("{file}: {e}"))?;
            let v = admin(&alias(name)?, "POST", "batch/start", &[], Some(&job))?;
            print(json_out, &v, |v| {
                format!("Job {} started.", v["id"].as_str().unwrap_or_default())
            });
            Ok(())
        }
        ["batch", "ls" | "list", name] => {
            let v = admin(&alias(name)?, "GET", "batch/list", &[], None)?;
            print(json_out, &v, |v| {
                let jobs = v["jobs"].as_array().cloned().unwrap_or_default();
                if jobs.is_empty() {
                    return format!("No jobs on `{name}`.");
                }
                jobs.iter().map(batch_line).collect::<Vec<_>>().join("\n")
            });
            Ok(())
        }
        ["batch", "status", name, id] => {
            let v = admin(&alias(name)?, "GET", "batch/status", &[("id", id)], None)?;
            print(json_out, &v, |v| {
                let mut t = batch_line(v);
                for k in ["error", "lastError"] {
                    if let Some(e) = v[k].as_str() {
                        t.push_str(&format!("\n{k}: {e}"));
                    }
                }
                if let Some(m) = v["marker"].as_str() {
                    t.push_str(&format!("\nlast key: {m}"));
                }
                t
            });
            Ok(())
        }
        ["batch", op @ ("cancel" | "rm" | "remove"), name, id] => {
            let path = if *op == "cancel" {
                "batch/cancel"
            } else {
                "batch/remove"
            };
            admin(&alias(name)?, "POST", path, &[("id", id)], None)?;
            ok(format!(
                "Job {id} {}.",
                if *op == "cancel" {
                    "canceled"
                } else {
                    "removed"
                }
            ));
            Ok(())
        }
        ["ilm", "tier", "add", kind, name, tier, rest @ ..] => {
            let (pos, opts) = cmds::flags_pub(
                rest,
                &[
                    "endpoint",
                    "bucket",
                    "prefix",
                    "region",
                    "access-key",
                    "secret-key",
                    "storage-class",
                    "account-name",
                    "account-key",
                    "credentials-file",
                ],
            )?;
            if !pos.is_empty() {
                return Err(format!("unexpected arguments: {}", pos.join(" ")));
            }
            let v = |k: &str| {
                opts.iter()
                    .find(|(n, _)| *n == k)
                    .map_or(String::new(), |(_, v)| (*v).to_string())
            };
            let credentials = match v("credentials-file").as_str() {
                "" => String::new(),
                f => std::fs::read_to_string(f).map_err(|e| format!("{f}: {e}"))?,
            };
            let (ak, sk) = if *kind == "azure" {
                (v("account-name"), v("account-key"))
            } else {
                (v("access-key"), v("secret-key"))
            };
            let body = json!({"type": kind, "name": tier, "endpoint": v("endpoint"),
                "bucket": v("bucket"), "prefix": v("prefix"), "region": v("region"),
                "accessKey": ak, "secretKey": sk, "storageClass": v("storage-class"),
                "credentials": credentials, "force": opts.iter().any(|(n, _)| *n == "force")});
            admin(&alias(name)?, "POST", "tier/add", &[], Some(&body))?;
            ok(format!(
                "Tier {} added to `{name}`.",
                tier.to_ascii_uppercase()
            ));
            Ok(())
        }
        ["ilm", "tier", "edit", name, tier, rest @ ..] => {
            let (_, opts) = cmds::flags_pub(
                rest,
                &[
                    "access-key",
                    "secret-key",
                    "account-key",
                    "credentials-file",
                ],
            )?;
            let mut body = json!({"name": tier});
            for (flag, field) in [
                ("access-key", "accessKey"),
                ("secret-key", "secretKey"),
                ("account-key", "secretKey"),
            ] {
                if let Some((_, x)) = opts.iter().find(|(n, _)| *n == flag) {
                    body[field] = json!(x);
                }
            }
            if let Some((_, f)) = opts.iter().find(|(n, _)| *n == "credentials-file") {
                body["credentials"] =
                    json!(std::fs::read_to_string(f).map_err(|e| format!("{f}: {e}"))?);
            }
            admin(&alias(name)?, "POST", "tier/edit", &[], Some(&body))?;
            ok(format!("Tier {} updated.", tier.to_ascii_uppercase()));
            Ok(())
        }
        ["ilm", "tier", "ls" | "list", name] => {
            let v = admin(&alias(name)?, "GET", "tier/list", &[], None)?;
            print(json_out, &v, |v| {
                let tiers = v["tiers"].as_array().cloned().unwrap_or_default();
                if tiers.is_empty() {
                    return format!("No tiers on `{name}`.");
                }
                tiers
                    .iter()
                    .map(|t| {
                        format!(
                            "{:<16} {:<6} {}/{}{}",
                            t["name"].as_str().unwrap_or_default(),
                            t["type"].as_str().unwrap_or_default(),
                            t["endpoint"].as_str().unwrap_or_default(),
                            t["bucket"].as_str().unwrap_or_default(),
                            match t["prefix"].as_str().unwrap_or_default() {
                                "" => String::new(),
                                p => format!("/{}", p.trim_end_matches('/')),
                            }
                        )
                    })
                    .collect::<Vec<_>>()
                    .join("\n")
            });
            Ok(())
        }
        ["ilm", "tier", "rm" | "remove", name, tier] => {
            admin(
                &alias(name)?,
                "POST",
                "tier/remove",
                &[],
                Some(&json!({"name": tier})),
            )?;
            ok(format!("Tier {} removed.", tier.to_ascii_uppercase()));
            Ok(())
        }
        ["quota", "set", target, "--size", size]
        | ["admin", "bucket", "quota", target, "--hard", size] => {
            let (name, bucket) = target
                .split_once('/')
                .ok_or("usage: fsc quota set ALIAS/BUCKET --size SIZE")?;
            let bytes = cmds::parse_size(size)?;
            admin(
                &alias(name)?,
                "POST",
                "quota/set",
                &[],
                Some(&json!({"bucket": bucket, "size": bytes})),
            )?;
            ok(format!("Quota of {} set on `{target}`.", cmds::size(bytes)));
            Ok(())
        }
        ["quota", "clear", target] | ["admin", "bucket", "quota", target, "--clear"] => {
            let (name, bucket) = target
                .split_once('/')
                .ok_or("usage: fsc quota clear ALIAS/BUCKET")?;
            admin(
                &alias(name)?,
                "POST",
                "quota/clear",
                &[],
                Some(&json!({"bucket": bucket})),
            )?;
            ok(format!("Quota cleared on `{target}`."));
            Ok(())
        }
        ["quota", "info", target] | ["admin", "bucket", "quota", target] => {
            let (name, bucket) = target
                .split_once('/')
                .ok_or("usage: fsc quota info ALIAS/BUCKET")?;
            let v = admin(
                &alias(name)?,
                "GET",
                "quota/get",
                &[("bucket", bucket)],
                None,
            )?;
            print(json_out, &v, |v| {
                let q = v["quota"].as_u64().unwrap_or(0);
                let u = cmds::size(v["usage"].as_u64().unwrap_or(0));
                if q == 0 {
                    format!("`{target}` has no quota (usage {u}).")
                } else {
                    format!("`{target}`: hard quota {}, usage {u}.", cmds::size(q))
                }
            });
            Ok(())
        }
        ["admin", "cutover", "clear", target] => {
            let (name, bucket) = target
                .split_once('/')
                .ok_or("usage: fsc admin cutover clear ALIAS/BUCKET")?;
            admin(
                &alias(name)?,
                "POST",
                "cutover/clear",
                &[],
                Some(&json!({"bucket": bucket})),
            )?;
            ok(format!("Cutover for `{target}` cleared."));
            Ok(())
        }
        ["admin", "cutover", "status" | "ls", name] => {
            let v = admin(&alias(name)?, "GET", "cutover/list", &[], None)?;
            print(json_out, &v, |v| {
                v["cutovers"]
                    .as_array()
                    .map(|a| {
                        a.iter()
                            .map(|c| {
                                format!(
                                    "{:<24} <- {} (copy on read: {})",
                                    c["bucket"].as_str().unwrap_or(""),
                                    c["endpoint"].as_str().unwrap_or(""),
                                    c["copyOnRead"]
                                )
                            })
                            .collect::<Vec<_>>()
                            .join("\n")
                    })
                    .unwrap_or_default()
            });
            Ok(())
        }
        ["admin", "iam", "export", name, file] => {
            let v = admin(&alias(name)?, "GET", "iam/export", &[], None)?;
            let n = v["records"].as_array().map_or(0, Vec::len);
            std::fs::write(file, serde_json::to_vec_pretty(&v).unwrap_or_default())
                .map_err(|e| format!("{file}: {e}"))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(file, std::fs::Permissions::from_mode(0o600));
            }
            ok(format!(
                "Exported {n} IAM record(s) to {file} (it holds secrets; keep it private)."
            ));
            Ok(())
        }
        ["admin", "iam", "import", name, file] => {
            let data = std::fs::read(file).map_err(|e| format!("{file}: {e}"))?;
            if minio_iam::is_zip(&data) {
                // A MinIO export (`mc admin cluster iam export`).
                let plan = minio_iam::plan(&minio_iam::unzip(&data)?)?;
                let a = alias(name)?;
                let mut failed = Vec::new();
                for c in &plan.calls {
                    if let Err(e) = admin(&a, "POST", c.op, &[], Some(&c.body)) {
                        let who = ["name", "accessKey", "group", "user"]
                            .iter()
                            .find_map(|k| c.body[*k].as_str())
                            .unwrap_or("");
                        failed.push(format!("{} {who}: {e}", c.op));
                    }
                }
                for s in plan.skipped.iter().chain(&failed) {
                    eprintln!("fsc: {s}");
                }
                ok(format!(
                    "Imported the MinIO IAM export: {} change(s) applied, {} failed, {} skipped.",
                    plan.calls.len() - failed.len(),
                    failed.len(),
                    plan.skipped.len()
                ));
                return if failed.is_empty() {
                    Ok(())
                } else {
                    Err("some IAM records could not be imported".into())
                };
            }
            let v: Value = serde_json::from_slice(&data).map_err(|e| format!("{file}: {e}"))?;
            let r = admin(&alias(name)?, "POST", "iam/import", &[], Some(&v))?;
            ok(format!("Imported {} IAM record(s).", r["imported"]));
            Ok(())
        }
        ["admin", "telemetry", "show" | "status", name] => {
            let v = admin(&alias(name)?, "GET", "telemetry/show", &[], None)?;
            print(json_out, &v, |v| {
                let state = if v["enabled"].as_bool() == Some(true) {
                    format!(
                        "on: sent to {} every {} s",
                        v["endpoint"].as_str().unwrap_or(""),
                        v["intervalSeconds"]
                    )
                } else {
                    "off (nothing is sent; set FLASHSCRIBE_TELEMETRY=on and FLASHSCRIBE_TELEMETRY_URL to opt in)".into()
                };
                let mut out = format!("Telemetry: {state}\n");
                if let Some(t) = v["lastSent"].as_u64() {
                    out.push_str(&format!("Last sent: {} ms since the epoch\n", t));
                }
                if let Some(e) = v["lastError"].as_str() {
                    out.push_str(&format!("Last error: {e}\n"));
                }
                out.push_str("The exact report:\n");
                out.push_str(&serde_json::to_string_pretty(&v["payload"]).unwrap_or_default());
                out
            });
            Ok(())
        }
        ["admin", "info", name] => {
            let v = admin(&alias(name)?, "GET", "info", &[], None)?;
            print(json_out, &v, |v| {
                format!(
                    "Flashscribe {}\nRegion: {}\nDrives: {} ({} data + {} parity), online {:?}\nMetadata replicas in sync: {}\nBuckets: {}",
                    v["version"].as_str().unwrap_or(""),
                    v["region"].as_str().unwrap_or(""),
                    v["drives"],
                    v["dataShards"],
                    v["parityShards"],
                    v["onlineDrives"].as_array().map(|a| a.len()).unwrap_or(0),
                    v["metadataReplicasInSync"],
                    v["buckets"]
                )
            });
            Ok(())
        }
        ["admin", "pool", "list" | "ls" | "status", name] => {
            let v = admin(&alias(name)?, "GET", "pool/list", &[], None)?;
            print(json_out, &v, |v| {
                let gib = |b: &Value| b.as_u64().filter(|b| *b > 0).map_or("?".into(), cmds::size);
                let mut out = String::new();
                for p in v["pools"].as_array().into_iter().flatten() {
                    let sets = p["sets"].as_array().map_or(0, Vec::len);
                    let drives: usize = p["sets"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .map(|s| s["drives"].as_array().map_or(0, Vec::len))
                        .sum();
                    out.push_str(&format!(
                        "pool {}  {:<9} {sets} set(s), {drives} drive(s), {} free of {}\n",
                        p["pool"],
                        p["state"].as_str().unwrap_or(""),
                        gib(&p["freeBytes"]),
                        gib(&p["totalBytes"]),
                    ));
                    for s in p["sets"].as_array().into_iter().flatten() {
                        out.push_str(&format!(
                            "    set  {}+{}  drives {}  ({} online)\n",
                            s["dataShards"], s["parityShards"], s["drives"], s["online"]
                        ));
                    }
                }
                for job in ["decommission", "rebalance"] {
                    let j = &v[job];
                    if !j.is_null() {
                        out.push_str(&format!(
                            "{job}: {}  moved {} version(s), {}{}\n",
                            j["state"].as_str().unwrap_or("?"),
                            j["moved"].as_u64().unwrap_or(0),
                            cmds::size(j["bytes"].as_u64().unwrap_or(0)),
                            j["remaining"]
                                .as_u64()
                                .map_or(String::new(), |r| format!(", {r} left"))
                        ));
                    }
                }
                out.trim_end().to_string()
            });
            Ok(())
        }
        ["admin", "decommission", "start" | "cancel", name, pool] => {
            let op = if args[2] == "start" {
                "pool/decommission"
            } else {
                "pool/cancel"
            };
            let pool: u64 = pool
                .parse()
                .map_err(|_| "POOL is a pool number (see `fsc admin pool list`)")?;
            admin(&alias(name)?, "POST", op, &[], Some(&json!({"pool": pool})))?;
            ok(if args[2] == "start" {
                format!(
                    "Decommissioning pool {pool}: its objects move to the other pools (`fsc admin decommission status {name}`)."
                )
            } else {
                format!("Pool {pool} takes new objects again.")
            });
            Ok(())
        }
        ["admin", "decommission" | "rebalance", "status", name] => {
            let v = admin(&alias(name)?, "GET", "pool/list", &[], None)?;
            let j = &v[args[1].as_str()];
            print(json_out, j, |j| {
                if j.is_null() {
                    format!("no {} has run", args[1])
                } else {
                    format!(
                        "{}: {}; moved {} version(s), {}{}",
                        args[1],
                        j["state"].as_str().unwrap_or("?"),
                        j["moved"].as_u64().unwrap_or(0),
                        cmds::size(j["bytes"].as_u64().unwrap_or(0)),
                        j["remaining"]
                            .as_u64()
                            .map_or(String::new(), |r| format!("; {r} left"))
                    )
                }
            });
            Ok(())
        }
        ["admin", "rebalance", "start" | "stop", name] => {
            let op = if args[2] == "start" {
                "rebalance/start"
            } else {
                "rebalance/stop"
            };
            admin(&alias(name)?, "POST", op, &[], Some(&json!({})))?;
            ok(format!(
                "Rebalance {}.",
                if args[2] == "start" {
                    "started"
                } else {
                    "stopped"
                }
            ));
            Ok(())
        }
        ["admin", "cluster", "pool", "add", name] => {
            let v = admin(
                &alias(name)?,
                "POST",
                "cluster/pool/add",
                &[],
                Some(&json!({})),
            )?;
            print(json_out, &v, |v| {
                format!(
                    "The cluster now has {} pool(s) over {} drive(s); {}.",
                    v["pools"],
                    v["drives"],
                    v["note"].as_str().unwrap_or("")
                )
            });
            Ok(())
        }
        ["admin", "cluster", "status", name] => {
            let v = admin(&alias(name)?, "GET", "cluster/status", &[], None)?;
            print(json_out, &v, |v| {
                let mut out = format!(
                    "cluster {} (this node: {})\nnodes:\n",
                    v["cluster"].as_str().unwrap_or(""),
                    v["node"]
                );
                for n in v["nodes"].as_array().into_iter().flatten() {
                    out.push_str(&format!(
                        "  {:>8}  {:<10} {}\n",
                        n["node"],
                        n["rack"].as_str().unwrap_or(""),
                        n["addr"].as_str().unwrap_or("")
                    ));
                }
                out.push_str("ranges:\n");
                for r in v["ranges"].as_array().into_iter().flatten() {
                    out.push_str(&format!(
                        "  {:>20}  [{:?}, {:?})  voters {}  leader {}\n",
                        r["range"].as_str().unwrap_or(""),
                        r["start"].as_str().unwrap_or(""),
                        r["end"].as_str().unwrap_or("∞"),
                        r["voters"],
                        r["leader"]
                    ));
                }
                out
            });
            Ok(())
        }
        ["admin", "cluster", "token", name, rest @ ..] => {
            let ttl = match rest {
                ["--expire", d] => cmds::duration_secs(d)?.to_string(),
                [] => "86400".into(),
                _ => return Err("usage: fsc admin cluster token ALIAS [--expire 24h]".into()),
            };
            let v = admin(
                &alias(name)?,
                "GET",
                "cluster/token",
                &[("ttl", ttl.as_str())],
                None,
            )?;
            print(json_out, &v, |v| {
                v["token"].as_str().unwrap_or("").to_string()
            });
            Ok(())
        }
        ["admin", "cluster", "kv", "put", name, key, value] => {
            let body = json!({"key": key, "value": value});
            admin(&alias(name)?, "POST", "cluster/kv/put", &[], Some(&body))?;
            ok(format!("{key} set"));
            Ok(())
        }
        ["admin", "cluster", "kv", "get", name, key] => {
            let v = admin(
                &alias(name)?,
                "GET",
                "cluster/kv/get",
                &[("key", key)],
                None,
            )?;
            print(json_out, &v, |v| match v["value"].as_str() {
                Some(x) => x.to_string(),
                None => "(not set)".into(),
            });
            Ok(())
        }
        ["admin", "cluster", "kv", "ls", name, rest @ ..] => {
            let prefix = rest.first().copied().unwrap_or("");
            let v = admin(
                &alias(name)?,
                "GET",
                "cluster/kv/list",
                &[("prefix", prefix)],
                None,
            )?;
            print(json_out, &v, |v| {
                v["items"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .map(|i| {
                        format!(
                            "{} = {}",
                            i["key"].as_str().unwrap_or(""),
                            i["value"].as_str().unwrap_or("")
                        )
                    })
                    .collect::<Vec<_>>()
                    .join("\n")
            });
            Ok(())
        }
        ["admin", "prometheus", "generate", name] => {
            let a = alias(name)?;
            let v = admin(&a, "GET", "prometheus/token", &[], None)?;
            let (scheme, host) = a.url.split_once("://").unwrap_or(("http", a.url.as_str()));
            let auth = if v["public"].as_bool().unwrap_or(false) {
                String::new()
            } else {
                format!("  bearer_token: {}\n", v["token"].as_str().unwrap_or(""))
            };
            let cfg = format!(
                "scrape_configs:\n- job_name: flashscribe-job\n{auth}  metrics_path: {}\n  scheme: {scheme}\n  static_configs:\n  - targets: ['{}']\n",
                v["path"].as_str().unwrap_or("/minio/v2/metrics/cluster"),
                host.trim_end_matches('/')
            );
            print(json_out, &v, |_| cfg);
            Ok(())
        }
        ["admin", "heal", name, rest @ ..] => {
            let deep = rest.contains(&"--deep");
            let v = admin(
                &alias(name)?,
                "POST",
                "heal",
                &[],
                Some(&json!({"deep": deep})),
            )?;
            print(json_out, &v, |v| {
                v["report"].as_str().unwrap_or("").to_string()
            });
            Ok(())
        }
        ["admin", "user", "svcacct", sub, rest @ ..] => {
            let rest: Vec<String> = rest.iter().map(|s| (*s).to_string()).collect();
            let (pos, opts) = split_flags(
                &rest,
                &[
                    "access-key",
                    "secret-key",
                    "policy",
                    "name",
                    "description",
                    "expiry-ms",
                ],
                &[],
            )?;
            match *sub {
                "add" => {
                    need(&pos, 2)?;
                    let mut body = json!({"parent": pos[1]});
                    for (flag, key) in [
                        ("access-key", "accessKey"),
                        ("secret-key", "secretKey"),
                        ("name", "name"),
                        ("description", "description"),
                    ] {
                        if let Some(v) = opt(&opts, flag) {
                            body[key] = json!(v);
                        }
                    }
                    if let Some(f) = opt(&opts, "policy") {
                        body["policy"] =
                            json!(std::fs::read_to_string(f).map_err(|e| format!("{f}: {e}"))?);
                    }
                    if let Some(e) = opt(&opts, "expiry-ms") {
                        body["expiresMs"] = json!(
                            e.parse::<u64>()
                                .map_err(|_| "--expiry-ms must be a number")?
                        );
                    }
                    let v = admin(&alias(&pos[0])?, "POST", "svcacct/add", &[], Some(&body))?;
                    print(json_out, &v, |v| {
                        format!(
                            "Access Key: {}\nSecret Key: {}",
                            v["accessKey"].as_str().unwrap_or(""),
                            v["secretKey"].as_str().unwrap_or("")
                        )
                    });
                    Ok(())
                }
                "list" | "ls" => {
                    need(&pos, 2)?;
                    let v = admin(
                        &alias(&pos[0])?,
                        "GET",
                        "svcacct/list",
                        &[("parent", &pos[1])],
                        None,
                    )?;
                    print(json_out, &v, |v| {
                        v["accounts"]
                            .as_array()
                            .map(|a| {
                                a.iter()
                                    .map(|s| s["accessKey"].as_str().unwrap_or("").to_string())
                                    .collect::<Vec<_>>()
                                    .join("\n")
                            })
                            .unwrap_or_default()
                    });
                    Ok(())
                }
                "remove" | "rm" => {
                    need(&pos, 2)?;
                    admin(
                        &alias(&pos[0])?,
                        "POST",
                        "svcacct/remove",
                        &[],
                        Some(&json!({"accessKey": pos[1]})),
                    )?;
                    ok(format!(
                        "Removed service account `{}` successfully.",
                        pos[1]
                    ));
                    Ok(())
                }
                "info" => {
                    need(&pos, 2)?;
                    let v = admin(
                        &alias(&pos[0])?,
                        "GET",
                        "svcacct/info",
                        &[("accessKey", &pos[1])],
                        None,
                    )?;
                    print(json_out, &v, |v| {
                        serde_json::to_string_pretty(v).unwrap_or_default()
                    });
                    Ok(())
                }
                _ => Err(USAGE.into()),
            }
        }
        ["admin", "user", sub, rest @ ..] => {
            let rest: Vec<String> = rest.iter().map(|s| (*s).to_string()).collect();
            let (pos, opts) = split_flags(
                &rest,
                &["canonical-id", "display-name", "email", "policy"],
                &[],
            )?;
            match *sub {
                "add" => {
                    need(&pos, 3)?;
                    let mut body = json!({"accessKey": pos[1], "secretKey": pos[2]});
                    for (flag, key) in [
                        ("canonical-id", "canonicalId"),
                        ("display-name", "displayName"),
                        ("email", "email"),
                        ("policy", "policies"),
                    ] {
                        if let Some(v) = opt(&opts, flag) {
                            body[key] = json!(v);
                        }
                    }
                    admin(&alias(&pos[0])?, "POST", "user/add", &[], Some(&body))?;
                    ok(format!("Added user `{}` successfully.", pos[1]));
                    Ok(())
                }
                "remove" | "rm" => {
                    need(&pos, 2)?;
                    admin(
                        &alias(&pos[0])?,
                        "POST",
                        "user/remove",
                        &[],
                        Some(&json!({"accessKey": pos[1]})),
                    )?;
                    ok(format!("Removed user `{}` successfully.", pos[1]));
                    Ok(())
                }
                "enable" | "disable" => {
                    need(&pos, 2)?;
                    admin(
                        &alias(&pos[0])?,
                        "POST",
                        "user/status",
                        &[],
                        Some(&json!({"accessKey": pos[1], "status": format!("{sub}d")})),
                    )?;
                    ok(format!(
                        "{} user `{}` successfully.",
                        if *sub == "enable" {
                            "Enabled"
                        } else {
                            "Disabled"
                        },
                        pos[1]
                    ));
                    Ok(())
                }
                "list" | "ls" => {
                    need(&pos, 1)?;
                    let v = admin(&alias(&pos[0])?, "GET", "user/list", &[], None)?;
                    print(json_out, &v, |v| {
                        v["users"]
                            .as_array()
                            .map(|a| {
                                a.iter()
                                    .map(|u| {
                                        format!(
                                            "{:<9} {:<24} {}",
                                            u["status"].as_str().unwrap_or(""),
                                            u["accessKey"].as_str().unwrap_or(""),
                                            strs(&u["policies"]).join(",")
                                        )
                                    })
                                    .collect::<Vec<_>>()
                                    .join("\n")
                            })
                            .unwrap_or_default()
                    });
                    Ok(())
                }
                "info" => {
                    need(&pos, 2)?;
                    let v = admin(
                        &alias(&pos[0])?,
                        "GET",
                        "user/info",
                        &[("accessKey", &pos[1])],
                        None,
                    )?;
                    print(json_out, &v, |v| {
                        format!(
                            "AccessKey: {}\nStatus: {}\nPolicyName: {}\nMemberOf: {}",
                            v["accessKey"].as_str().unwrap_or(""),
                            v["status"].as_str().unwrap_or(""),
                            strs(&v["policies"]).join(","),
                            strs(&v["groups"]).join(",")
                        )
                    });
                    Ok(())
                }
                _ => Err(USAGE.into()),
            }
        }
        ["admin", "policy", sub, rest @ ..] => {
            let rest: Vec<String> = rest.iter().map(|s| (*s).to_string()).collect();
            let (pos, opts) = split_flags(&rest, &["user", "group"], &[])?;
            match *sub {
                "create" | "add" => {
                    need(&pos, 3)?;
                    let doc =
                        std::fs::read_to_string(&pos[2]).map_err(|e| format!("{}: {e}", pos[2]))?;
                    admin(
                        &alias(&pos[0])?,
                        "POST",
                        "policy/add",
                        &[],
                        Some(&json!({"name": pos[1], "policy": doc})),
                    )?;
                    ok(format!("Created policy `{}` successfully.", pos[1]));
                    Ok(())
                }
                "remove" | "rm" => {
                    need(&pos, 2)?;
                    admin(
                        &alias(&pos[0])?,
                        "POST",
                        "policy/remove",
                        &[],
                        Some(&json!({"name": pos[1]})),
                    )?;
                    ok(format!("Removed policy `{}` successfully.", pos[1]));
                    Ok(())
                }
                "list" | "ls" => {
                    need(&pos, 1)?;
                    let v = admin(&alias(&pos[0])?, "GET", "policy/list", &[], None)?;
                    print(json_out, &v, |v| strs(&v["policies"]).join("\n"));
                    Ok(())
                }
                "info" => {
                    need(&pos, 2)?;
                    let v = admin(
                        &alias(&pos[0])?,
                        "GET",
                        "policy/info",
                        &[("name", &pos[1])],
                        None,
                    )?;
                    print(json_out, &v, |v| {
                        serde_json::to_string_pretty(&v["policy"]).unwrap_or_default()
                    });
                    Ok(())
                }
                "attach" | "detach" => {
                    need(&pos, 2)?;
                    let mut body = json!({"policies": pos[1..].to_vec()});
                    match (opt(&opts, "user"), opt(&opts, "group")) {
                        (Some(u), None) => body["user"] = json!(u),
                        (None, Some(g)) => body["group"] = json!(g),
                        _ => return Err("give exactly one of --user or --group".into()),
                    }
                    admin(
                        &alias(&pos[0])?,
                        "POST",
                        &format!("policy/{sub}"),
                        &[],
                        Some(&body),
                    )?;
                    ok(format!(
                        "{} policies {:?} successfully.",
                        if *sub == "attach" {
                            "Attached"
                        } else {
                            "Detached"
                        },
                        &pos[1..]
                    ));
                    Ok(())
                }
                _ => Err(USAGE.into()),
            }
        }
        ["admin", "group", sub, rest @ ..] => {
            let pos: Vec<String> = rest.iter().map(|s| (*s).to_string()).collect();
            match *sub {
                "add" => {
                    need(&pos, 3)?;
                    admin(
                        &alias(&pos[0])?,
                        "POST",
                        "group/add",
                        &[],
                        Some(&json!({"group": pos[1], "members": pos[2..].to_vec()})),
                    )?;
                    ok(format!(
                        "Added members {:?} to group {} successfully.",
                        &pos[2..],
                        pos[1]
                    ));
                    Ok(())
                }
                "remove" | "rm" => {
                    need(&pos, 2)?;
                    admin(
                        &alias(&pos[0])?,
                        "POST",
                        "group/remove",
                        &[],
                        Some(&json!({"group": pos[1], "members": pos[2..].to_vec()})),
                    )?;
                    ok(format!(
                        "Removed {} successfully.",
                        if pos.len() > 2 {
                            format!("members {:?} from group {}", &pos[2..], pos[1])
                        } else {
                            format!("group {}", pos[1])
                        }
                    ));
                    Ok(())
                }
                "enable" | "disable" => {
                    need(&pos, 2)?;
                    admin(
                        &alias(&pos[0])?,
                        "POST",
                        "group/status",
                        &[],
                        Some(&json!({"group": pos[1], "status": format!("{sub}d")})),
                    )?;
                    ok(format!(
                        "{} group `{}` successfully.",
                        if *sub == "enable" {
                            "Enabled"
                        } else {
                            "Disabled"
                        },
                        pos[1]
                    ));
                    Ok(())
                }
                "list" | "ls" => {
                    need(&pos, 1)?;
                    let v = admin(&alias(&pos[0])?, "GET", "group/list", &[], None)?;
                    print(json_out, &v, |v| strs(&v["groups"]).join("\n"));
                    Ok(())
                }
                "info" => {
                    need(&pos, 2)?;
                    let v = admin(
                        &alias(&pos[0])?,
                        "GET",
                        "group/info",
                        &[("group", &pos[1])],
                        None,
                    )?;
                    print(json_out, &v, |v| {
                        format!(
                            "Group: {}\nStatus: {}\nPolicy: {}\nMembers: {}",
                            v["group"].as_str().unwrap_or(""),
                            v["status"].as_str().unwrap_or(""),
                            strs(&v["policies"]).join(","),
                            strs(&v["members"]).join(",")
                        )
                    });
                    Ok(())
                }
                _ => Err(USAGE.into()),
            }
        }
        ["--help" | "-h" | "help"] | [] => {
            println!("{USAGE}");
            Ok(())
        }
        _ => Err(format!("unknown command\n\n{USAGE}")),
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("fsc: {e}");
            ExitCode::FAILURE
        }
    }
}

/// `fsc index status` as text.
fn index_text(v: &Value) -> String {
    let tables = v["tables"].as_array().cloned().unwrap_or_default();
    if tables.is_empty() {
        return "No bucket is indexed.".into();
    }
    tables
        .iter()
        .map(|t| {
            let mut line = format!(
                "{:<24} {:>10} rows {:>5} files  ",
                t["table"].as_str().unwrap_or_default(),
                t["rows"].as_u64().unwrap_or(0),
                t["files"].as_u64().unwrap_or(0),
            );
            if t["built"] == true {
                line.push_str(&format!(
                    "lag {}  pending {}  commits {}",
                    lag_text(t["lagMs"].as_u64().unwrap_or(0)),
                    t["pendingMarks"],
                    t["commits"].as_u64().unwrap_or(0)
                ));
            } else {
                line.push_str("building");
            }
            if let Some(e) = t["error"].as_str() {
                line.push_str(&format!("\n  error: {e}"));
            }
            line
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn lag_text(ms: u64) -> String {
    if ms < 1000 {
        format!("{ms}ms")
    } else if ms < 120_000 {
        format!("{:.1}s", ms as f64 / 1000.0)
    } else {
        format!("{}m", ms / 60_000)
    }
}

/// How to connect engines to the catalog.
/// A graph answer as text.
fn graph_text(op: &str, v: &Value) -> String {
    let label = |n: &Value| -> String {
        let id = n["id"].as_str().unwrap_or_default();
        id.strip_prefix("o:")
            .map_or_else(|| id.to_string(), str::to_string)
    };
    match op {
        "neighbors" => {
            let list = v["neighbors"].as_array().cloned().unwrap_or_default();
            if v["node"].is_null() {
                return "No such node, or not one you may read.".into();
            }
            if list.is_empty() {
                return "No neighbours.".into();
            }
            list.iter()
                .map(|h| {
                    let arrow = if h["dir"] == "in" { "<-" } else { "->" };
                    format!(
                        "{arrow} {:<12} {}  ({:.2})",
                        h["kind"].as_str().unwrap_or_default(),
                        label(&h["node"]),
                        h["weight"].as_f64().unwrap_or(0.0)
                    )
                })
                .collect::<Vec<_>>()
                .join("\n")
        }
        "suggest" => {
            if v["node"].is_null() {
                return "No such object, or not one you may read.".into();
            }
            let list = v["suggestions"].as_array().cloned().unwrap_or_default();
            if list.is_empty() {
                return "No suggestions.".into();
            }
            list.iter()
                .map(|s| {
                    format!(
                        "{}  ({:.2}){}",
                        label(&s["node"]),
                        s["probability"].as_f64().unwrap_or(0.0),
                        if s["nearDuplicate"] == true {
                            "  near duplicate"
                        } else {
                            ""
                        }
                    )
                })
                .collect::<Vec<_>>()
                .join("\n")
        }
        "path" => {
            if v["found"] != true {
                return "No path (within the depth, through objects you may read).".into();
            }
            v["path"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|s| match s["via"]["kind"].as_str() {
                    None => label(&s["node"]),
                    Some(k) => {
                        let arrow = if s["via"]["dir"] == "in" { "<-" } else { "->" };
                        format!("  {arrow} {k} {arrow} {}", label(&s["node"]))
                    }
                })
                .collect::<Vec<_>>()
                .join("\n")
        }
        _ => {
            let nodes = v["nodes"].as_array().map_or(0, Vec::len);
            let mut out = vec![format!("{nodes} nodes:")];
            for e in v["edges"].as_array().into_iter().flatten() {
                out.push(format!(
                    "  {} -[{}]-> {}",
                    e["src"]
                        .as_str()
                        .unwrap_or_default()
                        .trim_start_matches("o:"),
                    e["kind"].as_str().unwrap_or_default(),
                    e["dst"]
                        .as_str()
                        .unwrap_or_default()
                        .trim_start_matches("o:")
                ));
            }
            out.join("\n")
        }
    }
}

fn catalog_text(url: &str, access_key: &str) -> String {
    format!(
        "Iceberg REST catalog: {url}\nNamespace: metadata (a table per indexed bucket)\n\
Authenticate with OAuth2 client credentials: client id {access_key}, client secret your secret key.\n\n\
DuckDB:\n  INSTALL iceberg; LOAD iceberg;\n  CREATE SECRET fs (TYPE iceberg, CLIENT_ID '{access_key}', CLIENT_SECRET '...', OAUTH2_SERVER_URI '{url}/v1/oauth/tokens');\n  ATTACH 'warehouse' AS fs (TYPE iceberg, ENDPOINT '{url}', SECRET fs);\n  SELECT key, size FROM fs.metadata.\"BUCKET\" WHERE is_latest AND NOT is_delete_marker;\n\n\
PyIceberg:\n  load_catalog('fs', type='rest', uri='{url}', credential='{access_key}:...')\n\n\
Spark:\n  spark.sql.catalog.fs=org.apache.iceberg.spark.SparkCatalog\n  spark.sql.catalog.fs.type=rest\n  spark.sql.catalog.fs.uri={url}\n  spark.sql.catalog.fs.credential={access_key}:...\n  spark.sql.catalog.fs.io-impl=org.apache.iceberg.aws.s3.S3FileIO"
    )
}

#[cfg(test)]
mod tests {
    use super::legacy;

    #[test]
    fn a_url_alias_is_shown_without_its_credentials() {
        assert_eq!(super::alias_label("old"), "old");
        assert_eq!(
            super::alias_label("http://ak:s3cret@minio:9000/"),
            "minio:9000"
        );
        assert_eq!(
            super::alias_label("https://a:b@c@host"),
            "host",
            "a secret holding @ stays hidden"
        );
        let a = super::alias("http://ak:s%2Fcret@127.0.0.1:9000").unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(
            (a.url.as_str(), a.access_key.as_str(), a.secret_key.as_str()),
            ("http://127.0.0.1:9000", "ak", "s/cret")
        );
        assert!(super::alias("http://no-credentials:9000").is_err());
    }

    fn rewrite(cmd: &str) -> Option<String> {
        let words: Vec<&str> = cmd.split(' ').collect();
        legacy(&words).map(|w| w.join(" "))
    }

    #[test]
    fn older_mc_command_forms() {
        assert_eq!(
            rewrite("config host add m http://m:9000 a b").as_deref(),
            Some("alias set m http://m:9000 a b")
        );
        assert_eq!(
            rewrite("policy set download m/b").as_deref(),
            Some("anonymous set download m/b")
        );
        assert_eq!(
            rewrite("admin policy set m readwrite,diag user=alice").as_deref(),
            Some("admin policy attach m readwrite diag --user alice")
        );
        assert_eq!(
            rewrite("admin policy set m readonly group=devs").as_deref(),
            Some("admin policy attach m readonly --group devs")
        );
        assert_eq!(
            rewrite("ilm add --expiry-days 7 m/b").as_deref(),
            Some("ilm rule add --expire-days 7 m/b")
        );
        assert_eq!(
            rewrite("ilm add --expiry-days=7 m/b").as_deref(),
            Some("ilm rule add --expire-days=7 m/b")
        );
        assert_eq!(rewrite("admin policy set m readwrite nobody"), None);
        assert_eq!(rewrite("alias set m http://m:9000 a b"), None);
    }
}
