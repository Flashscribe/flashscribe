//! In-place binary upgrades (`fsc admin update`), one node at a time.
//!
//! A node fetches the new binary (a raw executable or a release archive),
//! checks its SHA-256, runs it once (`version`) as a self-test, installs it
//! over its own executable (keeping the old one as `<exe>.old`) and
//! restarts by re-executing itself with the same arguments. The restarted
//! process carries `FLASHSCRIBE_UPGRADE_FROM`; if it fails to start, it puts
//! the old binary back and runs that instead (automatic rollback). `fsc`
//! drives the rollout: every node healthy before each step, the upgraded
//! node back with the new build before the next.
//!
//! The on-disk and wire formats carry versions, and every release must read
//! the previous release's, so a cluster runs mixed versions during a
//! rollout.

use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::Duration;

use serde_json::{Value, json};
use sha2::{Digest, Sha256};

/// Set once the server serves: a later failure is not a failed upgrade.
pub static STARTED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Environment variable naming the binary to roll back to.
pub const UPGRADE_FROM: &str = "FLASHSCRIBE_UPGRADE_FROM";
/// Most bytes accepted for a download.
const MAX_DOWNLOAD: u64 = 512 << 20;

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// This process's executable, as it was when the process started (after
/// an install replaces the file, Linux reports the running image as
/// "(deleted)", so the path is taken once, early: see [`init`]).
fn exe() -> Result<PathBuf, String> {
    static EXE: OnceLock<Result<PathBuf, String>> = OnceLock::new();
    EXE.get_or_init(|| {
        std::env::current_exe().map_err(|e| format!("cannot find this executable: {e}"))
    })
    .clone()
}

/// Records the executable's path and build id; call at startup, before
/// any upgrade can replace the file.
pub fn init() {
    let _ = exe();
    let _ = build_id();
}

/// The SHA-256 of this process's executable (first 16 hex digits): what a
/// rollout waits for.
pub fn build_id() -> &'static str {
    static ID: OnceLock<String> = OnceLock::new();
    ID.get_or_init(|| {
        exe()
            .ok()
            .and_then(|p| std::fs::read(p).ok())
            .map(|b| hex(&Sha256::digest(&b))[..16].to_string())
            .unwrap_or_else(|| "unknown".into())
    })
}

/// The release asset for this platform.
fn asset_name() -> String {
    let arch = std::env::consts::ARCH;
    let os = match std::env::consts::OS {
        "linux" => "unknown-linux-musl",
        "macos" => "apple-darwin",
        o => o,
    };
    format!("flashscribe-{arch}-{os}.tar.gz")
}

fn download(agent: &ureq::Agent, url: &str) -> Result<Vec<u8>, String> {
    let resp = agent
        .get(url)
        .timeout(Duration::from_secs(600))
        .call()
        .map_err(|e| format!("{url}: {e}"))?;
    let mut out = Vec::new();
    resp.into_reader()
        .take(MAX_DOWNLOAD)
        .read_to_end(&mut out)
        .map_err(|e| format!("{url}: {e}"))?;
    Ok(out)
}

/// The `flashscribe` file of a gzipped tar archive.
fn from_archive(gz: &[u8]) -> Result<Vec<u8>, String> {
    let mut tar = Vec::new();
    flate2::read::GzDecoder::new(gz)
        .take(MAX_DOWNLOAD)
        .read_to_end(&mut tar)
        .map_err(|e| format!("archive: {e}"))?;
    let mut at = 0;
    while at + 512 <= tar.len() {
        let h = &tar[at..at + 512];
        if h.iter().all(|b| *b == 0) {
            break;
        }
        let field = |r: std::ops::Range<usize>| {
            String::from_utf8_lossy(&h[r])
                .trim_matches(|c: char| c == '\0' || c == ' ')
                .to_string()
        };
        let name = field(0..100);
        let size = usize::from_str_radix(&field(124..136), 8).map_err(|_| "archive: bad size")?;
        let start = at + 512;
        let end = start
            .checked_add(size)
            .filter(|e| *e <= tar.len())
            .ok_or("archive: truncated")?;
        let base = name.trim_start_matches("./");
        if base == "flashscribe" && matches!(h[156], b'0' | 0) {
            return Ok(tar[start..end].to_vec());
        }
        at = start + size.div_ceil(512) * 512;
    }
    Err("archive: no flashscribe binary in it".into())
}

/// Fetches, verifies, self-tests and installs a new binary. Returns its
/// build id; the caller restarts.
pub fn install(req: &Value, agent: &ureq::Agent) -> Result<Value, String> {
    let (url, want) = match (req["url"].as_str(), req["base"].as_str()) {
        (Some(u), _) => (
            u.to_string(),
            req["sha256"].as_str().map(str::to_ascii_lowercase),
        ),
        (None, Some(b)) => {
            let u = format!("{}/{}", b.trim_end_matches('/'), asset_name());
            let sum = String::from_utf8_lossy(&download(agent, &format!("{u}.sha256"))?)
                .split_whitespace()
                .next()
                .map(str::to_ascii_lowercase);
            (u, sum)
        }
        _ => return Err("url (and sha256) or base is required".into()),
    };
    let want = want.ok_or("the SHA-256 of the download is required")?;
    let data = download(agent, &url)?;
    let got = hex(&Sha256::digest(&data));
    if got != want {
        return Err(format!("checksum mismatch: got {got}, expected {want}"));
    }
    let binary = if data.starts_with(&[0x1f, 0x8b]) {
        from_archive(&data)?
    } else {
        data
    };
    let exe = exe()?;
    let new = exe.with_extension("new");
    std::fs::write(&new, &binary).map_err(|e| format!("{}: {e}", new.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&new, std::fs::Permissions::from_mode(0o755))
            .map_err(|e| format!("{}: {e}", new.display()))?;
    }
    // Self-test: the new binary must run on this machine.
    let out = std::process::Command::new(&new)
        .arg("version")
        .output()
        .map_err(|e| format!("the new binary does not run here: {e}"))?;
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    if !out.status.success() || !text.starts_with("flashscribe") {
        let _ = std::fs::remove_file(&new);
        return Err(format!(
            "the new binary failed its self-test: {}",
            text.trim()
        ));
    }
    let old = exe.with_extension("old");
    std::fs::copy(&exe, &old).map_err(|e| format!("{}: {e}", old.display()))?;
    std::fs::rename(&new, &exe).map_err(|e| format!("{}: {e}", exe.display()))?;
    Ok(json!({
        "build": hex(&Sha256::digest(&binary))[..16],
        "version": text.trim(),
        "previous": build_id(),
    }))
}

/// Puts the previous binary (`<exe>.old`) back; the caller restarts.
pub fn rollback() -> Result<Value, String> {
    let exe = exe()?;
    let old = exe.with_extension("old");
    if !old.exists() {
        return Err("no previous binary to roll back to".into());
    }
    let b = std::fs::read(&old).map_err(|e| format!("{}: {e}", old.display()))?;
    std::fs::rename(&old, &exe).map_err(|e| format!("{}: {e}", exe.display()))?;
    Ok(json!({"build": hex(&Sha256::digest(&b))[..16]}))
}

/// Replaces this process with `binary` (same arguments), marking the
/// restart as an upgrade from `from` (for the automatic rollback).
pub fn reexec(binary: &Path, from: Option<&Path>) -> String {
    let mut cmd = std::process::Command::new(binary);
    cmd.args(std::env::args_os().skip(1));
    match from {
        Some(f) => {
            cmd.env(UPGRADE_FROM, f);
        }
        None => {
            cmd.env_remove(UPGRADE_FROM);
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        // Only returns on failure.
        format!("restart failed: {}", cmd.exec())
    }
    #[cfg(not(unix))]
    {
        match cmd.spawn() {
            Ok(_) => std::process::exit(0),
            Err(e) => format!("restart failed: {e}"),
        }
    }
}

/// After a failed start: if this process is a fresh upgrade, restores the
/// previous binary and runs it. Returns only if there is nothing to roll
/// back to (or that failed).
pub fn rollback_on_failure(err: &str) {
    if STARTED.load(std::sync::atomic::Ordering::SeqCst) {
        return;
    }
    let Some(from) = std::env::var_os(UPGRADE_FROM) else {
        return;
    };
    let (Ok(exe), from) = (exe(), PathBuf::from(from)) else {
        return;
    };
    if !from.exists() {
        return;
    }
    eprintln!("upgrade: the new binary failed to start ({err}); rolling back");
    if std::fs::rename(&from, &exe).is_ok() {
        eprintln!("{}", reexec(&exe, None));
    }
}

/// The executable path a restart runs (after `install`/`rollback`).
pub fn current() -> Result<PathBuf, String> {
    exe()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_the_binary_in_a_release_archive() {
        // A tar with `./fsc` then `./flashscribe`, gzipped.
        fn entry(name: &str, data: &[u8]) -> Vec<u8> {
            let mut h = [0u8; 512];
            h[..name.len()].copy_from_slice(name.as_bytes());
            let size = format!("{:011o}\0", data.len());
            h[124..136].copy_from_slice(size.as_bytes());
            h[156] = b'0';
            let mut out = h.to_vec();
            out.extend_from_slice(data);
            out.resize(512 + data.len().div_ceil(512) * 512, 0);
            out
        }
        let mut tar = entry("./fsc", b"not this");
        tar.extend(entry("./flashscribe", b"the server"));
        tar.extend([0u8; 1024]);
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        std::io::Write::write_all(&mut gz, &tar).expect("gzip");
        let gz = gz.finish().expect("gzip");
        assert_eq!(from_archive(&gz).expect("found"), b"the server");
    }
}
