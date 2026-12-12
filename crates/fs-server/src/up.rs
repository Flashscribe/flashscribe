//! `flashscribe up`: set up a server in one command and start it.
//!
//! 1. Picks the drives: the ones given, or empty mounted filesystems found on
//!    this machine (after confirmation), or a single data directory. It
//!    never formats or partitions devices.
//! 2. Explains the erasure layout the drive count gives.
//! 3. Writes root credentials and an SSE master key into a 0600 environment
//!    file, unless one exists (re-running `up` is safe and keeps them).
//! 4. Generates a local CA and a TLS certificate (unless `--no-tls`).
//! 5. Installs and starts a systemd unit (Linux) or launchd agent (macOS),
//!    or runs in the foreground (`--foreground`, or no service manager).
//! 6. Prints the URL, the credentials file and a ready `fsc alias` line.

use std::io::{BufRead, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use fs_core_io::real::OsEntropy;
use fs_core_io::{Entropy, EntropyExt};

use super::{expand, normalize_address, tls};

struct Paths {
    config: PathBuf,
    data: PathBuf,
    root: bool,
}

fn is_root() -> bool {
    // Linux: the effective uid from /proc; elsewhere, the user name.
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines()
                .find(|l| l.starts_with("Uid:"))
                .and_then(|l| l.split_whitespace().nth(2).map(|u| u == "0"))
        })
        .unwrap_or_else(|| std::env::var("USER").is_ok_and(|u| u == "root"))
}

fn paths() -> Paths {
    if is_root() {
        return Paths {
            config: "/etc/flashscribe".into(),
            data: "/var/lib/flashscribe".into(),
            root: true,
        };
    }
    let home = PathBuf::from(std::env::var_os("HOME").unwrap_or_else(|| ".".into()));
    Paths {
        config: home.join(".config/flashscribe"),
        data: home.join(".local/share/flashscribe"),
        root: false,
    }
}

/// Mounted filesystems that look like dedicated, empty data drives.
fn find_empty_drives() -> Vec<PathBuf> {
    let Ok(mounts) = std::fs::read_to_string("/proc/mounts") else {
        return Vec::new();
    };
    let skip = [
        "/boot",
        "/proc",
        "/sys",
        "/run",
        "/dev",
        "/snap",
        "/var/lib/docker",
        "/tmp",
        "/home",
    ];
    let mut out = Vec::new();
    for line in mounts.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        let [dev, mnt, fstype, ..] = f[..] else {
            continue;
        };
        if !dev.starts_with("/dev/")
            || !matches!(fstype, "ext4" | "xfs" | "btrfs" | "zfs" | "f2fs" | "ext3")
            || mnt == "/"
            || skip
                .iter()
                .any(|s| mnt == *s || mnt.starts_with(&format!("{s}/")))
        {
            continue;
        }
        let empty = std::fs::read_dir(mnt).is_ok_and(|rd| {
            rd.filter_map(Result::ok)
                .all(|e| e.file_name() == "lost+found" || e.file_name() == "flashscribe")
        });
        if empty {
            out.push(PathBuf::from(mnt).join("flashscribe"));
        }
    }
    out
}

fn confirm(question: &str, yes: bool) -> bool {
    if yes {
        return true;
    }
    if !std::io::stdin().is_terminal() {
        eprintln!("{question} [y/N]: no terminal to ask; pass --yes to accept");
        return false;
    }
    eprint!("{question} [y/N] ");
    let _ = std::io::stderr().flush();
    let mut line = String::new();
    let _ = std::io::stdin().lock().read_line(&mut line);
    matches!(line.trim(), "y" | "Y" | "yes")
}

fn random(n: usize, alphabet: &[u8]) -> String {
    let e = OsEntropy::new();
    (0..n)
        .map(|_| alphabet[(e.next_u64() % alphabet.len() as u64) as usize] as char)
        .collect()
}

fn write_private(p: &Path, content: &str) -> Result<(), String> {
    if let Some(d) = p.parent() {
        std::fs::create_dir_all(d).map_err(|e| format!("{}: {e}", d.display()))?;
    }
    std::fs::write(p, content).map_err(|e| format!("{}: {e}", p.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("{}: {e}", p.display()))?;
    }
    Ok(())
}

/// Reads `KEY=VALUE` lines.
fn read_env(p: &Path) -> Vec<(String, String)> {
    std::fs::read_to_string(p)
        .unwrap_or_default()
        .lines()
        .filter(|l| !l.trim_start().starts_with('#'))
        .filter_map(|l| l.split_once('='))
        .map(|(k, v)| (k.trim().to_string(), v.trim().trim_matches('"').to_string()))
        .collect()
}

fn layout_text(n: usize) -> String {
    let l = fs_ec::Layout::for_drives(n, 1 << 20);
    if l.m == 0 {
        return format!("{n} drive → no parity: data is NOT protected against drive loss");
    }
    format!(
        "{n} drives → {} data + {} parity per object, tolerates {} drive failure{}, {}% usable",
        l.k,
        l.m,
        l.m,
        if l.m == 1 { "" } else { "s" },
        l.k * 100 / n
    )
}

fn hostname() -> Option<String> {
    std::fs::read_to_string("/etc/hostname")
        .ok()
        .map(|h| h.trim().to_string())
        .filter(|h| !h.is_empty())
        .or_else(|| {
            Command::new("hostname")
                .output()
                .ok()
                .and_then(|o| String::from_utf8(o.stdout).ok())
                .map(|h| h.trim().to_string())
                .filter(|h| !h.is_empty())
        })
}

fn has(cmd: &str) -> bool {
    Command::new("sh")
        .arg("-c")
        .arg(format!("command -v {cmd} >/dev/null 2>&1"))
        .status()
        .is_ok_and(|s| s.success())
}

/// Installs and starts the service; `Ok(false)` if there is no service manager.
/// Stops a service an earlier `flashscribe up` installed, so a re-run does
/// not find its own server on the port. Quiet when there is none.
fn stop_own_service(p: &Paths) {
    let quiet = |c: &mut Command| {
        let _ = c.stdout(Stdio::null()).stderr(Stdio::null()).status();
    };
    if cfg!(target_os = "macos") {
        let home = PathBuf::from(std::env::var_os("HOME").unwrap_or_default());
        let plist = home.join("Library/LaunchAgents/dev.flashscribe.server.plist");
        if plist.exists() {
            quiet(Command::new("launchctl").arg("unload").arg(&plist));
        }
    } else if has("systemctl") {
        let mut c = Command::new("systemctl");
        if !p.root {
            c.arg("--user");
        }
        quiet(c.args(["stop", "flashscribe"]));
    }
}

/// Whether something already accepts connections on `port` locally. On
/// macOS a server bound to 127.0.0.1 wins over one bound to all addresses,
/// so a second server would start but never be reached.
fn port_in_use(port: u16) -> bool {
    use std::net::{SocketAddr, TcpStream};
    use std::time::Duration;
    ["127.0.0.1", "[::1]"].iter().any(|h| {
        format!("{h}:{port}")
            .parse::<SocketAddr>()
            .is_ok_and(|a| TcpStream::connect_timeout(&a, Duration::from_millis(300)).is_ok())
    })
}

fn install_service(p: &Paths, env_file: &Path) -> Result<bool, String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    if cfg!(target_os = "macos") {
        let home = PathBuf::from(std::env::var_os("HOME").unwrap_or_default());
        let plist = home.join("Library/LaunchAgents/dev.flashscribe.server.plist");
        let mut vars = String::new();
        for (k, v) in read_env(env_file) {
            vars.push_str(&format!("      <key>{k}</key><string>{v}</string>\n"));
        }
        let log = p.data.join("flashscribe.log");
        let body = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\"><dict>\n  <key>Label</key><string>dev.flashscribe.server</string>\n  <key>ProgramArguments</key><array><string>{}</string><string>server</string></array>\n  <key>EnvironmentVariables</key><dict>\n{vars}  </dict>\n  <key>RunAtLoad</key><true/>\n  <key>KeepAlive</key><true/>\n  <key>StandardErrorPath</key><string>{}</string>\n</dict></plist>\n",
            exe.display(),
            log.display()
        );
        write_private(&plist, &body)?;
        let ok = Command::new("launchctl")
            .args(["load", "-w"])
            .arg(&plist)
            .status()
            .is_ok_and(|s| s.success());
        return if ok {
            Ok(true)
        } else {
            Err("launchctl load failed".into())
        };
    }
    if !has("systemctl") || !Path::new("/run/systemd/system").exists() {
        return Ok(false);
    }
    let (unit_dir, user_flag, wanted) = if p.root {
        (
            PathBuf::from("/etc/systemd/system"),
            None,
            "multi-user.target",
        )
    } else {
        let home = PathBuf::from(std::env::var_os("HOME").unwrap_or_default());
        (
            home.join(".config/systemd/user"),
            Some("--user"),
            "default.target",
        )
    };
    let unit = format!(
        "[Unit]\nDescription=Flashscribe object storage\nDocumentation=https://github.com/flashscribe/flashscribe\nWants=network-online.target\nAfter=network-online.target\n\n[Service]\nType=simple\nEnvironmentFile={}\nExecStart={} server\nRestart=always\nRestartSec=2\nLimitNOFILE=1048576\nTimeoutStopSec=30\n\n[Install]\nWantedBy={wanted}\n",
        env_file.display(),
        exe.display()
    );
    std::fs::create_dir_all(&unit_dir).map_err(|e| format!("{}: {e}", unit_dir.display()))?;
    let path = unit_dir.join("flashscribe.service");
    std::fs::write(&path, unit).map_err(|e| format!("{}: {e}", path.display()))?;
    let ctl = |args: &[&str]| {
        let mut c = Command::new("systemctl");
        if let Some(f) = user_flag {
            c.arg(f);
        }
        c.args(args).status().is_ok_and(|s| s.success())
    };
    if !(ctl(&["daemon-reload"])
        && ctl(&["enable", "--now", "flashscribe"])
        && ctl(&["restart", "flashscribe"]))
    {
        return Err(format!("systemctl could not start {}", path.display()));
    }
    eprintln!(
        "service: {} (systemctl{} status flashscribe)",
        path.display(),
        user_flag.map_or(String::new(), |f| format!(" {f}"))
    );
    Ok(true)
}

/// Runs `flashscribe up`.
pub fn run(args: &[String]) -> Result<(), String> {
    let mut drives: Vec<String> = Vec::new();
    let mut address = ":9000".to_string();
    let mut domain: Option<String> = None;
    let (mut no_tls, mut no_service, mut yes, mut foreground) = (false, false, false, false);
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--address" => address = it.next().ok_or("--address needs a value")?.clone(),
            "--domain" => domain = Some(it.next().ok_or("--domain needs a value")?.clone()),
            "--no-tls" => no_tls = true,
            "--no-service" => no_service = true,
            "--foreground" => foreground = true,
            "--yes" | "-y" => yes = true,
            f if f.starts_with('-') => return Err(format!("unknown flag {f}")),
            d => drives.extend(expand(d)?),
        }
    }
    let p = paths();
    let env_file = p.config.join("flashscribe.env");
    let existing = read_env(&env_file);
    let get = |k: &str| {
        existing
            .iter()
            .find(|(n, _)| n == k)
            .map(|(_, v)| v.clone())
    };

    // 1. Drives.
    if drives.is_empty()
        && let Some(v) = get("FLASHSCRIBE_VOLUMES")
    {
        drives = v.split_whitespace().map(str::to_string).collect();
        eprintln!("drives: keeping the configured {}", drives.join(" "));
    }
    if drives.is_empty() {
        let found = find_empty_drives();
        if !found.is_empty() {
            eprintln!("found {} empty mounted filesystem(s):", found.len());
            for d in &found {
                eprintln!("  {}", d.display());
            }
            if confirm("use them as Flashscribe drives?", yes) {
                drives = found.iter().map(|d| d.display().to_string()).collect();
            }
        }
    }
    if drives.is_empty() {
        let d = p.data.join("drive1");
        eprintln!(
            "drives: none given or found; using {} (one drive, no redundancy — pass drive paths for erasure coding)",
            d.display()
        );
        drives.push(d.display().to_string());
    }
    for d in &drives {
        std::fs::create_dir_all(d).map_err(|e| format!("cannot use drive {d}: {e}"))?;
    }
    // 2. Layout.
    eprintln!("layout: {}", layout_text(drives.len()));

    // 3. Credentials and master key (kept across re-runs).
    let user = get("FLASHSCRIBE_ROOT_USER").unwrap_or_else(|| "admin".into());
    let pass = get("FLASHSCRIBE_ROOT_PASSWORD").unwrap_or_else(|| {
        random(
            32,
            b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789",
        )
    });
    let kms = get("FLASHSCRIBE_KMS_SECRET_KEY").unwrap_or_else(|| {
        use base64::Engine;
        let e = OsEntropy::new();
        let mut k = [0u8; 32];
        e.fill_bytes(&mut k);
        format!(
            "flashscribe-default:{}",
            base64::engine::general_purpose::STANDARD.encode(k)
        )
    });
    let address = normalize_address(&address);

    // 4. TLS.
    let certs = p.config.join("certs");
    if !no_tls {
        let mut names = vec![
            "localhost".to_string(),
            "127.0.0.1".to_string(),
            "::1".to_string(),
        ];
        names.extend(hostname());
        names.extend(domain.clone());
        if tls::generate(&certs, &names)? {
            eprintln!(
                "tls: generated a local CA and certificate in {}",
                certs.display()
            );
        }
    }
    let mut env = format!(
        "# Written by `flashscribe up`. Keep this file private (it holds the root credentials).\nFLASHSCRIBE_ROOT_USER={user}\nFLASHSCRIBE_ROOT_PASSWORD={pass}\nFLASHSCRIBE_VOLUMES={}\nFLASHSCRIBE_ADDRESS={address}\nFLASHSCRIBE_KMS_SECRET_KEY={kms}\n",
        drives.join(" ")
    );
    if !no_tls {
        env.push_str(&format!("FLASHSCRIBE_CERTS_DIR={}\n", certs.display()));
    }
    if let Some(d) = &domain {
        env.push_str(&format!("FLASHSCRIBE_DOMAIN={d}\n"));
    }
    write_private(&env_file, &env)?;

    // 5. Service, or the foreground.
    let port = address.rsplit(':').next().unwrap_or("9000");
    if !no_service && !foreground {
        stop_own_service(&p);
    }
    if let Ok(n) = port.parse::<u16>()
        && port_in_use(n)
    {
        return Err(format!(
            "port {n} is already in use on this machine (another Flashscribe, MinIO or other server). \
             Stop it, or choose another port: flashscribe up --address :{}",
            n.saturating_add(100)
        ));
    }
    let host = domain.clone().unwrap_or_else(|| "localhost".into());
    let scheme = if no_tls { "http" } else { "https" };
    let url = format!("{scheme}://{host}:{port}");
    let summary = || {
        eprintln!("\nFlashscribe is set up.");
        eprintln!("  S3 endpoint  {url}");
        eprintln!("  console      {url}/flashscribe/console/");
        eprintln!("  credentials  {} (root user {user})", env_file.display());
        if !no_tls {
            eprintln!(
                "  CA           {}  (trust it, or pass it to clients)",
                certs.join("CAs/flashscribe-ca.crt").display()
            );
        }
        eprintln!(
            "\n  fsc alias set local {url} {user} {pass}{}",
            if no_tls {
                String::new()
            } else {
                format!(" --ca {}", certs.join("CAs/flashscribe-ca.crt").display())
            }
        );
    };
    if !no_service && !foreground {
        match install_service(&p, &env_file) {
            Ok(true) => {
                summary();
                return Ok(());
            }
            Ok(false) => eprintln!(
                "service: no systemd or launchd here; running in the foreground (Ctrl-C stops it)"
            ),
            Err(e) => eprintln!("service: {e}; running in the foreground"),
        }
    }
    summary();
    eprintln!();
    // Run the server as a child with the environment file applied, so this
    // process never mutates its own environment.
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let status = Command::new(exe)
        .arg("server")
        .envs(read_env(&env_file))
        .status()
        .map_err(|e| e.to_string())?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("server exited with {status}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layouts_are_explained() {
        assert!(layout_text(1).contains("NOT protected"));
        assert_eq!(
            layout_text(4),
            "4 drives → 2 data + 2 parity per object, tolerates 2 drive failures, 50% usable"
        );
        assert!(layout_text(12).contains("8 data + 4 parity"));
    }
}
