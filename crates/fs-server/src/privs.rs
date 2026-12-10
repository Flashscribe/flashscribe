//! Started as root in a container: hand the drives to the image's user and
//! run as that user.
//!
//! The images set `FLASHSCRIBE_RUN_AS=flashscribe` and start as root, as
//! MinIO's image does, so that a bind mount Docker created as root
//! (`./data:/data` in a compose file) works without a `user:` line. Before
//! anything is opened, each drive directory is checked:
//!
//! * owned by that user: used as it is;
//! * empty (a fresh bind mount): handed to that user;
//! * holding data owned by someone else: left alone, and the server stays
//!   root, as MinIO's image would run it. Nothing that holds data is
//!   re-owned.
//!
//! Then the process takes that user's identity. Started as any other user
//! (Kubernetes' `runAsUser`, `docker run --user`), or with the variable
//! unset or empty, nothing happens.

use std::path::PathBuf;

/// Directories the server writes at startup: the drives, and the cluster
/// directory in cluster mode.
pub fn server_dirs(opts: &crate::ServeOpts) -> Vec<PathBuf> {
    let mut dirs: Vec<PathBuf> = opts.dirs.iter().map(PathBuf::from).collect();
    if let Some(c) = &opts.cluster {
        dirs.push(c.dir.clone());
    }
    dirs
}

#[cfg(unix)]
pub fn run_as(dirs: &[PathBuf]) -> Result<(), String> {
    use nix::unistd::{Uid, User, chown, setgid, setuid};
    use std::os::unix::fs::MetadataExt;

    let Some(name) = std::env::var("FLASHSCRIBE_RUN_AS")
        .ok()
        .filter(|n| !n.is_empty())
    else {
        return Ok(());
    };
    if !Uid::effective().is_root() {
        return Ok(());
    }
    let user = User::from_name(&name)
        .map_err(|e| format!("FLASHSCRIBE_RUN_AS: {e}"))?
        .ok_or_else(|| format!("FLASHSCRIBE_RUN_AS: no user {name}"))?;
    for d in dirs {
        std::fs::create_dir_all(d).map_err(|e| format!("cannot use drive {}: {e}", d.display()))?;
        let meta = std::fs::metadata(d).map_err(|e| format!("{}: {e}", d.display()))?;
        if meta.uid() == user.uid.as_raw() {
            continue;
        }
        let empty = std::fs::read_dir(d)
            .map_err(|e| format!("{}: {e}", d.display()))?
            .next()
            .is_none();
        if empty {
            chown(d, Some(user.uid), Some(user.gid))
                .map_err(|e| format!("cannot give {} to {name}: {e}", d.display()))?;
        } else {
            eprintln!(
                "note: {} holds files not owned by {name}; running as root (as MinIO's image does)",
                d.display()
            );
            return Ok(());
        }
    }
    drop_groups(user.gid)?;
    setgid(user.gid).map_err(|e| format!("setgid: {e}"))?;
    setuid(user.uid).map_err(|e| format!("setuid: {e}"))?;
    Ok(())
}

/// Leaves `gid` as the only supplementary group.
#[cfg(all(unix, not(target_vendor = "apple")))]
fn drop_groups(gid: nix::unistd::Gid) -> Result<(), String> {
    nix::unistd::setgroups(&[gid]).map_err(|e| format!("setgroups: {e}"))
}

// nix has neither `setgroups` nor `initgroups` on Apple targets, and the
// workspace forbids unsafe code, so the privilege drop (meant for the
// container image) is refused there rather than keeping root's groups.
#[cfg(target_vendor = "apple")]
fn drop_groups(_gid: nix::unistd::Gid) -> Result<(), String> {
    Err("FLASHSCRIBE_RUN_AS is not supported on macOS; run the server as the target user".into())
}

#[cfg(not(unix))]
pub fn run_as(_dirs: &[PathBuf]) -> Result<(), String> {
    Ok(())
}
