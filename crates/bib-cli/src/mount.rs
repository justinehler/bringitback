//! `bib mount`: browse a scan as a read-only folder through the loopback NFS server
//! of `bib_engine::mount` (no kernel extension, macFUSE or FUSE needed).

use std::io::BufRead;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::process::ExitCode;

use bib_engine::mount::{
    mount, mount_command, random_export_path, unmount, MountOptions, MountServer,
};
use bib_engine::{default_registry, EngineError, RecoveryContext, ScanSession, ScanStatus, Source};
use clap::Args;
use serde::Serialize;

use crate::crypto::{OpenedSource, UnlockArgs};
use crate::{open_context, print_json, run_scan, CliResult, TargetArgs};

#[derive(Args)]
pub struct MountArgs {
    /// Session file, or a disk image / device to scan first
    input: PathBuf,
    /// Folder to mount on (created when missing)
    mountpoint: PathBuf,
    #[command(flatten)]
    target: TargetArgs,
    #[command(flatten)]
    unlock: UnlockArgs,
    /// Only start the server and print the mount command (run it yourself)
    #[arg(long)]
    no_mount: bool,
    /// Let every local user read the mounted files (default: only the owner of the
    /// mount folder, and the administrator)
    #[arg(long)]
    allow_other: bool,
    /// Allow the mount folder to be on the source drive (creating it writes to the
    /// drive being recovered; unsafe)
    #[arg(long)]
    allow_same_device: bool,
    /// TCP port on 127.0.0.1 (default: any free port)
    #[arg(long, default_value_t = 0)]
    port: u16,
    /// JSON output (printed once the server is ready)
    #[arg(long)]
    json: bool,
}

#[derive(Serialize)]
struct MountInfo {
    address: String,
    port: u16,
    export: String,
    mountpoint: String,
    mounted: bool,
    mount_command: Option<Vec<String>>,
    mount_error: Option<String>,
}

/// The scan to serve: a saved session, or a fresh in-memory scan of a source.
fn open(a: &MountArgs) -> CliResult<RecoveryContext> {
    if ScanSession::is_session_file(&a.input) {
        return Ok(open_context(&a.input, &a.unlock)?.0);
    }
    let outer = Source::open(&a.input)?;
    let OpenedSource {
        source,
        container,
        engine_credentials: creds,
    } = crate::crypto::open_for_scan(outer, a.target.selection(), &a.unlock, a.json)?;
    let mut session = ScanSession::in_memory()?;
    let summary = run_scan(
        &source,
        &a.target.config(creds.clone(), container.is_some())?,
        &mut session,
        a.json,
    )?;
    if summary.status != ScanStatus::Completed {
        return Err(EngineError::InvalidArgument(format!(
            "the scan did not complete: {}",
            summary.error.unwrap_or_else(|| "stopped".into())
        )));
    }
    RecoveryContext::with_source(&default_registry(), session, source, creds.as_ref())
}

/// Owner of the mount folder, who alone may read the files (Unix).
#[cfg(unix)]
/// Server options: a private mount (`owner` set) gets a per-mount secret export path,
/// so other local users can neither list nor mount it with a guessed path.
fn mount_options(port: u16, owner: Option<(u32, u32)>) -> MountOptions {
    MountOptions {
        bind: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port),
        export_path: if owner.is_some() {
            random_export_path()
        } else {
            "/".into()
        },
        owner,
        ..MountOptions::default()
    }
}

fn folder_owner(p: &std::path::Path) -> Option<(u32, u32)> {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata(p).ok().map(|m| (m.uid(), m.gid()))
}

#[cfg(not(unix))]
fn folder_owner(_p: &std::path::Path) -> Option<(u32, u32)> {
    None
}

pub fn mount_cmd(a: MountArgs) -> CliResult {
    // Cheap checks first, so a scan is not run for a mount that cannot happen.
    let existed = match std::fs::symlink_metadata(&a.mountpoint) {
        Ok(m) if m.is_dir() => true,
        Ok(_) => {
            return Err(EngineError::InvalidArgument(format!(
                "{} exists and is not a folder",
                a.mountpoint.display()
            )))
        }
        Err(_) => false,
    };
    if existed && std::fs::read_dir(&a.mountpoint)?.next().is_some() {
        return Err(EngineError::InvalidArgument(format!(
            "{} is not empty: mount on an empty folder",
            a.mountpoint.display()
        )));
    }
    let ctx = open(&a)?;
    // Before anything is created: making the mount folder on the source drive would
    // write to the drive being recovered.
    bib_engine::check_destination(ctx.source(), &a.mountpoint, a.allow_same_device)?;
    if !existed {
        std::fs::create_dir_all(&a.mountpoint)?;
    }
    let mountpoint = std::fs::canonicalize(&a.mountpoint)?;
    if std::fs::read_dir(&mountpoint)?.next().is_some() {
        return Err(EngineError::InvalidArgument(format!(
            "{} is not empty: mount on an empty folder",
            mountpoint.display()
        )));
    }
    let owner = if a.allow_other {
        None
    } else {
        folder_owner(&mountpoint)
    };
    let opts = mount_options(a.port, owner);
    let handle = MountServer::start(ctx, opts)?;
    let command = mount_command(handle.local_addr(), handle.export_path(), &mountpoint).ok();
    let (mounted, mount_error) = if a.no_mount {
        (false, None)
    } else {
        match mount(&handle, &mountpoint) {
            Ok(()) => (true, None),
            Err(e) => (false, Some(e.to_string())),
        }
    };
    let info = MountInfo {
        address: handle.local_addr().to_string(),
        port: handle.port(),
        export: handle.export_path().to_string(),
        mountpoint: mountpoint.to_string_lossy().into_owned(),
        mounted,
        mount_command: command.clone(),
        mount_error: mount_error.clone(),
    };
    if a.json {
        print_json(&info)?;
    } else {
        println!(
            "Serving {} read-only on {} (export {}).",
            a.input.display(),
            info.address,
            info.export
        );
        if mounted {
            println!("Mounted on {}.", info.mountpoint);
        } else {
            if let Some(e) = &mount_error {
                eprintln!("bib: could not mount automatically: {e}");
            }
            match &command {
                Some(c) => println!(
                    "Mount it with:\n  {}",
                    c.iter()
                        .map(|s| crate::sessions::shell_quote(s))
                        .collect::<Vec<_>>()
                        .join(" ")
                ),
                None => println!(
                    "Mount it with an NFSv3 client: 127.0.0.1:{} (TCP port {}, mount port {}, \
                     no locking).",
                    info.export, info.port, info.port
                ),
            }
        }
        println!("Press Enter (or close standard input) to unmount and stop.");
    }
    // Wait for Enter or end of input: the desktop app or a script stops the server by
    // closing our standard input.
    let mut line = String::new();
    let _ = std::io::stdin().lock().read_line(&mut line);
    let mut code = ExitCode::SUCCESS;
    if mounted {
        if let Err(e) = unmount(&mountpoint) {
            eprintln!(
                "bib: could not unmount {}: {e}. Unmount it before reusing the folder \
                 (umount {}).",
                mountpoint.display(),
                crate::sessions::shell_quote(&mountpoint.to_string_lossy())
            );
            code = crate::partial_exit();
        }
    }
    let calls = handle
        .stats()
        .calls
        .load(std::sync::atomic::Ordering::Relaxed);
    handle.shutdown();
    if !a.json {
        println!("Stopped after {calls} requests.");
    }
    Ok(code)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn private_mounts_use_a_secret_export_path() {
        let private = mount_options(0, Some((501, 20)));
        assert!(private.export_path.starts_with("/bib-"));
        assert_eq!(private.export_path.len(), 5 + 32);
        assert_ne!(
            private.export_path,
            mount_options(0, Some((501, 20))).export_path
        );
        assert_eq!(private.owner, Some((501, 20)));
        let shared = mount_options(2049, None);
        assert_eq!(shared.export_path, "/");
        assert_eq!(shared.bind.port(), 2049);
    }
}
