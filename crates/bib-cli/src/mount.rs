//! `bib mount`: browse a scan as a read-only folder through the loopback NFSv3 (macOS,
//! Linux) or loopback WebDAV (Windows, or any OS with `--webdav`) server of
//! `bib_engine::mount` (no kernel extension, WinFsp, Dokany, macFUSE or FUSE needed).

use std::io::BufRead;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::process::ExitCode;

use bib_engine::mount::{
    mount, mount_command, random_export_path, unmount, MountHandle, MountOptions, MountServer,
};
use bib_engine::{
    default_registry, EngineError, RecoveryContext, ScanSession, ScanStatus, Source, WebDavOptions,
    WebDavServer,
};
use clap::Args;
use serde::Serialize;

use crate::crypto::{OpenedSource, UnlockArgs};
use crate::{open_context, print_json, run_scan, CliResult, TargetArgs};

#[derive(Args)]
pub struct MountArgs {
    /// Session file, or a disk image / device to scan first
    input: PathBuf,
    /// Folder to mount on (created when missing on macOS/Linux) or drive letter on Windows
    /// (e.g. `Z:` or `*`). Optional when `--webdav` is passed on macOS/Linux.
    mountpoint: Option<PathBuf>,
    #[command(flatten)]
    target: TargetArgs,
    #[command(flatten)]
    unlock: UnlockArgs,
    /// Serve via loopback read-only WebDAV HTTP on any OS (default on Windows; NFSv3 is
    /// default on macOS/Linux)
    #[arg(long)]
    webdav: bool,
    /// Only start the server and print the mount command / URL (mount it yourself)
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
    #[serde(skip_serializing_if = "Option::is_none")]
    protocol: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    url: Option<String>,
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

/// Owner of the mount folder, who alone may read the files (Unix).
#[cfg(unix)]
fn folder_owner(p: &std::path::Path) -> Option<(u32, u32)> {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata(p).ok().map(|m| (m.uid(), m.gid()))
}

#[cfg(not(unix))]
fn folder_owner(_p: &std::path::Path) -> Option<(u32, u32)> {
    None
}

pub fn mount_cmd(a: MountArgs) -> CliResult {
    let use_webdav = a.webdav || cfg!(windows);
    let mp_arg = match (&a.mountpoint, use_webdav) {
        (Some(p), _) => Some(p.clone()),
        (None, true) if cfg!(windows) => Some(PathBuf::from("*")),
        (None, true) => None,
        (None, false) => {
            return Err(EngineError::InvalidArgument(
                "missing <MOUNTPOINT> (pass a folder to mount on, or use --webdav)".into(),
            ))
        }
    };

    // On Unix NFS mounts, validate and prepare the empty mount folder first.
    let mut existed = false;
    let needs_local_dir = !use_webdav && !cfg!(windows);
    if needs_local_dir {
        if let Some(mp) = &mp_arg {
            existed = match std::fs::symlink_metadata(mp) {
                Ok(m) if m.is_dir() => true,
                Ok(_) => {
                    return Err(EngineError::InvalidArgument(format!(
                        "{} exists and is not a folder",
                        mp.display()
                    )))
                }
                Err(_) => false,
            };
            if existed && std::fs::read_dir(mp)?.next().is_some() {
                return Err(EngineError::InvalidArgument(format!(
                    "{} is not empty: mount on an empty folder",
                    mp.display()
                )));
            }
        }
    }

    let ctx = open(&a)?;

    let mountpoint = if needs_local_dir {
        let mp = mp_arg
            .as_ref()
            .ok_or_else(|| EngineError::InvalidArgument("missing <MOUNTPOINT>".into()))?;
        // Before anything is created: making the mount folder on the source drive would
        // write to the drive being recovered.
        bib_engine::check_destination(ctx.source(), mp, a.allow_same_device)?;
        if !existed {
            std::fs::create_dir_all(mp)?;
        }
        let canon = std::fs::canonicalize(mp)?;
        if std::fs::read_dir(&canon)?.next().is_some() {
            return Err(EngineError::InvalidArgument(format!(
                "{} is not empty: mount on an empty folder",
                canon.display()
            )));
        }
        Some(canon)
    } else {
        mp_arg
    };

    let handle = if a.webdav {
        let wd_opts = WebDavOptions {
            bind: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), a.port),
            mount_path: random_export_path(),
            ..WebDavOptions::default()
        };
        MountHandle::from_webdav(WebDavServer::start_with_options(ctx, wd_opts)?)
    } else {
        let owner = if a.allow_other {
            None
        } else {
            mountpoint.as_deref().and_then(folder_owner)
        };
        let opts = mount_options(a.port, owner);
        MountServer::start(ctx, opts)?
    };

    let url = handle.url();
    let protocol = if url.is_some() { "webdav" } else { "nfs" };
    let command = if url.is_some() && !cfg!(windows) {
        None
    } else {
        mountpoint
            .as_deref()
            .and_then(|mp| mount_command(handle.local_addr(), handle.export_path(), mp).ok())
    };

    let can_os_mount = !a.no_mount && (cfg!(windows) || url.is_none());
    let (mounted, mount_error) = if !can_os_mount {
        (false, None)
    } else if let Some(mp) = mountpoint.as_deref() {
        match mount(&handle, mp) {
            Ok(()) => (true, None),
            Err(e) => (false, Some(e.to_string())),
        }
    } else {
        (false, None)
    };

    let mp_display = handle
        .mounted_drive()
        .or_else(|| {
            mountpoint
                .as_ref()
                .map(|p| p.to_string_lossy().into_owned())
        })
        .unwrap_or_default();

    let info = MountInfo {
        address: handle.local_addr().to_string(),
        port: handle.port(),
        export: handle.export_path().to_string(),
        mountpoint: mp_display.clone(),
        mounted,
        protocol: Some(protocol),
        url: url.clone(),
        mount_command: command.clone(),
        mount_error: mount_error.clone(),
    };
    if a.json {
        print_json(&info)?;
    } else {
        println!(
            "Serving {} read-only via {protocol} on {} (export {}).",
            a.input.display(),
            info.address,
            info.export
        );
        if let Some(u) = &url {
            println!("WebDAV URL: {u}");
        }
        if mounted {
            println!("Mounted on {}.", info.mountpoint);
        } else {
            if let Some(e) = &mount_error {
                eprintln!("bib: could not mount automatically: {e}");
            }
            match (&command, &url) {
                (Some(c), _) => println!(
                    "Mount it with:\n  {}",
                    c.iter()
                        .map(|s| crate::sessions::shell_quote(s))
                        .collect::<Vec<_>>()
                        .join(" ")
                ),
                (None, Some(u)) => {
                    println!("Connect any WebDAV client (Finder -> Connect to Server, davfs2, or `net use * {u}` on Windows).");
                }
                (None, None) => println!(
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
        let unmount_target = handle
            .mounted_drive()
            .map(PathBuf::from)
            .or(mountpoint.clone());
        if let Some(target) = unmount_target {
            if let Err(e) = unmount(&target) {
                eprintln!(
                    "bib: could not unmount {}: {e}. Unmount it before reusing it.",
                    target.display()
                );
                code = crate::partial_exit();
            }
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
