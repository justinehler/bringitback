//! Virtual read-only mount: a scan served over loopback NFSv3 (macOS/Linux) or
//! loopback read-only WebDAV (Windows) via [`bib_engine::mount`].
//!
//! One server per scan session, listening on `127.0.0.1:<ephemeral port>` and answering
//! only read procedures. When the UI names a folder (macOS/Linux) or drive letter
//! (Windows), the operating system's client is asked to mount it there (macOS `mount_nfs`,
//! Linux `mount -t nfs`, Windows `net use` + WebClient); when that needs administrator
//! rights (Linux, unless the app runs as root) or there is no folder/drive letter yet,
//! the server keeps running and the exact command to mount it by hand comes back.
//!
//! Servers stop with [`Backend::unmount_session`], when their scan is closed, when the
//! source they read goes away (a removed array, a re-locked container) and on
//! [`Backend::shutdown`]. A folder mounted by the app is unmounted before its server
//! stops, so the client never waits on a server that is gone.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use bib_engine::{
    MountHandle, MountOptions, MountServer, RecoveryContext, ScanSession as EngineSession,
};
use bib_io::BlockDevice;

#[cfg(not(target_os = "windows"))]
use super::absolute;
use super::{lock, open_session_source, Backend, InteractiveBlockDevice};
use crate::error::{BridgeError, BridgeResult};
use crate::models::MountStatus;

/// A running loopback server of one scan.
pub(super) struct ActiveMount {
    /// Dropping it stops the server.
    handle: MountHandle,
    /// The source the server reads (to stop it when that source goes away).
    pub source_path: PathBuf,
    /// Where the app mounted it (`None` when it isn't mounted by the app).
    mounted_at: Option<PathBuf>,
    status: MountStatus,
}

/// `'…'`-quotes a shell argument unless it is plainly safe.
fn shell_quote(a: &str) -> String {
    let safe = !a.is_empty()
        && a.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_./=,:@%+".contains(&b));
    if safe {
        a.to_string()
    } else {
        format!("'{}'", a.replace('\'', r"'\''"))
    }
}

/// The owner reported for served files (the user running the app), so only that user
/// (and root) can read them unless `allow_other` is set.
#[cfg(unix)]
fn current_owner(work_dir: &Path) -> Option<(u32, u32)> {
    use std::os::unix::fs::MetadataExt;
    // The work folder is created by this process, so it carries our uid / gid.
    std::fs::metadata(work_dir).ok().map(|m| (m.uid(), m.gid()))
}

#[cfg(not(unix))]
fn current_owner(_work_dir: &Path) -> Option<(u32, u32)> {
    None
}

/// `true` when the app can run `mount` / `net use` itself: always on macOS and Windows,
/// only as root on Linux, never elsewhere.
#[cfg(any(target_os = "macos", target_os = "windows"))]
fn can_mount_directly() -> bool {
    true
}

#[cfg(target_os = "linux")]
fn can_mount_directly() -> bool {
    use std::os::unix::fs::MetadataExt;
    // `/proc/self` is owned by the effective user of this process.
    std::fs::metadata("/proc/self").is_ok_and(|m| m.uid() == 0)
}

#[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
fn can_mount_directly() -> bool {
    false
}

/// A folder the user can mount at when none was chosen.
fn suggested_mountpoint(label: &str) -> PathBuf {
    let base = std::env::var_os("HOME")
        .map(PathBuf::from)
        .filter(|h| h.is_absolute())
        .unwrap_or_else(std::env::temp_dir);
    let clean: String = label
        .chars()
        .map(|c| {
            if c.is_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '-'
            }
        })
        .take(40)
        .collect();
    let clean = clean.trim_matches('-');
    base.join(if clean.is_empty() {
        "BringItBack-mount".to_string()
    } else {
        format!("BringItBack-{clean}")
    })
}

/// The copyable shell command that mounts `handle` at `mountpoint`, or `None` where the
/// platform's NFS client can't reach a loopback server on a custom port.
fn manual_command(handle: &MountHandle, mountpoint: &Path, create_dir: bool) -> Option<String> {
    let cmd = handle.mount_command(mountpoint).ok()?;
    let mut line: Vec<String> = cmd.iter().map(|a| shell_quote(a)).collect();
    if cfg!(target_os = "linux") {
        line.insert(0, "sudo".into());
    }
    let mount = line.join(" ");
    Some(if create_dir && !cfg!(target_os = "windows") {
        format!(
            "mkdir -p {} && {mount}",
            shell_quote(&mountpoint.to_string_lossy())
        )
    } else {
        mount
    })
}

/// Server options: a private mount (`owner` set) gets a per-mount secret export path,
/// so other local users can neither list nor mount it with a guessed path.
fn mount_options(owner: Option<(u32, u32)>) -> MountOptions {
    MountOptions {
        export_path: if owner.is_some() {
            bib_engine::mount::random_export_path()
        } else {
            "/".into()
        },
        owner,
        ..MountOptions::default()
    }
}

/// Checks (or creates) the folder to mount at: it must be an empty folder so mounting
/// never hides files.
#[cfg(not(target_os = "windows"))]
fn prepare_mountpoint(mp: &Path) -> BridgeResult<()> {
    match std::fs::symlink_metadata(mp) {
        Ok(m) if m.file_type().is_symlink() => Err(BridgeError::InvalidInput(format!(
            "“{}” is a link. Choose an empty folder to mount the scan at.",
            mp.display()
        ))),
        Ok(m) if !m.is_dir() => Err(BridgeError::InvalidInput(format!(
            "“{}” isn't a folder. Choose an empty folder to mount the scan at.",
            mp.display()
        ))),
        Ok(_) => {
            let busy = std::fs::read_dir(mp)?.next().is_some();
            if busy {
                return Err(BridgeError::InvalidInput(format!(
                    "“{}” isn't empty. Choose an empty folder so mounting doesn't hide its \
                     files.",
                    mp.display()
                )));
            }
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            std::fs::create_dir_all(mp)?;
            Ok(())
        }
        Err(e) => Err(e.into()),
    }
}

impl Backend {
    /// Serves a scan read-only over loopback NFSv3 and, with `mountpoint`, asks the
    /// operating system to mount it there. Serving again (for example with another
    /// folder) replaces the previous server of that scan.
    pub fn mount_session(
        &self,
        session_id: &str,
        mountpoint: Option<&str>,
        allow_other: bool,
    ) -> BridgeResult<MountStatus> {
        let h = self.handle(session_id)?;
        let mp = {
            #[cfg(target_os = "windows")]
            {
                mountpoint
                    .map(str::trim)
                    .filter(|m| !m.is_empty())
                    .map(PathBuf::from)
            }
            #[cfg(not(target_os = "windows"))]
            {
                mountpoint
                    .map(str::trim)
                    .filter(|m| !m.is_empty())
                    .map(absolute)
                    .transpose()?
            }
        };
        if let Some(cur) = self.get_mount_status(session_id) {
            let same_place = cur.mountpoint.as_deref().map(Path::new) == mp.as_deref();
            if cur.active && same_place && (cur.mounted || mp.is_none()) {
                return Ok(cur);
            }
            self.stop_mount(session_id, true)?;
        }
        // Reads go through the drive's priority gate one at a time, like recovery: a
        // scan of the same drive pauses only while the mount is being read.
        let view = h.active_view();
        let session = EngineSession::open(&view.path)?;
        let creds = h.creds();
        let (resolved_path, raw_source) =
            open_session_source(&self.inner, &session, Some(&h.source_path()))?;
        #[cfg(not(target_os = "windows"))]
        if let Some(mp) = &mp {
            // Never create (or mount onto) a folder on the drive being recovered: check
            // the destination before `prepare_mountpoint` may create it.
            self.guard_destination(&resolved_path, mp)?;
            prepare_mountpoint(mp)?;
        }
        let gate = self.inner.io_priority.gate(&resolved_path);
        let source = raw_source.map_device(move |d| {
            Arc::new(InteractiveBlockDevice {
                inner: d,
                gate: Arc::clone(&gate),
            }) as Arc<dyn BlockDevice>
        });
        let ctx =
            RecoveryContext::with_source(&self.inner.registry, session, source, creds.as_ref())?;
        let handle = MountServer::start(
            ctx,
            mount_options(if allow_other {
                None
            } else {
                current_owner(&self.inner.work_dir)
            }),
        )?;

        let mut status = MountStatus {
            session_id: session_id.to_string(),
            active: true,
            port: handle.port(),
            mountpoint: mp.as_ref().map(|p| p.to_string_lossy().into_owned()),
            mounted: false,
            manual_command: None,
            note: None,
        };
        let mut mounted_at = None;
        let supported = cfg!(any(
            target_os = "macos",
            target_os = "linux",
            target_os = "windows"
        ));
        match &mp {
            _ if !supported => {
                status.note = Some(
                    "The read-only server is running, but this system's mount client can't \
                     connect to it. Recover the files instead."
                        .into(),
                );
            }
            None => {
                let suggested = if cfg!(target_os = "windows") {
                    PathBuf::from("*")
                } else {
                    suggested_mountpoint(&h.source_label())
                };
                status.manual_command = manual_command(&handle, &suggested, true);
                status.note = Some(if cfg!(target_os = "windows") {
                    "The read-only loopback WebDAV server is running. Choose a drive letter \
                     (such as Z: or *) to map it, or run the command to map it yourself."
                        .into()
                } else {
                    "The read-only server is running. Choose an empty folder to mount it, or \
                     run the command to mount it yourself."
                        .into()
                });
            }
            Some(mp) if !can_mount_directly() => {
                status.manual_command = manual_command(&handle, mp, false);
                status.note = Some(
                    "Mounting needs administrator rights here. The read-only server is \
                     running: run the command in a terminal to mount it."
                        .into(),
                );
            }
            Some(mp) => {
                #[cfg(target_os = "windows")]
                {
                    let spec = mp.to_string_lossy();
                    let drive =
                        (!spec.trim().is_empty() && spec.trim() != "*").then_some(spec.trim());
                    match handle.mount_drive(drive) {
                        Ok(assigned) => {
                            status.mounted = true;
                            status.mountpoint = Some(assigned.clone());
                            status.note = Some(format!(
                                "Mounted read-only as {assigned} via loopback WebDAV. Nothing can \
                                 be written to it."
                            ));
                            mounted_at = Some(PathBuf::from(assigned));
                        }
                        Err(e) => {
                            status.manual_command = manual_command(&handle, mp, false);
                            let mut why = e.to_string();
                            if why.chars().count() > 240 {
                                why = why.chars().take(240).collect::<String>() + "…";
                            }
                            status.note = Some(format!(
                                "Windows didn't map the drive ({why}). The read-only WebDAV \
                                 server is running: run the command in a terminal to map it."
                            ));
                        }
                    }
                }
                #[cfg(not(target_os = "windows"))]
                match bib_engine::mount::mount(&handle, mp) {
                    Ok(()) => {
                        status.mounted = true;
                        status.note = Some(format!(
                            "Mounted read-only at {}. Nothing can be written to it.",
                            mp.display()
                        ));
                        mounted_at = Some(mp.clone());
                    }
                    Err(e) => {
                        status.manual_command = manual_command(&handle, mp, false);
                        let mut why = e.to_string();
                        if why.chars().count() > 240 {
                            why = why.chars().take(240).collect::<String>() + "…";
                        }
                        status.note = Some(format!(
                            "The system didn't mount it ({why}). The read-only server is \
                             running: run the command in a terminal to mount it."
                        ));
                    }
                }
            }
        }

        lock(&self.inner.mounts).insert(
            session_id.to_string(),
            ActiveMount {
                handle,
                source_path: resolved_path,
                mounted_at,
                status: status.clone(),
            },
        );
        Ok(status)
    }

    /// Unmounts a scan (if the app mounted it) and stops its server.
    pub fn unmount_session(&self, session_id: &str) -> BridgeResult<()> {
        self.stop_mount(session_id, false)
    }

    /// The scan's mount, if it is being served.
    pub fn get_mount_status(&self, session_id: &str) -> Option<MountStatus> {
        let mut mounts = lock(&self.inner.mounts);
        let stopped = mounts.get(session_id)?.handle.is_stopped();
        if stopped {
            // The server ended on its own (listener error): forget it.
            if let Some(m) = mounts.remove(session_id) {
                drop(mounts);
                if let Some(mp) = &m.mounted_at {
                    let _ = bib_engine::mount::unmount(mp);
                }
            }
            return None;
        }
        mounts.get(session_id).map(|m| m.status.clone())
    }

    /// Stops a scan's server, unmounting its folder first. Without `force`, a folder
    /// that is still in use stays mounted (and served) and the error says so; with
    /// `force` (closing the scan, quitting) the unmount is forced and the server always
    /// stops.
    pub(super) fn stop_mount(&self, session_id: &str, force: bool) -> BridgeResult<()> {
        let Some(m) = lock(&self.inner.mounts).remove(session_id) else {
            return Ok(());
        };
        if let Some(mp) = &m.mounted_at {
            if let Err(e) = bib_engine::mount::unmount(mp) {
                if !force {
                    let msg = format!(
                        "“{}” couldn't be unmounted ({e}). Close any files or windows using \
                         it and try again.",
                        mp.display()
                    );
                    lock(&self.inner.mounts).insert(session_id.to_string(), m);
                    return Err(BridgeError::InvalidInput(msg));
                }
            }
        }
        m.handle.shutdown();
        Ok(())
    }

    /// Stops every server whose source matches `reads` (forced).
    pub(super) fn stop_mounts_where(&self, reads: impl Fn(&Path) -> bool) {
        let ids: Vec<String> = lock(&self.inner.mounts)
            .iter()
            .filter(|(_, m)| reads(&m.source_path))
            .map(|(id, _)| id.clone())
            .collect();
        for id in ids {
            let _ = self.stop_mount(&id, true);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shell_arguments_are_quoted_only_when_needed() {
        assert_eq!(shell_quote("/sbin/mount_nfs"), "/sbin/mount_nfs");
        assert_eq!(shell_quote("127.0.0.1:/"), "127.0.0.1:/");
        assert_eq!(shell_quote("/Users/me/My Scan"), "'/Users/me/My Scan'");
        assert_eq!(shell_quote("it's"), r"'it'\''s'");
        assert_eq!(shell_quote(""), "''");
    }

    #[test]
    fn suggested_mountpoints_are_plain_folder_names() {
        let p = suggested_mountpoint("Samsung T7 / Data (APFS)");
        let name = p.file_name().unwrap().to_string_lossy().into_owned();
        assert!(name.starts_with("BringItBack-Samsung-T7"));
        assert!(!name.contains('/') && !name.contains(' '));
    }
}

#[cfg(test)]
mod export_path_tests {
    use super::*;

    #[test]
    fn private_mounts_use_a_secret_export_path() {
        let private = mount_options(Some((501, 20)));
        assert!(private.export_path.starts_with("/bib-"));
        assert_eq!(private.export_path.len(), 5 + 32);
        assert_ne!(
            private.export_path,
            mount_options(Some((501, 20))).export_path
        );
        assert_eq!(mount_options(None).export_path, "/");
    }
}
