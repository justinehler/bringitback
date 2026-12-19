//! Encrypted containers (LUKS1/LUKS2, BitLocker, VeraCrypt/TrueCrypt) underneath a source.
//!
//! The container is unlocked in memory with `bib-crypto` and its plaintext is wrapped as a
//! new [`Source`], so every filesystem driver and the carver run on top of it unchanged.
//! Nothing is written to the source. Secrets come from `--password-file`, the
//! `BIB_PASSWORD` / `BIB_RECOVERY_KEY` environment variables, `--password` /
//! `--recovery-key`, or a no-echo terminal prompt; they are never printed or logged.

use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use bib_crypto::veracrypt::HeaderLocation;
use bib_crypto::{
    probe_encrypted_container, unlock_container, ContainerCredentials, ContainerKind, CryptoError,
    EncryptedContainerInfo,
};
use bib_engine::{EngineError, Source, SourceInfo, UnlockCredentials};
use bib_io::{BlockDevice, SliceBlockDevice};
use clap::Args;
use serde::Serialize;
use zeroize::Zeroizing;

use crate::CliResult;

/// Credentials for encrypted volumes and containers.
#[derive(Args, Clone, Default)]
pub struct UnlockArgs {
    /// Volume password or passphrase. Prefer --password-file, BIB_PASSWORD or
    /// --ask-password: command-line arguments are visible to other local users
    #[arg(long, env = "BIB_PASSWORD", hide_env_values = true)]
    pub password: Option<String>,
    /// Read the password or passphrase from the first line of this file
    #[arg(long, value_name = "FILE")]
    pub password_file: Option<PathBuf>,
    /// Prompt for the password on the terminal (typing is not echoed)
    #[arg(long)]
    pub ask_password: bool,
    /// Recovery key: BitLocker 48-digit recovery password or FileVault recovery key
    #[arg(long, env = "BIB_RECOVERY_KEY", hide_env_values = true)]
    pub recovery_key: Option<String>,
    /// Treat a signature-less volume as VeraCrypt/TrueCrypt
    #[arg(long)]
    pub veracrypt: bool,
    /// VeraCrypt Personal Iterations Multiplier (implies --veracrypt)
    #[arg(long, value_name = "N")]
    pub pim: Option<u32>,
    /// Open the VeraCrypt hidden volume (implies --veracrypt)
    #[arg(long)]
    pub hidden: bool,
}

/// Secrets resolved from [`UnlockArgs`]. Wiped from memory on drop; never printed.
#[derive(Default)]
pub struct Secrets {
    passphrase: Option<Zeroizing<String>>,
    recovery: Option<Zeroizing<String>>,
}

impl Secrets {
    pub fn is_empty(&self) -> bool {
        self.passphrase.is_none() && self.recovery.is_none()
    }

    pub fn passphrase_str(&self) -> Option<&str> {
        self.passphrase.as_deref().map(String::as_str)
    }

    /// Credentials for filesystem-level encryption (APFS FileVault, ...).
    pub fn engine_credentials(&self) -> Option<UnlockCredentials> {
        (!self.is_empty()).then(|| UnlockCredentials {
            password: self.passphrase.as_ref().map(|p| p.to_string()),
            recovery_key: self.recovery.as_ref().map(|r| r.to_string()),
        })
    }

    fn container_credentials(&self, pim: Option<u32>) -> ContainerCredentials {
        let mut recovery = self.recovery.clone();
        // A BitLocker recovery password typed at the password prompt works too.
        if recovery.is_none() {
            recovery = self
                .passphrase
                .as_ref()
                .filter(|p| looks_like_recovery_password(p))
                .cloned();
        }
        ContainerCredentials {
            passphrase: self.passphrase.clone(),
            recovery_password: recovery,
            pim,
        }
    }
}

/// `123456-123456-…` (eight groups of six digits).
fn looks_like_recovery_password(s: &str) -> bool {
    let groups: Vec<&str> = s.trim().split('-').collect();
    groups.len() == 8
        && groups
            .iter()
            .all(|g| g.len() == 6 && g.bytes().all(|b| b.is_ascii_digit()))
}

impl UnlockArgs {
    /// VeraCrypt/TrueCrypt volumes have no signature: only try them when asked to.
    pub fn wants_veracrypt(&self) -> bool {
        self.veracrypt || self.hidden || self.pim.is_some()
    }

    /// Resolves the secrets: `--password-file`, then `--ask-password`, then
    /// `--password` / `BIB_PASSWORD`; `--recovery-key` / `BIB_RECOVERY_KEY` alongside.
    pub fn secrets(&self, what: &str) -> CliResult<Secrets> {
        let passphrase = if let Some(f) = &self.password_file {
            Some(read_secret_file(f)?)
        } else if self.ask_password {
            Some(prompt_secret(&format!("Password for {what}: "))?)
        } else {
            self.password.clone().map(Zeroizing::new)
        };
        Ok(Secrets {
            passphrase,
            recovery: self.recovery_key.clone().map(Zeroizing::new),
        })
    }
}

fn read_secret_file(path: &Path) -> CliResult<Zeroizing<String>> {
    let text = Zeroizing::new(std::fs::read_to_string(path).map_err(|e| {
        EngineError::InvalidArgument(format!(
            "cannot read the password file {}: {e}",
            path.display()
        ))
    })?);
    let first = text.lines().next().unwrap_or("");
    if first.is_empty() {
        return Err(EngineError::InvalidArgument(format!(
            "the password file {} is empty",
            path.display()
        )));
    }
    Ok(Zeroizing::new(first.to_string()))
}

/// Reads one line from the controlling terminal with echo turned off.
#[cfg(unix)]
pub fn prompt_secret(prompt: &str) -> CliResult<Zeroizing<String>> {
    use std::io::{BufRead, BufReader, Write};
    use std::process::{Command, Stdio};
    let no_tty = |e: std::io::Error| {
        EngineError::InvalidArgument(format!(
            "cannot prompt for a password without a terminal ({e}); \
             use --password-file or BIB_PASSWORD"
        ))
    };
    let tty = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty")
        .map_err(no_tty)?;
    let stty = |arg: &str| -> bool {
        tty.try_clone().ok().is_some_and(|t| {
            Command::new("stty")
                .arg(arg)
                .stdin(Stdio::from(t))
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .is_ok_and(|s| s.success())
        })
    };
    if !stty("-echo") {
        return Err(EngineError::InvalidArgument(
            "cannot hide typing on this terminal; use --password-file or BIB_PASSWORD".into(),
        ));
    }
    let mut line = Zeroizing::new(String::with_capacity(512));
    let mut out = &tty;
    let read = write!(out, "{prompt}")
        .and_then(|()| out.flush())
        .and_then(|_| BufReader::new(&tty).read_line(&mut line));
    let restored = stty("echo");
    let _ = writeln!(out);
    read?;
    if !restored {
        eprintln!("warning: could not turn terminal echo back on (run `stty echo`)");
    }
    let trimmed = Zeroizing::new(line.trim_end_matches(['\r', '\n']).to_string());
    if trimmed.is_empty() {
        return Err(EngineError::InvalidArgument("no password entered".into()));
    }
    Ok(trimmed)
}

#[cfg(not(unix))]
pub fn prompt_secret(_prompt: &str) -> CliResult<Zeroizing<String>> {
    Err(EngineError::InvalidArgument(
        "password prompts are not supported on this platform; \
         use --password-file or BIB_PASSWORD"
            .into(),
    ))
}

// ------------------------------------------------------------------ discovery

/// Which part of a source holds the container.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Selection {
    /// The whole source if it has no partition table, else the first partition holding
    /// a recognized container.
    Auto,
    /// Partition `n` (1-based, as `bib inspect` numbers them).
    Partition(u32),
    /// The whole source.
    Whole,
}

impl Selection {
    pub fn new(partition: Option<u32>, whole: bool) -> Self {
        match (partition, whole) {
            (Some(n), _) => Self::Partition(n),
            (None, true) => Self::Whole,
            (None, false) => Self::Auto,
        }
    }
}

/// Where a container sits on the source.
#[derive(Debug, Clone, Serialize)]
pub struct ContainerLocation {
    /// Partition number, or `None` for the whole source.
    pub partition: Option<u32>,
    pub offset_bytes: u64,
    pub len_bytes: u64,
}

impl ContainerLocation {
    fn describe(&self) -> String {
        match self.partition {
            Some(n) => format!("partition #{n}"),
            None => "the whole source".into(),
        }
    }

    fn tag(&self) -> String {
        match self.partition {
            Some(n) => format!("p{n}"),
            None => "whole".into(),
        }
    }
}

/// A container found on a source.
pub struct FoundContainer {
    pub location: ContainerLocation,
    pub info: EncryptedContainerInfo,
    pub device: Arc<dyn BlockDevice>,
}

pub fn kind_name(kind: ContainerKind) -> &'static str {
    match kind {
        ContainerKind::Luks1 => "LUKS1",
        ContainerKind::Luks2 => "LUKS2",
        ContainerKind::BitLocker => "BitLocker",
        ContainerKind::VeraCrypt => "VeraCrypt",
        _ => "encrypted",
    }
}

fn kind_tag(kind: ContainerKind) -> &'static str {
    match kind {
        ContainerKind::Luks1 => "luks1",
        ContainerKind::Luks2 => "luks2",
        ContainerKind::BitLocker => "bitlocker",
        _ => "veracrypt",
    }
}

fn candidates(src: &Source) -> Vec<(ContainerLocation, Arc<dyn BlockDevice>)> {
    let dev = src.device();
    let parts = &src.partition_table().partitions;
    if parts.is_empty() {
        return vec![(
            ContainerLocation {
                partition: None,
                offset_bytes: 0,
                len_bytes: dev.len(),
            },
            dev,
        )];
    }
    parts
        .iter()
        .map(|p| {
            let slice: Arc<dyn BlockDevice> = Arc::new(SliceBlockDevice::new(
                Arc::clone(&dev),
                p.offset_bytes,
                p.len_bytes,
            ));
            (
                ContainerLocation {
                    partition: Some(p.index),
                    offset_bytes: p.offset_bytes,
                    len_bytes: slice.len(),
                },
                slice,
            )
        })
        .collect()
}

fn probe(
    location: ContainerLocation,
    device: Arc<dyn BlockDevice>,
    include_guess: bool,
) -> Option<FoundContainer> {
    let info = probe_encrypted_container(device.as_ref())?;
    (info.certain || include_guess).then_some(FoundContainer {
        location,
        info,
        device,
    })
}

/// Every container on `src` (VeraCrypt guesses only with `include_guess`).
pub fn find_all(src: &Source, include_guess: bool) -> Vec<FoundContainer> {
    candidates(src)
        .into_iter()
        .filter_map(|(loc, dev)| probe(loc, dev, include_guess))
        .collect()
}

/// The container `sel` points at, if it holds one.
pub fn find(
    src: &Source,
    sel: Selection,
    include_guess: bool,
) -> CliResult<Option<FoundContainer>> {
    let dev = src.device();
    let whole = || ContainerLocation {
        partition: None,
        offset_bytes: 0,
        len_bytes: dev.len(),
    };
    Ok(match sel {
        Selection::Whole => probe(whole(), Arc::clone(&dev), include_guess),
        Selection::Partition(n) => {
            let Some((loc, d)) = candidates(src)
                .into_iter()
                .find(|(l, _)| l.partition == Some(n))
            else {
                return Err(EngineError::NotFound(format!(
                    "no partition #{n} (see bib inspect)"
                )));
            };
            probe(loc, d, include_guess)
        }
        Selection::Auto => find_all(src, include_guess).into_iter().next(),
    })
}

// ------------------------------------------------------------------ unlocking

/// What was unlocked (for reports).
#[derive(Debug, Clone, Serialize)]
pub struct ContainerReport {
    #[serde(flatten)]
    pub location: ContainerLocation,
    #[serde(flatten)]
    pub info: EncryptedContainerInfo,
    pub unlocked: bool,
    /// `standard` or `hidden` for VeraCrypt volumes.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub volume: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub plaintext_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unlock_error: Option<String>,
    /// What the plaintext holds (when unlocked).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub contents: Option<SourceInfo>,
}

impl ContainerReport {
    pub fn locked(found: &FoundContainer) -> Self {
        Self {
            location: found.location.clone(),
            info: found.info.clone(),
            unlocked: false,
            volume: None,
            plaintext_bytes: None,
            unlock_error: None,
            contents: None,
        }
    }

    /// `LUKS2 container on partition #2`.
    pub fn title(&self) -> String {
        let kind = if self.info.certain {
            kind_name(self.info.kind).to_string()
        } else {
            "possible VeraCrypt/TrueCrypt".into()
        };
        format!("{kind} container on {}", self.location.describe())
    }
}

fn credentials_hint(kind: ContainerKind) -> &'static str {
    match kind {
        ContainerKind::BitLocker => {
            "pass --password-file <file>, --recovery-key (or BIB_PASSWORD / BIB_RECOVERY_KEY), \
             or --ask-password"
        }
        _ => "pass --password-file <file>, set BIB_PASSWORD, or use --ask-password",
    }
}

fn crypto_error(found: &FoundContainer, e: CryptoError) -> EngineError {
    let what = format!(
        "{} container on {}",
        kind_name(found.info.kind),
        found.location.describe()
    );
    match e {
        CryptoError::WrongCredentials => {
            EngineError::InvalidArgument(format!("wrong password or recovery key for the {what}"))
        }
        CryptoError::MissingCredentials(_) => EngineError::InvalidArgument(format!(
            "the {what} is locked: {}",
            credentials_hint(found.info.kind)
        )),
        CryptoError::NotEncrypted => EngineError::InvalidArgument(format!(
            "no VeraCrypt/TrueCrypt volume opened on {} with these credentials",
            found.location.describe()
        )),
        CryptoError::Unsupported(m) => EngineError::Unsupported(format!("{what}: {m}")),
        CryptoError::Io(e) => EngineError::Io(e),
        other => EngineError::InvalidArgument(format!("{what}: {other}")),
    }
}

/// Unlocks `found` and wraps its plaintext as a source named so that a session of it can
/// be reopened later (`<outer>::<kind>@<p2|whole>`).
pub fn unlock(
    outer: &str,
    found: &FoundContainer,
    secrets: &Secrets,
    args: &UnlockArgs,
) -> CliResult<(Source, ContainerReport)> {
    let creds = secrets.container_credentials(args.pim);
    let (dev, volume): (Arc<dyn BlockDevice>, Option<&'static str>) =
        if found.info.kind == ContainerKind::VeraCrypt {
            let pass = creds.passphrase.as_ref().ok_or_else(|| {
                crypto_error(found, CryptoError::MissingCredentials(String::new()))
            })?;
            let vc =
                bib_crypto::veracrypt::unlock(Arc::clone(&found.device), pass.as_bytes(), args.pim)
                    .map_err(|e| crypto_error(found, e))?;
            let hidden = matches!(
                vc.header().location,
                HeaderLocation::Hidden | HeaderLocation::HiddenBackup
            );
            if args.hidden && !hidden {
                return Err(EngineError::InvalidArgument(
                    "this password opens the outer VeraCrypt volume, not a hidden one; \
                     use the hidden volume's password"
                        .into(),
                ));
            }
            (
                Arc::new(vc),
                Some(if hidden { "hidden" } else { "standard" }),
            )
        } else {
            let d = unlock_container(Arc::clone(&found.device), &creds)
                .map_err(|e| crypto_error(found, e))?;
            (d, None)
        };
    let tag = match volume {
        Some("hidden") => "veracrypt-hidden",
        _ => kind_tag(found.info.kind),
    };
    let name = format!("{outer}::{tag}@{}", found.location.tag());
    let plaintext = dev.len();
    let source = Source::from_device(name, dev)?;
    let mut report = ContainerReport::locked(found);
    report.unlocked = true;
    report.volume = volume;
    report.plaintext_bytes = Some(plaintext);
    Ok((source, report))
}

/// Tries to unlock every container of an `inspect`, recording failures in the report.
pub fn inspect_containers(
    src: &Source,
    args: &UnlockArgs,
    secrets: &Secrets,
    registry: &bib_engine::DriverRegistry,
) -> Vec<ContainerReport> {
    let outer = src.origin().display();
    find_all(src, args.wants_veracrypt())
        .iter()
        .map(|found| {
            let can_try = !secrets.is_empty() || found.info.unlocks_without_credentials;
            if !can_try || (!found.info.certain && secrets.passphrase.is_none()) {
                return ContainerReport::locked(found);
            }
            match unlock(&outer, found, secrets, args) {
                Ok((inner, mut report)) => {
                    report.contents = Some(inner.inspect(registry));
                    report
                }
                Err(e) => {
                    let mut report = ContainerReport::locked(found);
                    report.unlock_error = Some(e.to_string());
                    report
                }
            }
        })
        .collect()
}

/// A source ready to scan: the source itself, or the plaintext of the container in it.
pub struct OpenedSource {
    pub source: Source,
    /// The container that was unlocked, if any.
    pub container: Option<ContainerReport>,
    /// Credentials left for the filesystem layer (`None` once a container used them).
    pub engine_credentials: Option<UnlockCredentials>,
}

/// Opens `path` for a scan, unlocking an encrypted container when one is targeted.
///
/// A container is targeted when `sel` names it, when it is the whole source, or when
/// credentials (or VeraCrypt options) were given. A targeted locked container without
/// credentials prompts on a terminal and fails otherwise; one that is merely present on
/// another partition only produces a note.
pub fn open_for_scan(
    src: Source,
    sel: Selection,
    args: &UnlockArgs,
    quiet: bool,
) -> CliResult<OpenedSource> {
    let mut secrets = args.secrets(&src.origin().display())?;
    let guess = args.wants_veracrypt();
    let Some(found) = find(&src, sel, guess)? else {
        if guess && !quiet {
            eprintln!("note: no VeraCrypt/TrueCrypt candidate found; scanning as is");
        }
        return Ok(OpenedSource {
            engine_credentials: secrets.engine_credentials(),
            source: src,
            container: None,
        });
    };
    let explicit = sel != Selection::Auto || found.location.partition.is_none() || guess;
    if secrets.is_empty() && !found.info.unlocks_without_credentials {
        if !explicit {
            if !quiet {
                let n = found.location.partition.unwrap_or(0);
                eprintln!(
                    "note: partition #{n} holds a {} container; scan inside it with \
                     -p {n} and --password-file / BIB_PASSWORD / --ask-password",
                    kind_name(found.info.kind)
                );
            }
            return Ok(OpenedSource {
                source: src,
                container: None,
                engine_credentials: None,
            });
        }
        if std::io::stdin().is_terminal() {
            secrets.passphrase = Some(prompt_secret(&format!(
                "Password for the {} container on {}: ",
                kind_name(found.info.kind),
                found.location.describe()
            ))?);
        } else {
            return Err(crypto_error(
                &found,
                CryptoError::MissingCredentials(String::new()),
            ));
        }
    }
    match unlock(&src.origin().display(), &found, &secrets, args) {
        Ok((inner, report)) => {
            if !quiet {
                eprintln!(
                    "Unlocked the {} ({} of plaintext)",
                    report.title(),
                    crate::fmt::bytes(report.plaintext_bytes.unwrap_or(0))
                );
            }
            Ok(OpenedSource {
                source: inner,
                container: Some(report),
                engine_credentials: None,
            })
        }
        // Credentials given for something else (e.g. FileVault on another partition).
        Err(e) if !explicit => {
            if !quiet {
                eprintln!("note: {e}; scanning without unlocking it");
            }
            Ok(OpenedSource {
                engine_credentials: secrets.engine_credentials(),
                source: src,
                container: None,
            })
        }
        Err(e) => Err(e),
    }
}

/// Reopens the source of a session that scanned an unlocked container (its recorded
/// source is `<outer>::<kind>@<p2|whole>`), as `(outer source, plaintext source)`.
/// `None` for an ordinary session.
pub fn reopen_session_source(
    recorded: &str,
    args: &UnlockArgs,
) -> CliResult<Option<(Source, Source)>> {
    let Some((outer, tag)) = recorded.rsplit_once("::") else {
        return Ok(None);
    };
    let Some((kind, loc)) = tag.split_once('@') else {
        return Ok(None);
    };
    let sel = match loc {
        "whole" => Selection::Whole,
        p => match p.strip_prefix('p').and_then(|n| n.parse().ok()) {
            Some(n) => Selection::Partition(n),
            None => return Ok(None),
        },
    };
    let hidden = kind == "veracrypt-hidden";
    if !matches!(
        kind,
        "luks1" | "luks2" | "bitlocker" | "veracrypt" | "veracrypt-hidden"
    ) {
        return Ok(None);
    }
    let src = Source::open(outer).map_err(|e| {
        EngineError::NotFound(format!("the scanned source {outer} is not available ({e})"))
    })?;
    let mut args = args.clone();
    if kind.starts_with("veracrypt") {
        args.veracrypt = true;
        args.hidden |= hidden;
    }
    let found = find(&src, sel, args.wants_veracrypt())?.ok_or_else(|| {
        EngineError::NotFound(format!(
            "{outer} no longer holds the encrypted container this session scanned"
        ))
    })?;
    let mut secrets = args.secrets(outer)?;
    if secrets.is_empty() && !found.info.unlocks_without_credentials {
        if std::io::stdin().is_terminal() {
            secrets.passphrase = Some(prompt_secret(&format!(
                "Password for the {} container on {}: ",
                kind_name(found.info.kind),
                found.location.describe()
            ))?);
        } else {
            return Err(crypto_error(
                &found,
                CryptoError::MissingCredentials(String::new()),
            ));
        }
    }
    let inner = unlock(outer, &found, &secrets, &args)?.0;
    Ok(Some((src, inner)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recovery_password_shape() {
        assert!(looks_like_recovery_password(
            "123456-234567-345678-456789-567890-678901-789012-890123"
        ));
        assert!(!looks_like_recovery_password("hunter2"));
        assert!(!looks_like_recovery_password(
            "123456-234567-345678-456789-567890-678901-789012"
        ));
    }
}
