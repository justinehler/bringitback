//! The error type every driver returns.

use std::fmt;

/// Errors returned by [`FilesystemDriver`](crate::FilesystemDriver) and
/// [`MountedFs`](crate::MountedFs) implementations.
///
/// Drivers must never panic on malformed on-disk data; they return [`Corrupt`]
/// (or skip the damaged structure and emit a [`ScanEvent::Warning`]) instead.
///
/// [`Corrupt`]: BibFsError::Corrupt
/// [`ScanEvent::Warning`]: crate::ScanEvent::Warning
#[derive(Debug)]
#[non_exhaustive]
pub enum BibFsError {
    /// The device returned an I/O error.
    Io(std::io::Error),
    /// On-disk structures are damaged or inconsistent.
    Corrupt(String),
    /// The volume (or the requested item) is encrypted and has not been unlocked.
    Locked(String),
    /// The supplied password or recovery key is wrong.
    BadCredentials,
    /// The volume uses a feature this driver does not support (yet).
    Unsupported(String),
    /// The requested entry, history point or object does not exist.
    NotFound(String),
    /// The caller passed an invalid argument.
    InvalidArgument(String),
    /// A safety limit (size, depth, count) was exceeded.
    LimitExceeded(String),
    /// The operation was cancelled through [`ScanOptions::stop_flag`](crate::ScanOptions).
    Cancelled,
    /// Any other driver-specific failure.
    Other(String),
}

impl BibFsError {
    /// A stable machine-readable code for the UI (`"io"`, `"corrupt"`, `"locked"`, ...).
    pub fn code(&self) -> &'static str {
        match self {
            BibFsError::Io(_) => "io",
            BibFsError::Corrupt(_) => "corrupt",
            BibFsError::Locked(_) => "locked",
            BibFsError::BadCredentials => "bad_credentials",
            BibFsError::Unsupported(_) => "unsupported",
            BibFsError::NotFound(_) => "not_found",
            BibFsError::InvalidArgument(_) => "invalid_argument",
            BibFsError::LimitExceeded(_) => "limit_exceeded",
            BibFsError::Cancelled => "cancelled",
            BibFsError::Other(_) => "other",
        }
    }
}

impl fmt::Display for BibFsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BibFsError::Io(e) => write!(f, "I/O error: {e}"),
            BibFsError::Corrupt(m) => write!(f, "corrupt filesystem: {m}"),
            BibFsError::Locked(m) => write!(f, "encrypted and locked: {m}"),
            BibFsError::BadCredentials => write!(f, "wrong password or recovery key"),
            BibFsError::Unsupported(m) => write!(f, "unsupported: {m}"),
            BibFsError::NotFound(m) => write!(f, "not found: {m}"),
            BibFsError::InvalidArgument(m) => write!(f, "invalid argument: {m}"),
            BibFsError::LimitExceeded(m) => write!(f, "safety limit exceeded: {m}"),
            BibFsError::Cancelled => write!(f, "cancelled"),
            BibFsError::Other(m) => f.write_str(m),
        }
    }
}

impl std::error::Error for BibFsError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            BibFsError::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl From<std::io::Error> for BibFsError {
    fn from(e: std::io::Error) -> Self {
        BibFsError::Io(e)
    }
}
