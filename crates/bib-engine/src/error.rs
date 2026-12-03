//! The engine's error type.

use std::fmt;

use bib_fs::BibFsError;
use bib_partitions::PartitionError;

/// Result alias of this crate.
pub type Result<T, E = EngineError> = std::result::Result<T, E>;

/// Errors returned by the engine.
#[derive(Debug)]
#[non_exhaustive]
pub enum EngineError {
    /// An I/O error (source device, destination, session file).
    Io(std::io::Error),
    /// A filesystem driver error.
    Fs(BibFsError),
    /// The partition table could not be read.
    Partition(PartitionError),
    /// The scan session database failed.
    Session(rusqlite::Error),
    /// JSON (de)serialization failed.
    Json(serde_json::Error),
    /// The requested entry, partition, session or device does not exist.
    NotFound(String),
    /// The caller passed an invalid argument.
    InvalidArgument(String),
    /// The export destination is on the source device (see
    /// [`ExportOptions::allow_same_device`](crate::ExportOptions::allow_same_device)).
    SameDevice(String),
    /// The operation is not supported for this source.
    Unsupported(String),
    /// The operation was cancelled.
    Cancelled,
}

impl EngineError {
    /// A stable machine-readable code (`"io"`, `"same_device"`, ...).
    pub fn code(&self) -> &'static str {
        match self {
            EngineError::Io(_) => "io",
            EngineError::Fs(e) => e.code(),
            EngineError::Partition(_) => "partition",
            EngineError::Session(_) => "session",
            EngineError::Json(_) => "json",
            EngineError::NotFound(_) => "not_found",
            EngineError::InvalidArgument(_) => "invalid_argument",
            EngineError::SameDevice(_) => "same_device",
            EngineError::Unsupported(_) => "unsupported",
            EngineError::Cancelled => "cancelled",
        }
    }
}

impl fmt::Display for EngineError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            EngineError::Io(e) => write!(f, "I/O error: {e}"),
            EngineError::Fs(e) => write!(f, "{e}"),
            EngineError::Partition(e) => write!(f, "{e}"),
            EngineError::Session(e) => write!(f, "scan session: {e}"),
            EngineError::Json(e) => write!(f, "JSON: {e}"),
            EngineError::NotFound(m) => write!(f, "not found: {m}"),
            EngineError::InvalidArgument(m) => write!(f, "invalid argument: {m}"),
            EngineError::SameDevice(m) => f.write_str(m),
            EngineError::Unsupported(m) => write!(f, "unsupported: {m}"),
            EngineError::Cancelled => f.write_str("cancelled"),
        }
    }
}

impl std::error::Error for EngineError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            EngineError::Io(e) => Some(e),
            EngineError::Fs(e) => Some(e),
            EngineError::Partition(e) => Some(e),
            EngineError::Session(e) => Some(e),
            EngineError::Json(e) => Some(e),
            _ => None,
        }
    }
}

impl From<std::io::Error> for EngineError {
    fn from(e: std::io::Error) -> Self {
        EngineError::Io(e)
    }
}

impl From<BibFsError> for EngineError {
    fn from(e: BibFsError) -> Self {
        match e {
            BibFsError::Cancelled => EngineError::Cancelled,
            other => EngineError::Fs(other),
        }
    }
}

impl From<PartitionError> for EngineError {
    fn from(e: PartitionError) -> Self {
        EngineError::Partition(e)
    }
}

impl From<rusqlite::Error> for EngineError {
    fn from(e: rusqlite::Error) -> Self {
        EngineError::Session(e)
    }
}

impl From<serde_json::Error> for EngineError {
    fn from(e: serde_json::Error) -> Self {
        EngineError::Json(e)
    }
}
