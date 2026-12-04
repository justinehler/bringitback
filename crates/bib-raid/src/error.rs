//! Error type of array and volume assembly.

use std::fmt;

/// Result alias of this crate.
pub type Result<T, E = RaidError> = std::result::Result<T, E>;

/// Errors produced while parsing metadata or assembling arrays.
#[derive(Debug)]
#[non_exhaustive]
pub enum RaidError {
    /// A member device returned an I/O error.
    Io(std::io::Error),
    /// On-disk metadata is malformed.
    Corrupt(String),
    /// A feature this crate does not implement.
    Unsupported(String),
    /// The geometry (manual or from metadata) is inconsistent.
    InvalidGeometry(String),
    /// More members are missing than the level can tolerate.
    TooManyMissing {
        /// Missing members.
        missing: usize,
        /// Members the level can lose.
        tolerated: usize,
    },
    /// No metadata of the requested kind was found.
    NotFound,
}

impl fmt::Display for RaidError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "I/O error: {e}"),
            Self::Corrupt(m) => write!(f, "corrupt metadata: {m}"),
            Self::Unsupported(m) => write!(f, "unsupported: {m}"),
            Self::InvalidGeometry(m) => write!(f, "invalid array geometry: {m}"),
            Self::TooManyMissing { missing, tolerated } => write!(
                f,
                "{missing} member(s) missing but the array tolerates only {tolerated}"
            ),
            Self::NotFound => write!(f, "no array or volume metadata found"),
        }
    }
}

impl std::error::Error for RaidError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl From<std::io::Error> for RaidError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}
