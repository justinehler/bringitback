//! Error type of partition-table parsing.

use std::fmt;

/// Result alias of this crate.
pub type Result<T, E = PartitionError> = std::result::Result<T, E>;

/// Errors produced while reading partition tables.
#[derive(Debug)]
#[non_exhaustive]
pub enum PartitionError {
    /// The device returned an I/O error.
    Io(std::io::Error),
    /// On-disk data is malformed.
    Corrupt(String),
}

impl fmt::Display for PartitionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PartitionError::Io(e) => write!(f, "I/O error: {e}"),
            PartitionError::Corrupt(m) => write!(f, "corrupt partition table: {m}"),
        }
    }
}

impl std::error::Error for PartitionError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            PartitionError::Io(e) => Some(e),
            PartitionError::Corrupt(_) => None,
        }
    }
}

impl From<std::io::Error> for PartitionError {
    fn from(e: std::io::Error) -> Self {
        PartitionError::Io(e)
    }
}
