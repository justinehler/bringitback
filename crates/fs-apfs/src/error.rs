//! Error type shared by every module of the crate.

use std::fmt;

/// Result alias used throughout `fs-apfs`.
pub type Result<T, E = Error> = std::result::Result<T, E>;

/// Errors produced while reading APFS structures.
///
/// Parsing never panics on malformed input; it returns one of these variants instead.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// The underlying device returned an I/O error.
    Io(std::io::Error),
    /// A structure extends past the end of the buffer that should contain it.
    Truncated {
        /// What was being parsed.
        context: &'static str,
        /// Offset of the access within the buffer.
        offset: usize,
        /// Number of bytes requested.
        len: usize,
        /// Number of bytes available in the buffer.
        available: usize,
    },
    /// A magic number did not match.
    BadMagic {
        /// What was being parsed.
        context: &'static str,
        /// Expected magic.
        expected: u32,
        /// Magic found on disk.
        found: u32,
    },
    /// An object failed Fletcher-64 checksum verification.
    BadChecksum {
        /// What was being read.
        context: &'static str,
        /// Physical block address of the object.
        paddr: u64,
    },
    /// An object had an unexpected type.
    UnexpectedType {
        /// What was being read.
        context: &'static str,
        /// Expected object type (without flags).
        expected: u32,
        /// Object type found (including flags).
        found: u32,
    },
    /// A structural inconsistency was found in on-disk data.
    Corrupt(String),
    /// The requested item does not exist.
    NotFound(String),
    /// The data uses a feature this crate does not (yet) support.
    Unsupported(String),
    /// A safety limit (depth, node count, allocation size) was exceeded.
    LimitExceeded(String),
    /// The caller supplied an invalid argument.
    InvalidArgument(String),
    /// The data is encrypted and its volume has not been unlocked.
    Locked(String),
    /// The supplied password or recovery key does not unwrap any key.
    BadCredentials,
}

impl Error {
    pub(crate) fn corrupt(msg: impl Into<String>) -> Self {
        Error::Corrupt(msg.into())
    }

    /// Returns `true` if this error indicates damaged or inconsistent on-disk data
    /// (as opposed to I/O failures, missing items or unsupported features).
    pub fn is_corruption(&self) -> bool {
        matches!(
            self,
            Error::Truncated { .. }
                | Error::BadMagic { .. }
                | Error::BadChecksum { .. }
                | Error::UnexpectedType { .. }
                | Error::Corrupt(_)
                | Error::LimitExceeded(_)
        )
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Io(e) => write!(f, "I/O error: {e}"),
            Error::Truncated {
                context,
                offset,
                len,
                available,
            } => write!(
                f,
                "truncated {context}: need {len} bytes at offset {offset}, only {available} available"
            ),
            Error::BadMagic {
                context,
                expected,
                found,
            } => write!(
                f,
                "bad {context} magic: expected {expected:#010x}, found {found:#010x}"
            ),
            Error::BadChecksum { context, paddr } => {
                write!(f, "checksum mismatch in {context} at block {paddr}")
            }
            Error::UnexpectedType {
                context,
                expected,
                found,
            } => write!(
                f,
                "unexpected object type for {context}: expected {expected:#x}, found {found:#010x}"
            ),
            Error::Corrupt(m) => write!(f, "corrupt structure: {m}"),
            Error::NotFound(m) => write!(f, "not found: {m}"),
            Error::Unsupported(m) => write!(f, "unsupported: {m}"),
            Error::LimitExceeded(m) => write!(f, "safety limit exceeded: {m}"),
            Error::InvalidArgument(m) => write!(f, "invalid argument: {m}"),
            Error::Locked(m) => write!(f, "encrypted and locked: {m}"),
            Error::BadCredentials => write!(f, "wrong password or recovery key"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Error::Io(e)
    }
}

impl From<bib_partitions::PartitionError> for Error {
    fn from(e: bib_partitions::PartitionError) -> Self {
        match e {
            bib_partitions::PartitionError::Io(e) => Error::Io(e),
            other => Error::Corrupt(other.to_string()),
        }
    }
}

impl From<Error> for bib_fs::BibFsError {
    fn from(e: Error) -> Self {
        use bib_fs::BibFsError as B;
        match e {
            Error::Io(e) => B::Io(e),
            Error::NotFound(m) => B::NotFound(m),
            Error::Unsupported(m) => B::Unsupported(m),
            Error::LimitExceeded(m) => B::LimitExceeded(m),
            Error::InvalidArgument(m) => B::InvalidArgument(m),
            Error::Locked(m) => B::Locked(m),
            Error::BadCredentials => B::BadCredentials,
            other => B::Corrupt(other.to_string()),
        }
    }
}
