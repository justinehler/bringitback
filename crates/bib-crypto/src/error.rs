//! Error type of container parsing and unlocking.

use std::fmt;

/// Result alias of this crate.
pub type Result<T, E = CryptoError> = std::result::Result<T, E>;

/// Errors produced while probing or unlocking an encrypted container.
#[derive(Debug)]
#[non_exhaustive]
pub enum CryptoError {
    /// The underlying device returned an I/O error.
    Io(std::io::Error),
    /// No supported encrypted container was recognized.
    NotEncrypted,
    /// The container uses a feature this crate does not implement (cipher, KDF, ...).
    Unsupported(String),
    /// On-disk metadata is malformed or fails its checksum.
    Corrupt(String),
    /// The credentials needed to unlock this container were not supplied.
    MissingCredentials(String),
    /// None of the supplied credentials opened the container.
    WrongCredentials,
}

impl fmt::Display for CryptoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "I/O error: {e}"),
            Self::NotEncrypted => write!(f, "no supported encrypted container found"),
            Self::Unsupported(m) => write!(f, "unsupported: {m}"),
            Self::Corrupt(m) => write!(f, "corrupt container metadata: {m}"),
            Self::MissingCredentials(m) => write!(f, "credentials required: {m}"),
            Self::WrongCredentials => write!(f, "wrong password or recovery key"),
        }
    }
}

impl std::error::Error for CryptoError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl From<std::io::Error> for CryptoError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

impl From<CryptoError> for std::io::Error {
    fn from(e: CryptoError) -> Self {
        match e {
            CryptoError::Io(e) => e,
            other => std::io::Error::new(std::io::ErrorKind::InvalidData, other.to_string()),
        }
    }
}
