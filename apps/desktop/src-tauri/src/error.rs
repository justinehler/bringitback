use bib_engine::EngineError;
use bib_fs::BibFsError;
use serde::Serialize;

/// Errors returned to the UI as `{ code, message }` (see `BridgeError` in `src/api/types.ts`).
/// Messages are written for people: they say what happened and what to do next.
#[derive(Debug, thiserror::Error)]
pub enum BridgeError {
    #[error("The recovery engine isn't connected in this build yet.")]
    EngineUnavailable,
    #[error("{0}")]
    InvalidInput(String),
    #[error("{0}")]
    NotFound(String),
    #[error("{0}")]
    SameDevice(String),
    #[error("{0}")]
    BadCredentials(String),
    #[error("{0}")]
    Busy(String),
    #[error("{0}")]
    FullDiskAccess(String),
    #[error("Administrator permission was cancelled.")]
    ElevationCancelled,
    #[error("{0}")]
    Unsupported(String),
    #[error("{0}")]
    Engine(String),
    #[error("{0}")]
    Io(#[from] std::io::Error),
}

impl BridgeError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::EngineUnavailable => "engineUnavailable",
            Self::InvalidInput(_) => "invalidInput",
            Self::NotFound(_) => "notFound",
            Self::SameDevice(_) => "sameDevice",
            Self::BadCredentials(_) => "badCredentials",
            Self::Busy(_) => "busy",
            Self::FullDiskAccess(_) => "fullDiskAccess",
            Self::ElevationCancelled => "elevationCancelled",
            Self::Unsupported(_) => "unsupported",
            Self::Engine(_) => "engine",
            Self::Io(_) => "io",
        }
    }
}

/// Capitalizes the first letter of an engine message for display.
fn sentence(msg: String) -> String {
    let mut c = msg.chars();
    match c.next() {
        Some(f) => f.to_uppercase().chain(c).collect(),
        None => msg,
    }
}

impl From<EngineError> for BridgeError {
    fn from(e: EngineError) -> Self {
        match e {
            EngineError::Io(io) => match io.kind() {
                std::io::ErrorKind::PermissionDenied => Self::Io(std::io::Error::new(
                    io.kind(),
                    format!(
                        "{}. Reading a drive directly needs administrator rights; you can \
                         also open a disk image of it instead.",
                        sentence(io.to_string())
                    ),
                )),
                _ => Self::Io(io),
            },
            EngineError::Fs(BibFsError::BadCredentials) => Self::BadCredentials(
                "That password or recovery key didn't unlock the volume. Check it and try again."
                    .into(),
            ),
            EngineError::NotFound(m) => {
                let low = m.to_ascii_lowercase();
                if low.contains("not found")
                    || low.contains("no longer")
                    || low.contains("missing")
                    || low.contains("closed")
                {
                    Self::NotFound(sentence(m))
                } else {
                    Self::NotFound(format!("Couldn't find {m}."))
                }
            }
            EngineError::Session(sql) => Self::Engine(format!(
                "Couldn't read the scan session database ({sql}). Try closing and restarting the scan."
            )),
            EngineError::InvalidArgument(m) => Self::InvalidInput(sentence(m)),
            EngineError::SameDevice(m) => Self::SameDevice(sentence(m)),
            EngineError::Unsupported(m) => Self::Unsupported(sentence(m)),
            EngineError::Cancelled => Self::Busy("The operation was cancelled.".into()),
            other => Self::Engine(sentence(other.to_string())),
        }
    }
}

impl Serialize for BridgeError {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let mut s = serializer.serialize_struct("BridgeError", 2)?;
        s.serialize_field("code", self.code())?;
        s.serialize_field("message", &self.to_string())?;
        s.end()
    }
}

pub type BridgeResult<T> = Result<T, BridgeError>;
