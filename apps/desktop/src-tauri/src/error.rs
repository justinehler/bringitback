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
    Io(#[from] std::io::Error),
}

impl BridgeError {
    fn code(&self) -> &'static str {
        match self {
            Self::EngineUnavailable => "engineUnavailable",
            Self::InvalidInput(_) => "invalidInput",
            Self::Io(_) => "io",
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
