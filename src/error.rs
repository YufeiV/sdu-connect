use serde_json::Value;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("invalid configuration: {0}")]
    Config(String),
    #[error("HTTP error: {0}")]
    Http(#[from] reqwest::Error),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("portal returned code {code}: {message}")]
    Portal {
        code: i64,
        message: String,
        data: Option<Value>,
    },
    #[error("authentication required: {0}")]
    AuthRequired(String),
    #[error("captcha required: {0}")]
    CaptchaRequired(String),
    #[error("unsupported authentication step: {0}")]
    UnsupportedAuthStep(String),
    #[error("no matching aTrust resource for {host}:{port}")]
    ResourceNotFound { host: String, port: u16 },
    #[error("protocol error: {0}")]
    Protocol(String),
    #[error("TLS error: {0}")]
    Tls(String),
    #[error("session is not online")]
    NotOnline,
}

pub type Result<T> = std::result::Result<T, Error>;
