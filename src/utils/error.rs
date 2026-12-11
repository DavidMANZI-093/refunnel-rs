use std::{error::Error, fmt};

#[derive(Debug)]
pub enum AppError {
    Io(std::io::Error),
    Dns(simple_dns::SimpleDnsError),
    Blocklist(String),
}

impl fmt::Display for AppError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "Network I/O error: {e}"),
            Self::Dns(e) => write!(f, "DNS protocol error: {e}"),
            Self::Blocklist(msg) => write!(f, "Failed to load blocklist: {msg}"),
        }
    }
}

impl Error for AppError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Io(e) => Some(e),
            Self::Dns(e) => Some(e),
            Self::Blocklist(_) => None,
        }
    }
}

impl From<std::io::Error> for AppError {
    fn from(value: std::io::Error) -> Self {
        Self::Io(value)
    }
}

impl From<simple_dns::SimpleDnsError> for AppError {
    fn from(value: simple_dns::SimpleDnsError) -> Self {
        Self::Dns(value)
    }
}

pub type Result<T> = std::result::Result<T, AppError>;
