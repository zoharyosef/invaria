use std::path::PathBuf;
use std::process::ExitCode;

/// Deterministic process exit codes required by invaria CI gates.
pub const EXIT_PASS: u8 = 0;
pub const EXIT_VIOLATION: u8 = 1;
pub const EXIT_ERROR: u8 = 2;

/// Typed domain and runtime errors for `invaria-cli`.
#[derive(Debug, thiserror::Error)]
pub enum InvariaError {
    #[error("detected {count} invariant violation(s)")]
    ViolationsDetected { count: usize },

    #[error("configuration error: {0}")]
    Config(String),

    #[error("safety gate blocked request: {0}")]
    SafetyGate(String),

    #[error("invalid trace file: {0}")]
    Trace(String),

    #[error("network error: {0}")]
    Network(String),

    #[error("I/O error at '{}': {source}", path.display())]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("report error: {0}")]
    Report(String),

    #[error("command '{0}' is not yet implemented")]
    Unimplemented(&'static str),
}

impl InvariaError {
    /// Map the error variant to its deterministic numeric exit code.
    pub fn exit_code_u8(&self) -> u8 {
        match self {
            Self::ViolationsDetected { .. } => EXIT_VIOLATION,
            Self::Config(_)
            | Self::SafetyGate(_)
            | Self::Trace(_)
            | Self::Network(_)
            | Self::Io { .. }
            | Self::Report(_)
            | Self::Unimplemented(_) => EXIT_ERROR,
        }
    }

    /// Map the error variant to `std::process::ExitCode`.
    pub fn exit_code(&self) -> ExitCode {
        ExitCode::from(self.exit_code_u8())
    }
}

/// Extract a deterministic exit code from an `anyhow::Error` at the CLI boundary.
pub fn exit_code_from_anyhow(err: &anyhow::Error) -> ExitCode {
    if let Some(invaria_err) = err.downcast_ref::<InvariaError>() {
        return invaria_err.exit_code();
    }
    ExitCode::from(EXIT_ERROR)
}

/// Convenience result alias using `InvariaError`.
pub type Result<T> = std::result::Result<T, InvariaError>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exit_codes_match_specification() {
        assert_eq!(EXIT_PASS, 0);
        assert_eq!(EXIT_VIOLATION, 1);
        assert_eq!(EXIT_ERROR, 2);

        let violation = InvariaError::ViolationsDetected { count: 3 };
        assert_eq!(violation.exit_code_u8(), EXIT_VIOLATION);

        let error_variants = [
            InvariaError::Config("bad yaml".into()),
            InvariaError::SafetyGate("disallowed host".into()),
            InvariaError::Trace("corrupt har".into()),
            InvariaError::Network("timeout".into()),
            InvariaError::Io {
                path: PathBuf::from("invariants.yaml"),
                source: std::io::Error::new(std::io::ErrorKind::NotFound, "not found"),
            },
            InvariaError::Report("sarif write failed".into()),
            InvariaError::Unimplemented("verify"),
        ];

        for err in error_variants {
            assert_eq!(err.exit_code_u8(), EXIT_ERROR);
        }
    }

    #[test]
    fn anyhow_boundary_preserves_invaria_exit_code() {
        let violation_err: anyhow::Error = InvariaError::ViolationsDetected { count: 1 }.into();
        assert_eq!(
            exit_code_from_anyhow(&violation_err),
            ExitCode::from(EXIT_VIOLATION)
        );

        let generic_err = anyhow::anyhow!("unexpected failure");
        assert_eq!(
            exit_code_from_anyhow(&generic_err),
            ExitCode::from(EXIT_ERROR)
        );
    }
}
