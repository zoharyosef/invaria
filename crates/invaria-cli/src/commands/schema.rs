use std::path::Path;

use crate::config::schema::generate_schema_json;
use crate::error::{InvariaError, Result};

/// Write the `InvariantsConfig` JSON Schema to `out`.
pub fn run_schema(out: &Path) -> Result<()> {
    let json = generate_schema_json()?;
    if let Some(parent) = out.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent).map_err(|source| InvariaError::Io {
            path: parent.to_path_buf(),
            source,
        })?;
    }
    std::fs::write(out, json).map_err(|source| InvariaError::Io {
        path: out.to_path_buf(),
        source,
    })?;
    Ok(())
}
