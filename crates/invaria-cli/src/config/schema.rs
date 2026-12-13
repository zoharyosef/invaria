use crate::config::model::InvariantsConfig;
use crate::error::{InvariaError, Result};

/// Generate a formatted JSON Schema string for [`InvariantsConfig`].
pub fn generate_schema_json() -> Result<String> {
    let schema = schemars::schema_for!(InvariantsConfig);
    let mut rendered = serde_json::to_string_pretty(&schema)
        .map_err(|err| InvariaError::Report(format!("failed to serialize JSON schema: {err}")))?;
    rendered.push('\n');
    Ok(rendered)
}
