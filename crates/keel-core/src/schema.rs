use std::fs;
use std::path::{Path, PathBuf};

use schemars::schema_for;

use crate::CoreError;
use crate::model::{Host, Instance, Plan};
use crate::recipe::{CatalogManifest, RecipeManifest};

/// Exports canonical JSON Schemas directly from the Rust type definitions (G02).
pub fn export_all_schemas(out_dir: &Path) -> Result<Vec<PathBuf>, CoreError> {
    fs::create_dir_all(out_dir).map_err(|e| {
        CoreError::Io(format!(
            "failed to create schema dir `{}`: {e}",
            out_dir.display()
        ))
    })?;

    let exports = [
        (
            "catalog.schema.json",
            serde_json::to_string_pretty(&schema_for!(CatalogManifest)),
        ),
        (
            "recipe.schema.json",
            serde_json::to_string_pretty(&schema_for!(RecipeManifest)),
        ),
        (
            "host.schema.json",
            serde_json::to_string_pretty(&schema_for!(Host)),
        ),
        (
            "instance.schema.json",
            serde_json::to_string_pretty(&schema_for!(Instance)),
        ),
        (
            "plan.schema.json",
            serde_json::to_string_pretty(&schema_for!(Plan)),
        ),
    ];

    let mut written = Vec::with_capacity(exports.len());
    for (filename, content_res) in exports {
        let content = content_res
            .map_err(|e| CoreError::Validation(format!("schema serialization failed: {e}")))?;
        let path = out_dir.join(filename);
        fs::write(&path, format!("{content}\n"))
            .map_err(|e| CoreError::Io(format!("failed writing `{}`: {e}", path.display())))?;
        written.push(path);
    }
    Ok(written)
}
