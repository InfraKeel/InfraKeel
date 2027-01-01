use std::cmp::Ordering;

use schemars::JsonSchema;
use semver::Version;
use serde::{Deserialize, Serialize};

use crate::model::CoreError;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SourceCandidate {
    pub source_id: String,
    pub version: String,
    pub artifact_digest: String,
    pub arch: String,
    pub prerelease_allowed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ArtifactPinCheck {
    pub selected: SourceCandidate,
    pub verified_digest: bool,
}

/// Validates an OCI / artifact SHA-256 digest (`sha256:<64 lowercase hex>`).
pub fn validate_oci_digest(digest: &str) -> Result<(), CoreError> {
    let Some(hex_part) = digest.strip_prefix("sha256:") else {
        return Err(CoreError::Validation(format!(
            "digest `{digest}` must start with `sha256:`"
        )));
    };
    if hex_part.len() != 64
        || !hex_part
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(CoreError::Validation(format!(
            "digest `{digest}` must contain 64 lowercase hexadecimal characters"
        )));
    }
    Ok(())
}

/// Compares semantic versions including pre-release tags accurately (K35).
pub fn compare_versions(a: &str, b: &str) -> Result<Ordering, CoreError> {
    let va = Version::parse(a.trim_start_matches('v'))
        .map_err(|e| CoreError::Validation(format!("invalid semver `{a}`: {e}")))?;
    let vb = Version::parse(b.trim_start_matches('v'))
        .map_err(|e| CoreError::Validation(format!("invalid semver `{b}`: {e}")))?;
    Ok(va.cmp(&vb))
}

/// Resolves a candidate across multiple artifact/package sources, enforcing:
/// - architecture match
/// - pre-release filtering unless explicitly permitted
/// - exact version & digest pin checks
/// - conflicting digest detection when two sources advertise the same version with different digests (K35).
pub fn resolve_pinned_candidate(
    candidates: &[SourceCandidate],
    expected_arch: &str,
    version_pin: Option<&str>,
    digest_pin: Option<&str>,
    allow_prerelease: bool,
) -> Result<ArtifactPinCheck, CoreError> {
    if let Some(dp) = digest_pin {
        validate_oci_digest(dp)?;
    }

    let mut matching: Vec<&SourceCandidate> = Vec::new();
    for c in candidates {
        validate_oci_digest(&c.artifact_digest)?;
        if c.arch != expected_arch {
            continue;
        }
        let parsed = Version::parse(c.version.trim_start_matches('v')).map_err(|e| {
            CoreError::Validation(format!("invalid candidate version `{}`: {e}", c.version))
        })?;
        if !parsed.pre.is_empty() && !allow_prerelease && version_pin != Some(c.version.as_str()) {
            continue;
        }
        if let Some(vp) = version_pin
            && c.version != vp
        {
            continue;
        }
        matching.push(c);
    }

    if matching.is_empty() {
        return Err(CoreError::Validation(format!(
            "no matching artifact candidate found for arch `{expected_arch}` (pin={version_pin:?})"
        )));
    }

    // Check for source conflicts: identical version advertising different digests across sources.
    for i in 0..matching.len() {
        for j in (i + 1)..matching.len() {
            if matching[i].version == matching[j].version
                && matching[i].artifact_digest != matching[j].artifact_digest
            {
                return Err(CoreError::Conflict(format!(
                    "source conflict for version `{}` between `{}` ({}) and `{}` ({})",
                    matching[i].version,
                    matching[i].source_id,
                    matching[i].artifact_digest,
                    matching[j].source_id,
                    matching[j].artifact_digest
                )));
            }
        }
    }

    matching.sort_by(|a, b| compare_versions(&a.version, &b.version).unwrap_or(Ordering::Equal));

    let best = (*matching.last().expect("non-empty")).clone();
    if let Some(dp) = digest_pin
        && best.artifact_digest != dp
    {
        return Err(CoreError::Validation(format!(
            "pinned digest mismatch for version `{}`: expected `{dp}`, got `{}`",
            best.version, best.artifact_digest
        )));
    }

    Ok(ArtifactPinCheck {
        selected: best,
        verified_digest: true,
    })
}
