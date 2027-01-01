use std::collections::BTreeMap;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::model::{RollbackTier, TypedValue};

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum ChangeAxis {
    MetadataOnly,
    AppVersion,
    RecipeSpec,
    InstanceParams,
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum CompensationCeiling {
    MetadataRollbackOnly,
    ReversibleServiceRestore,
    ConsistentGroupRestoreRequired,
    ForwardFixOnlyFreezeWrites,
}

impl From<RollbackTier> for CompensationCeiling {
    fn from(value: RollbackTier) -> Self {
        match value {
            RollbackTier::Reversible => Self::ReversibleServiceRestore,
            RollbackTier::GroupRestoreOnly => Self::ConsistentGroupRestoreRequired,
            RollbackTier::ForwardFixOnly => Self::ForwardFixOnlyFreezeWrites,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ResourceDiff {
    pub resource_id: String,
    pub axis: ChangeAxis,
    pub before_summary: String,
    pub after_summary: String,
    pub mutates_business_files: bool,
    pub requires_restart: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DiffReport {
    pub instance_id: String,
    pub changed_axes: Vec<ChangeAxis>,
    pub diffs: Vec<ResourceDiff>,
    pub compensation_ceiling: CompensationCeiling,
    pub has_drift: bool,
}

/// Computes isolated diffs across the three independent axes:
/// (1) application version, (2) recipe version/spec digest, and (3) instance parameters (K24).
/// Updating one axis never fabricates changes on the other two; pinned identical inputs produce zero diffs.
#[allow(clippy::too_many_arguments)]
pub fn compute_three_axis_diff(
    instance_id: &str,
    old_app_version: &str,
    new_app_version: &str,
    old_recipe_digest: &str,
    new_recipe_digest: &str,
    old_params: &BTreeMap<String, TypedValue>,
    new_params: &BTreeMap<String, TypedValue>,
    rollback_tier: RollbackTier,
) -> DiffReport {
    let mut diffs = Vec::new();
    let mut axes = Vec::new();

    if old_app_version != new_app_version {
        axes.push(ChangeAxis::AppVersion);
        diffs.push(ResourceDiff {
            resource_id: format!("{instance_id}:app_version"),
            axis: ChangeAxis::AppVersion,
            before_summary: old_app_version.to_string(),
            after_summary: new_app_version.to_string(),
            mutates_business_files: true,
            requires_restart: true,
        });
    }

    if old_recipe_digest != new_recipe_digest {
        axes.push(ChangeAxis::RecipeSpec);
        diffs.push(ResourceDiff {
            resource_id: format!("{instance_id}:recipe_spec"),
            axis: ChangeAxis::RecipeSpec,
            before_summary: old_recipe_digest.to_string(),
            after_summary: new_recipe_digest.to_string(),
            mutates_business_files: true,
            requires_restart: false,
        });
    }

    let mut all_keys: Vec<&String> = old_params.keys().chain(new_params.keys()).collect();
    all_keys.sort();
    all_keys.dedup();

    let mut param_changed = false;
    for key in all_keys {
        let before = old_params.get(key);
        let after = new_params.get(key);
        if before != after {
            param_changed = true;
            diffs.push(ResourceDiff {
                resource_id: format!("{instance_id}:param:{key}"),
                axis: ChangeAxis::InstanceParams,
                before_summary: before
                    .map(TypedValue::as_display_string)
                    .unwrap_or_else(|| "<unset>".to_string()),
                after_summary: after
                    .map(TypedValue::as_display_string)
                    .unwrap_or_else(|| "<unset>".to_string()),
                mutates_business_files: true,
                requires_restart: true,
            });
        }
    }
    if param_changed {
        axes.push(ChangeAxis::InstanceParams);
    }

    let ceiling = if diffs.is_empty() {
        CompensationCeiling::MetadataRollbackOnly
    } else {
        CompensationCeiling::from(rollback_tier)
    };

    DiffReport {
        instance_id: instance_id.to_string(),
        has_drift: !diffs.is_empty(),
        changed_axes: axes,
        diffs,
        compensation_ceiling: ceiling,
    }
}
