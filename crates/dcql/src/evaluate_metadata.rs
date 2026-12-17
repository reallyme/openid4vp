// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_ssi_proto::generated::proto::identity::credential::disclosure::v1::SdJwtVcTypeClaims;
use serde::Deserialize;
use serde_json::{Map as JsonMap, Value as JsonValue};

use super::consume_evaluation_work;
use crate::{CredentialFormat, DcqlError, DcqlErrorReason};

pub(super) fn meta_matches(
    format: &CredentialFormat,
    expected: &JsonMap<String, JsonValue>,
    actual: &JsonMap<String, JsonValue>,
    remaining_work: &mut usize,
) -> Result<bool, DcqlError> {
    match format.as_str() {
        CredentialFormat::DC_SD_JWT => vct_values_match(expected, actual, remaining_work),
        CredentialFormat::MSO_MDOC => {
            let Some(expected_doctype) = expected.get("doctype_value").and_then(JsonValue::as_str)
            else {
                return Ok(false);
            };
            consume_evaluation_work(remaining_work, 1)?;
            Ok(actual.get("doctype_value").and_then(JsonValue::as_str) == Some(expected_doctype))
        }
        _ => generic_meta_matches(expected, actual, remaining_work),
    }
}

fn allowed_types<'a>(
    expected: &'a JsonMap<String, JsonValue>,
    remaining_work: &mut usize,
) -> Result<Option<&'a [JsonValue]>, DcqlError> {
    let Some(allowed) = expected.get("vct_values").and_then(JsonValue::as_array) else {
        return Ok(None);
    };
    if allowed.is_empty() || allowed.len() > crate::validate::MAX_VCT_VALUES {
        return Ok(None);
    }

    // Validate the complete arrays before matching. This preserves fail-closed
    // behavior for malformed candidate metadata even if an earlier item would
    // otherwise match, while charging attacker-controlled traversal.
    for value in allowed {
        consume_evaluation_work(remaining_work, 1)?;
        if !value.as_str().is_some_and(valid_type) {
            return Ok(None);
        }
    }

    Ok(Some(allowed))
}

pub(super) fn typed_vct_matches(
    expected: &JsonMap<String, JsonValue>,
    types: &SdJwtVcTypeClaims,
    remaining_work: &mut usize,
) -> Result<bool, DcqlError> {
    let Some(allowed) = allowed_types(expected, remaining_work)? else {
        return Ok(false);
    };
    consume_evaluation_work(remaining_work, types.aka_vcts.len())?;
    signed_types_match(types, allowed, remaining_work)
}

fn vct_values_match(
    expected: &JsonMap<String, JsonValue>,
    actual: &JsonMap<String, JsonValue>,
    remaining_work: &mut usize,
) -> Result<bool, DcqlError> {
    let Some(allowed) = allowed_types(expected, remaining_work)? else {
        return Ok(false);
    };

    if actual.contains_key("vct") || actual.contains_key("aka_vcts") {
        // The compatibility inventory array is not an issuer assertion.
        // Never fall back to it after malformed or mismatched signed types.
        // Bound each string before the generated deserializer copies it
        // into its wiping owner. Local inventories may bypass wire limits.
        if actual.contains_key("vct_values")
            || !actual
                .get("vct")
                .and_then(JsonValue::as_str)
                .is_some_and(valid_type)
        {
            return Ok(false);
        }
        consume_evaluation_work(remaining_work, actual.len())?;
        if let Some(aliases) = actual.get("aka_vcts") {
            let Some(items) = aliases.as_array() else {
                return Ok(false);
            };
            consume_evaluation_work(remaining_work, items.len())?;
            if items.is_empty()
                || items.len() > MAX_ADDITIONAL_TYPES
                || items
                    .iter()
                    .any(|item| !item.as_str().is_some_and(valid_type))
            {
                return Ok(false);
            }
        }
        let projection = serde::de::value::MapDeserializer::<_, serde_json::Error>::new(
            ["vct", "aka_vcts"]
                .into_iter()
                .filter_map(|name| actual.get(name).map(|value| (name, value))),
        );
        let Ok(types) = SdJwtVcTypeClaims::deserialize(projection) else {
            return Ok(false);
        };
        return signed_types_match(&types, allowed, remaining_work);
    }

    let Some(candidate_values) = actual.get("vct_values").and_then(JsonValue::as_array) else {
        return Ok(false);
    };
    for candidate in candidate_values {
        consume_evaluation_work(remaining_work, 1)?;
        if !candidate.as_str().is_some_and(valid_type) {
            return Ok(false);
        }
    }

    for candidate in candidate_values {
        let Some(candidate) = candidate.as_str() else {
            return Ok(false);
        };
        if matches_vct(
            candidate,
            allowed.iter().map(JsonValue::as_str),
            remaining_work,
        )? {
            return Ok(true);
        }
    }
    Ok(false)
}

// Keep wallet inventory admission bounded even when metadata is supplied
// directly by an adapter instead of through the verified SSI receipt.
const MAX_ADDITIONAL_TYPES: usize = 64;
const MAX_TYPE_BYTES: usize = 2_048;

pub(crate) fn valid_type(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_TYPE_BYTES
        && !value.chars().any(|c| c.is_whitespace() || c.is_control())
}

fn valid_types(types: &SdJwtVcTypeClaims) -> bool {
    valid_type(&types.vct)
        && types.aka_vcts.len() <= MAX_ADDITIONAL_TYPES
        && types
            .aka_vcts
            .iter()
            .all(|alias| valid_type(alias) && alias != &types.vct)
}

fn signed_types_match(
    types: &SdJwtVcTypeClaims,
    allowed: &[JsonValue],
    remaining_work: &mut usize,
) -> Result<bool, DcqlError> {
    if !valid_types(types) {
        return Ok(false);
    }
    for name in core::iter::once(&types.vct).chain(types.aka_vcts.iter()) {
        if matches_vct(name, allowed.iter().map(JsonValue::as_str), remaining_work)? {
            return Ok(true);
        }
    }
    Ok(false)
}

fn matches_vct<'a>(
    candidate: &str,
    allowed: impl IntoIterator<Item = Option<&'a str>>,
    remaining_work: &mut usize,
) -> Result<bool, DcqlError> {
    for allowed_value in allowed {
        consume_evaluation_work(remaining_work, 1)?;
        if allowed_value == Some(candidate) {
            return Ok(true);
        }
    }
    Ok(false)
}

#[cfg(kani)]
#[path = "sd_jwt_metadata_proof_tests.rs"]
mod proofs;

fn generic_meta_matches(
    expected: &JsonMap<String, JsonValue>,
    actual: &JsonMap<String, JsonValue>,
    remaining_work: &mut usize,
) -> Result<bool, DcqlError> {
    for (key, expected_value) in expected {
        consume_evaluation_work(remaining_work, 1)?;
        let Some(actual_value) = actual.get(key) else {
            return Ok(false);
        };
        if !json_values_equal(expected_value, actual_value, remaining_work)? {
            return Ok(false);
        }
    }
    Ok(true)
}

fn json_values_equal(
    expected: &JsonValue,
    actual: &JsonValue,
    remaining_work: &mut usize,
) -> Result<bool, DcqlError> {
    let mut pending = Vec::new();
    push_comparison(&mut pending, expected, actual, remaining_work)?;

    while let Some((expected_value, actual_value)) = pending.pop() {
        consume_evaluation_work(remaining_work, 1)?;
        match (expected_value, actual_value) {
            (JsonValue::Array(expected_items), JsonValue::Array(actual_items)) => {
                if expected_items.len() != actual_items.len() {
                    return Ok(false);
                }
                reserve_comparisons(&mut pending, expected_items.len(), remaining_work)?;
                for (expected_item, actual_item) in expected_items.iter().zip(actual_items).rev() {
                    pending.push((expected_item, actual_item));
                }
            }
            (JsonValue::Object(expected_map), JsonValue::Object(actual_map)) => {
                if expected_map.len() != actual_map.len() {
                    return Ok(false);
                }
                reserve_comparisons(&mut pending, expected_map.len(), remaining_work)?;
                for (key, expected_item) in expected_map.iter().rev() {
                    let Some(actual_item) = actual_map.get(key) else {
                        return Ok(false);
                    };
                    pending.push((expected_item, actual_item));
                }
            }
            (JsonValue::Null, JsonValue::Null) => {}
            (JsonValue::Bool(expected), JsonValue::Bool(actual)) if expected == actual => {}
            (JsonValue::Number(expected), JsonValue::Number(actual)) if expected == actual => {}
            (JsonValue::String(expected), JsonValue::String(actual)) if expected == actual => {}
            _ => return Ok(false),
        }
    }
    Ok(true)
}

fn push_comparison<'a>(
    pending: &mut Vec<(&'a JsonValue, &'a JsonValue)>,
    expected: &'a JsonValue,
    actual: &'a JsonValue,
    remaining_work: &usize,
) -> Result<(), DcqlError> {
    reserve_comparisons(pending, 1, remaining_work)?;
    pending.push((expected, actual));
    Ok(())
}

fn reserve_comparisons(
    pending: &mut Vec<(&JsonValue, &JsonValue)>,
    additional: usize,
    remaining_work: &usize,
) -> Result<(), DcqlError> {
    let required = pending
        .len()
        .checked_add(additional)
        .ok_or_else(|| DcqlError::new(DcqlErrorReason::QueryTooLarge))?;
    // Refuse attacker-controlled fan-out before reserving memory. Every
    // pending node will consume at least one unit, so a larger stack cannot
    // complete within the remaining evaluation budget.
    if required > *remaining_work {
        return Err(DcqlError::new(DcqlErrorReason::QueryTooLarge));
    }
    pending
        .try_reserve(additional)
        .map_err(|_| DcqlError::new(DcqlErrorReason::QueryTooLarge))
}

#[cfg(test)]
#[path = "evaluate_metadata_tests.rs"]
mod tests;
