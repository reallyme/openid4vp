// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Conformance vector parsing.

use reallyme_openid4vp_proto::generated::proto::reallyme::openid4vp::v1 as pb;
use serde_json::Value;

use crate::error::{ConformanceError, ConformanceResult};
use crate::strict_json::validate_strict_json;
use crate::vector::{ConformanceVector, ExpectedResult};

const MAX_VECTOR_DOCUMENT_BYTES: usize = 1_048_576;
const MAX_VECTOR_COUNT: usize = 1024;

/// Parses conformance vector JSON.
pub fn parse_vectors(json: &str) -> ConformanceResult<Vec<ConformanceVector>> {
    if json.len() > MAX_VECTOR_DOCUMENT_BYTES {
        return Err(ConformanceError::InvalidJson);
    }
    validate_strict_json(json)?;
    // Keep the checked-in array and lowercase expectation labels readable by
    // legacy consumers. The generated message admits the fields of each entry.
    let entries: Vec<Value> =
        serde_json::from_str(json).map_err(|_| ConformanceError::InvalidJson)?;
    if entries.len() > MAX_VECTOR_COUNT {
        return Err(ConformanceError::InvalidJson);
    }
    entries.into_iter().map(parse_vector).collect()
}

fn parse_vector(mut entry: Value) -> ConformanceResult<ConformanceVector> {
    let label = entry
        .as_object_mut()
        .and_then(|fields| fields.get_mut("expected"))
        .ok_or(ConformanceError::InvalidJson)?;
    let expectation = match label.as_str() {
        Some("accept") => pb::ConformanceVectorExpectation::Accept,
        Some("reject") => pb::ConformanceVectorExpectation::Reject,
        _ => return Err(ConformanceError::InvalidJson),
    };
    *label = serde_json::to_value(expectation).map_err(|_| ConformanceError::InvalidJson)?;
    let vector: pb::ConformanceVector =
        serde_json::from_value(entry).map_err(|_| ConformanceError::InvalidJson)?;
    let expected = match vector.expected.as_known() {
        Some(pb::ConformanceVectorExpectation::Accept) => ExpectedResult::Accept,
        Some(pb::ConformanceVectorExpectation::Reject) => ExpectedResult::Reject,
        _ => return Err(ConformanceError::InvalidJson),
    };
    if vector.id.is_empty() || vector.spec_section.is_empty() || vector.target.is_empty() {
        return Err(ConformanceError::InvalidJson);
    }
    let input = vector.input.as_ref().ok_or(ConformanceError::InvalidJson)?;
    Ok(ConformanceVector {
        id: vector.id.to_string(),
        spec_section: vector.spec_section.to_string(),
        target: vector.target.to_string(),
        input: input.to_string(),
        expected,
    })
}
