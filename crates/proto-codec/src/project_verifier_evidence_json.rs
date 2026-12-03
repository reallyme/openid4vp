// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use buffa::Enumeration;
use reallyme_openid4vp_proto::generated::proto::reallyme::openid4vp::v1 as pb;
use serde_json::Value;
use zeroize::Zeroizing;

use super::{parse_strict_json_value, serialize_sensitive_json};
use crate::{openid4vp_proto_to_json, OpenId4VpProtoError, OpenId4VpProtoJson};

const MAX_EVIDENCE_JSON_BYTES: usize = 64 * 1024;

/// Encode the schema-owned report using the deployed lowercase enum spelling.
pub fn encode_verifier_evidence_export_json(
    report: &pb::VerifierEvidenceExport,
) -> Result<Zeroizing<Vec<u8>>, OpenId4VpProtoError> {
    project_message(report)
}

/// Encode the schema-owned failure using the deployed lowercase enum spelling.
pub fn encode_verifier_evidence_error_json(
    error: &pb::VerifierEvidenceHttpError,
) -> Result<Zeroizing<Vec<u8>>, OpenId4VpProtoError> {
    project_message(error)
}

fn project_message(
    message: &impl OpenId4VpProtoJson,
) -> Result<Zeroizing<Vec<u8>>, OpenId4VpProtoError> {
    let canonical = openid4vp_proto_to_json(message)?;
    let mut projected = parse_strict_json_value(canonical.as_bytes(), MAX_EVIDENCE_JSON_BYTES)?;
    project_members(&mut projected.0)?;
    serialize_sensitive_json(&projected.0, MAX_EVIDENCE_JSON_BYTES).map(Zeroizing::new)
}

fn project_members(value: &mut Value) -> Result<(), OpenId4VpProtoError> {
    let object = value
        .as_object_mut()
        .ok_or(OpenId4VpProtoError::JsonSerialize)?;
    for (field, value) in object {
        let zero_symbol = match field.as_str() {
            "kind" => pb::VerifierEvidenceExportKind::Unspecified.proto_name(),
            "decision" | "outcome" => pb::VerifierEvidenceOutcome::Unspecified.proto_name(),
            "reason_code" => pb::VerifierEvidenceReason::Unspecified.proto_name(),
            "error" => pb::VerifierEvidenceHttpErrorReason::Unspecified.proto_name(),
            "observations" => {
                for observation in value
                    .as_array_mut()
                    .ok_or(OpenId4VpProtoError::JsonSerialize)?
                {
                    project_members(observation)?;
                }
                continue;
            }
            _ => continue,
        };
        let prefix = zero_symbol
            .strip_suffix("UNSPECIFIED")
            .ok_or(OpenId4VpProtoError::InvalidEnumValue)?;
        let label = value
            .as_str()
            .and_then(|symbol| symbol.strip_prefix(prefix))
            .ok_or(OpenId4VpProtoError::InvalidEnumValue)?;
        *value = Value::String(label.to_ascii_lowercase());
    }
    Ok(())
}
