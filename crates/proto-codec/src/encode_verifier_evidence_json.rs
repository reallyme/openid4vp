// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_openid4vp_proto::generated::proto::reallyme::openid4vp::v1 as pb;
use zeroize::Zeroizing;

use crate::{openid4vp_proto_to_json, OpenId4VpProtoError, OpenId4VpProtoJson};

const MAX_EVIDENCE_JSON_BYTES: usize = 64 * 1024;

/// Encode the schema-owned evidence report as generated ProtoJSON.
pub fn encode_verifier_evidence_export_json(
    report: &pb::VerifierEvidenceExport,
) -> Result<Zeroizing<Vec<u8>>, OpenId4VpProtoError> {
    if report.decision.as_known().is_none()
        || report.reason_code.as_known().is_none()
        || report.observations.iter().any(|observation| {
            observation.kind.as_known().is_none()
                || observation.outcome.as_known().is_none()
                || observation.reason_code.as_known().is_none()
        })
    {
        return Err(OpenId4VpProtoError::InvalidEnumValue);
    }
    encode(report)
}

/// Encode the schema-owned HTTP failure as generated ProtoJSON.
pub fn encode_verifier_evidence_error_json(
    error: &pb::VerifierEvidenceHttpError,
) -> Result<Zeroizing<Vec<u8>>, OpenId4VpProtoError> {
    if error.error.as_known().is_none() {
        return Err(OpenId4VpProtoError::InvalidEnumValue);
    }
    encode(error)
}

fn encode(message: &impl OpenId4VpProtoJson) -> Result<Zeroizing<Vec<u8>>, OpenId4VpProtoError> {
    let mut json = openid4vp_proto_to_json(message)?;
    if json.len() > MAX_EVIDENCE_JSON_BYTES {
        return Err(OpenId4VpProtoError::JsonTooLarge);
    }
    Ok(Zeroizing::new(core::mem::take(&mut *json).into_bytes()))
}
