// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_openid4vp_proto::generated::proto::reallyme::openid4vp::v1 as pb;
use reallyme_openid4vp_proto_codec::{
    encode_verifier_evidence_error_json, encode_verifier_evidence_export_json,
    openid4vp_proto_from_json, openid4vp_proto_to_json,
};
use reallyme_openid4vp_types::JSON_MEDIA_TYPE;

use crate::{
    RuntimeError, RuntimeErrorReason, RuntimeHttpResponse, VerifierEvidenceContext,
    VerifierEvidenceObservation, VerifierEvidenceObservationKind, VerifierEvidenceOutcome,
};

/// Stable protobuf reasons for the verifier evidence HTTP boundary.
pub use pb::VerifierEvidenceHttpErrorReason;

const MAX_EVIDENCE_REQUEST_BYTES: usize = 16 * 1024;
const MAX_EVIDENCE_OBSERVATIONS: usize = 32;
const EVIDENCE_SCHEMA_VERSION: u32 = 1;

/// Decode a bounded, protobuf-owned evidence lookup.
pub fn decode_verifier_evidence_query(
    body: &[u8],
) -> Result<VerifierEvidenceContext, RuntimeError> {
    if body.len() > MAX_EVIDENCE_REQUEST_BYTES {
        return Err(RuntimeError::new(RuntimeErrorReason::BodyTooLarge));
    }
    let text = core::str::from_utf8(body).map_err(|_| invalid_proto())?;
    let query = openid4vp_proto_from_json::<pb::VerifierEvidenceContext>(text)
        .map_err(|_| invalid_proto())?;
    VerifierEvidenceContext::try_from(&query)
}

/// Build an evidence report without exposing internal transport status or lookup keys.
pub fn verifier_evidence_http_response(
    context: &VerifierEvidenceContext,
    observations: &[VerifierEvidenceObservation],
) -> Result<RuntimeHttpResponse, RuntimeError> {
    if observations.is_empty()
        || observations.len() > MAX_EVIDENCE_OBSERVATIONS
        || !observations
            .iter()
            .all(|observation| observation.has_valid_http_disposition())
    {
        return Err(invalid_proto());
    }
    // A later request-object or follow-back event cannot replace the latest
    // direct-post verification decision.
    let decision = observations
        .iter()
        .rev()
        .find(|observation| {
            matches!(
                observation.kind,
                VerifierEvidenceObservationKind::DirectPostValidation
                    | VerifierEvidenceObservationKind::DirectPostJwtValidation
            )
        })
        .or_else(|| observations.last())
        .ok_or_else(invalid_proto)?
        .outcome;
    let (decision, reason) = wire_outcome(decision);
    let report = pb::VerifierEvidenceExport {
        schema_version: EVIDENCE_SCHEMA_VERSION,
        plan_id: context.plan_id().into(),
        profile_id: context.profile_id().into(),
        module_id: context.module_id().into(),
        module_name: context.module_name().into(),
        decision: decision.into(),
        reason_code: reason.into(),
        observations: observations.iter().map(export_observation).collect(),
    };
    let mut body = encode_verifier_evidence_export_json(&report).map_err(|_| invalid_proto())?;
    Ok(json_response(200, core::mem::take(&mut *body)))
}

/// Build a typed evidence failure. Encoding failure yields an empty HTTP 500.
pub fn verifier_evidence_failure_response(
    reason: VerifierEvidenceHttpErrorReason,
) -> RuntimeHttpResponse {
    let status = match reason {
        VerifierEvidenceHttpErrorReason::InvalidRequest => 400,
        VerifierEvidenceHttpErrorReason::EvidenceUnavailable => 500,
        VerifierEvidenceHttpErrorReason::Unspecified => {
            return RuntimeHttpResponse::empty(500).with_cache_control("no-store");
        }
    };
    let problem = pb::VerifierEvidenceHttpError {
        error: reason.into(),
    };
    match encode_verifier_evidence_error_json(&problem) {
        Ok(mut body) => json_response(status, core::mem::take(&mut *body)),
        Err(_) => RuntimeHttpResponse::empty(500).with_cache_control("no-store"),
    }
}

/// Build the health response for a constructed verifier composition.
pub fn verifier_control_health_response() -> RuntimeHttpResponse {
    let health = pb::VerifierControlHealth {
        composed_flow_driver_enabled: true,
    };
    match openid4vp_proto_to_json(&health) {
        Ok(mut body) => json_response(200, core::mem::take(&mut *body).into_bytes()),
        Err(_) => RuntimeHttpResponse::empty(500).with_cache_control("no-store"),
    }
}

fn export_observation(
    observation: &VerifierEvidenceObservation,
) -> pb::VerifierEvidenceExportObservation {
    use pb::VerifierEvidenceExportKind as Kind;

    let kind = match observation.kind {
        VerifierEvidenceObservationKind::RequestObjectRetrieval => Kind::RequestObjectRetrieval,
        VerifierEvidenceObservationKind::DirectPostValidation
        | VerifierEvidenceObservationKind::DirectPostJwtValidation => {
            Kind::AuthorizationResponseValidation
        }
        VerifierEvidenceObservationKind::FollowBackRedemption => Kind::FollowBackRedemption,
    };
    let (outcome, reason) = wire_outcome(observation.outcome);
    pb::VerifierEvidenceExportObservation {
        kind: kind.into(),
        outcome: outcome.into(),
        reason_code: reason.into(),
    }
}

fn wire_outcome(
    outcome: VerifierEvidenceOutcome,
) -> (pb::VerifierEvidenceOutcome, pb::VerifierEvidenceReason) {
    use pb::{VerifierEvidenceOutcome as Outcome, VerifierEvidenceReason as Reason};

    match outcome {
        VerifierEvidenceOutcome::Accepted => (Outcome::Accepted, Reason::RuntimeAccepted),
        VerifierEvidenceOutcome::Rejected => (Outcome::Rejected, Reason::RuntimeRejected),
    }
}

fn json_response(status: u16, body: Vec<u8>) -> RuntimeHttpResponse {
    RuntimeHttpResponse::with_body(status, JSON_MEDIA_TYPE, body).with_cache_control("no-store")
}

const fn invalid_proto() -> RuntimeError {
    RuntimeError::new(RuntimeErrorReason::InvalidProto)
}

#[cfg(test)]
#[path = "build_verifier_evidence_http_tests.rs"]
mod tests;
