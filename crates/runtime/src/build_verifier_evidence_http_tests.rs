// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use serde_json::Value;

use super::{
    decode_verifier_evidence_query, verifier_evidence_failure_response,
    verifier_evidence_http_response, VerifierEvidenceHttpErrorReason,
};
use crate::{
    VerifierEvidenceObservation, VerifierEvidenceObservationKind as Kind,
    VerifierEvidenceOutcome as Outcome,
};

const QUERY: &[u8] = include_bytes!("../tests/fixtures/protojson/verifier-evidence-query.json");
const EXPORT: &[u8] = include_bytes!("../tests/fixtures/protojson/verifier-evidence-export.json");

#[test]
fn generated_evidence_report_matches_the_python_wire_fixture(
) -> Result<(), Box<dyn std::error::Error>> {
    let context = decode_verifier_evidence_query(QUERY)?;
    let observations = [
        VerifierEvidenceObservation {
            kind: Kind::RequestObjectRetrieval,
            outcome: Outcome::Accepted,
            http_status: 200,
        },
        VerifierEvidenceObservation {
            kind: Kind::DirectPostJwtValidation,
            outcome: Outcome::Rejected,
            http_status: 200,
        },
        VerifierEvidenceObservation {
            kind: Kind::FollowBackRedemption,
            outcome: Outcome::Accepted,
            http_status: 200,
        },
    ];
    let response = verifier_evidence_http_response(&context, &observations)?;
    assert_eq!(response.status, 200);
    assert_eq!(response.cache_control, Some("no-store"));
    let actual: Value = serde_json::from_slice(&response.body)?;
    let expected: Value = serde_json::from_slice(EXPORT)?;
    assert_eq!(actual, expected);
    Ok(())
}

#[test]
fn generated_evidence_request_rejects_unknown_duplicate_and_oversized_inputs() {
    for invalid in [
        br#"{"plan_id":"a","plan_id":"b","profile_id":"p","module_id":"m","module_name":"n"}"#.as_slice(),
        br#"{"plan_id":"a","profile_id":"p","module_id":"m","module_name":"n","decision":"accepted"}"#,
        br#"{"plan_id":"a","profile_id":"p","module_id":"m"}"#,
        &[0; super::MAX_EVIDENCE_REQUEST_BYTES + 1],
    ] {
        assert!(decode_verifier_evidence_query(invalid).is_err());
    }
}

#[test]
fn generated_evidence_errors_preserve_the_deployed_http_profile() {
    let response =
        verifier_evidence_failure_response(VerifierEvidenceHttpErrorReason::InvalidRequest);
    assert_eq!(response.status, 400);
    assert_eq!(
        response.body.as_slice(),
        br#"{"error":"VERIFIER_EVIDENCE_HTTP_ERROR_REASON_INVALID_REQUEST"}"#
    );
    let response =
        verifier_evidence_failure_response(VerifierEvidenceHttpErrorReason::EvidenceUnavailable);
    assert_eq!(response.status, 500);
    assert_eq!(
        response.body.as_slice(),
        br#"{"error":"VERIFIER_EVIDENCE_HTTP_ERROR_REASON_EVIDENCE_UNAVAILABLE"}"#
    );
}
