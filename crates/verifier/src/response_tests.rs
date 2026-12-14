// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#![allow(clippy::expect_used)]

use std::collections::BTreeMap;

use crate::response::{
    diagnose_authorization_response, diagnose_authorization_response_with_options,
    validate_vp_token_query_coverage, ResponseValidationOptions,
};
use crate::{
    HolderBindingClaims, HolderBindingVerificationContext, HolderBindingVerifier, RequestBinding,
    SessionRecord, TransactionDataBinding, VerifiedDisclosureSet, VerifiedHolderBinding,
    VerifiedTrustProvenance, VerifierError, VerifierErrorReason,
};
use reallyme_openid4vp_dcql::{
    CredentialFormat, CredentialQuery, CredentialSetQuery, DcqlQuery, QueryId,
};
use reallyme_openid4vp_formats::{
    build_zk_presentation_binding, encode_zk_presentation_value, ZkPresentation,
    ZkPresentationCircuitRef, ZkPresentationProfile, ZkPresentationProofSuite, ZkPresentationStage,
    ZkPresentationStageKind, ZK_PRESENTATION_TYPE,
};
use reallyme_openid4vp_types::TransactionDataHashAlgorithm;
use reallyme_openid4vp_types::{AuthorizationResponse, ClientIdentifier, PresentationValue};

#[cfg(all(feature = "native", not(target_arch = "wasm32")))]
#[path = "response_mixed_validity_tests.rs"]
mod mixed_validity;

fn session() -> SessionRecord {
    SessionRecord {
        binding: RequestBinding {
            client_id: ClientIdentifier::parse("x509_san_dns:verifier.example")
                .expect("test client id is valid"),
            nonce: "0123456789abcdef".to_owned(),
            response_uri: Some("https://verifier.example/response".to_owned()),
            redirect_uri: None,
            dc_api_origin: None,
            expiry_unix: 100,
            request_time_unix: 10,
            transaction_data_bindings: Vec::new(),
        },
        state: Some("fedcba9876543210".to_owned()),
        dcql_query: dcql_query(false),
        response_mode: reallyme_openid4vp_types::ResponseMode::DirectPost,
        mdoc_session_transcript: None,
        post_response_redirect_uri: None,
        follow_back_requirement: None,
    }
}

fn dcql_query(multiple: bool) -> DcqlQuery {
    DcqlQuery {
        credentials: vec![CredentialQuery {
            id: QueryId::parse("pid").expect("test query id is valid"),
            format: CredentialFormat::new(CredentialFormat::DC_SD_JWT.to_owned())
                .expect("test format is valid"),
            multiple,
            meta: Default::default(),
            trusted_authorities: None,
            require_cryptographic_holder_binding: true,
            claims: None,
            claim_sets: None,
        }],
        credential_sets: None,
    }
}

fn zk_session() -> SessionRecord {
    let mut session = session();
    session.dcql_query.credentials[0].format =
        CredentialFormat::new(CredentialFormat::REALLYME_ZK_V1.to_owned())
            .expect("test ZK format is valid");
    session
}

#[test]
fn holder_binding_context_debug_redacts_session_material() {
    let active_session = session();
    let credential_query = &active_session.dcql_query.credentials[0];
    let context = HolderBindingVerificationContext::new(&active_session, credential_query, 10);

    let debug = format!("{context:?}");

    assert!(debug.contains("now_unix: 10"));
    assert!(debug.contains("dc+sd-jwt"));
    assert!(debug.contains("session: \"<redacted>\""));
    assert!(!debug.contains("0123456789abcdef"));
    assert!(!debug.contains("fedcba9876543210"));
}

struct FixtureHolderBindingVerifier;

impl HolderBindingVerifier for FixtureHolderBindingVerifier {
    fn verify_holder_binding(
        &self,
        _presentation: &PresentationValue,
        context: HolderBindingVerificationContext<'_>,
    ) -> Result<VerifiedHolderBinding, VerifierError> {
        if context.now_unix() != 10
            || context.session().binding.nonce != "0123456789abcdef"
            || !matches!(
                context.credential_query().format.as_str(),
                CredentialFormat::DC_SD_JWT | CredentialFormat::REALLYME_ZK_V1
            )
            || context.credential_query().id.as_str() != "pid"
        {
            return Err(VerifierError::new(VerifierErrorReason::InvalidBinding));
        }
        Ok(VerifiedHolderBinding::new(
            HolderBindingClaims {
                audience: vec![crate::holder_binding::expected_holder_binding_audience(
                    &context.session().binding,
                )],
                nonce: "0123456789abcdef".to_owned(),
                expiration_unix: 100,
                issued_at_unix: 10,
                sd_hash: None,
                transaction_data_hashes: context
                    .session()
                    .binding
                    .transaction_data_bindings
                    .iter()
                    .filter(|binding| binding.query_id == context.credential_query().id)
                    .map(|binding| binding.digest)
                    .collect(),
                transaction_data_hashes_alg: context
                    .session()
                    .binding
                    .transaction_data_bindings
                    .iter()
                    .any(|binding| binding.query_id == context.credential_query().id)
                    .then_some(TransactionDataHashAlgorithm::Sha256),
            },
            VerifiedDisclosureSet::Derived,
            VerifiedTrustProvenance::VerifiedDerivedProof,
        ))
    }
}

struct RevokedCredentialVerifier;

impl HolderBindingVerifier for RevokedCredentialVerifier {
    fn verify_holder_binding(
        &self,
        _presentation: &PresentationValue,
        _context: HolderBindingVerificationContext<'_>,
    ) -> Result<VerifiedHolderBinding, VerifierError> {
        Err(VerifierError::new(VerifierErrorReason::CredentialRevoked))
    }
}

#[test]
fn accepts_response_matching_session() {
    let response = AuthorizationResponse::single(
        QueryId::parse("pid").expect("test query id is valid"),
        vec![PresentationValue::Compact("presentation".to_owned())],
        Some("fedcba9876543210".to_owned()),
    )
    .expect("test response is valid");

    diagnose_authorization_response_with_options(
        &session(),
        &response,
        10,
        ResponseValidationOptions {
            holder_binding_verifier: Some(&FixtureHolderBindingVerifier),
        },
    )
    .expect("response matches session");
}

struct FixedClaimsVerifier(HolderBindingClaims);

impl HolderBindingVerifier for FixedClaimsVerifier {
    fn verify_holder_binding(
        &self,
        _presentation: &PresentationValue,
        _context: HolderBindingVerificationContext<'_>,
    ) -> Result<VerifiedHolderBinding, VerifierError> {
        Ok(VerifiedHolderBinding::new(
            self.0.clone(),
            VerifiedDisclosureSet::Derived,
            VerifiedTrustProvenance::VerifiedDerivedProof,
        ))
    }
}

#[test]
fn response_rechecks_authenticated_claims_against_the_retained_session() {
    const CLIENT_AUDIENCE: &str = "x509_san_dns:verifier.example";
    const BROWSER_ORIGIN: &str = "https://verifier.example:8443";
    const ORIGIN_AUDIENCE: &str = "origin:https://verifier.example:8443";
    const NONCE: &str = "0123456789abcdef";

    for uses_browser in [false, true] {
        let mut session = session();
        let (expected_audience, other_transport_audience) = if uses_browser {
            session.response_mode = reallyme_openid4vp_types::ResponseMode::DcApi;
            session.binding.response_uri = None;
            session.binding.dc_api_origin = Some(BROWSER_ORIGIN.to_owned());
            session.state = None;
            (ORIGIN_AUDIENCE, CLIENT_AUDIENCE)
        } else {
            (CLIENT_AUDIENCE, ORIGIN_AUDIENCE)
        };
        let response = AuthorizationResponse::single(
            QueryId::parse("pid").expect("test query id is valid"),
            vec![PresentationValue::Compact("presentation".to_owned())],
            session.state.clone(),
        )
        .expect("test response is valid");

        // Keep the format verifier's output independent of the session so this
        // exercises the protocol check even after the adapter authenticates a proof.
        for (audience, nonce, expected_error) in [
            (
                vec![other_transport_audience, expected_audience],
                NONCE,
                None,
            ),
            (
                vec![other_transport_audience],
                NONCE,
                Some(VerifierErrorReason::HolderBindingAudienceMismatch),
            ),
            (
                vec![expected_audience],
                "0123456789abcdee",
                Some(VerifierErrorReason::HolderBindingNonceMismatch),
            ),
            (
                vec![if uses_browser {
                    "origin:https://verifier.example"
                } else {
                    "verifier.example"
                }],
                NONCE,
                Some(VerifierErrorReason::HolderBindingAudienceMismatch),
            ),
        ] {
            let verifier = FixedClaimsVerifier(HolderBindingClaims {
                audience: audience.into_iter().map(str::to_owned).collect(),
                nonce: nonce.to_owned(),
                expiration_unix: 90,
                issued_at_unix: 10,
                sd_hash: None,
                transaction_data_hashes: Vec::new(),
                transaction_data_hashes_alg: None,
            });
            let result = diagnose_authorization_response_with_options(
                &session,
                &response,
                10,
                ResponseValidationOptions {
                    holder_binding_verifier: Some(&verifier),
                },
            );
            assert_eq!(result.err().map(VerifierError::reason), expected_error);
        }
    }
}

#[test]
fn rejects_credential_revocation_reported_by_format_verifier() {
    let response = AuthorizationResponse::single(
        QueryId::parse("pid").expect("test query id is valid"),
        vec![PresentationValue::Compact("presentation".to_owned())],
        Some("fedcba9876543210".to_owned()),
    )
    .expect("test response is valid");

    let err = diagnose_authorization_response_with_options(
        &session(),
        &response,
        10,
        ResponseValidationOptions {
            holder_binding_verifier: Some(&RevokedCredentialVerifier),
        },
    )
    .expect_err("revoked credential is rejected before claims are accepted");

    assert_eq!(err.reason(), VerifierErrorReason::CredentialRevoked);
}

#[test]
fn rejects_non_zk_presentation_without_holder_binding_verifier() {
    let response = AuthorizationResponse::single(
        QueryId::parse("pid").expect("test query id is valid"),
        vec![PresentationValue::Compact("presentation".to_owned())],
        Some("fedcba9876543210".to_owned()),
    )
    .expect("test response is valid");

    let err = diagnose_authorization_response(&session(), &response, 10)
        .expect_err("non-zk presentation requires holder-binding verifier");

    assert_eq!(err.reason(), VerifierErrorReason::UnsupportedFormat);
}

#[test]
fn response_state_requires_exact_retained_value_and_presence() {
    const STATE: &str = "fedcba9876543210";
    for (retained, returned, expected_error) in [
        (None, None, None),
        (Some(STATE), Some(STATE), None),
        (
            Some(STATE),
            None,
            Some(VerifierErrorReason::SessionMismatch),
        ),
        (
            None,
            Some(STATE),
            Some(VerifierErrorReason::SessionMismatch),
        ),
        (None, Some(""), Some(VerifierErrorReason::SessionMismatch)),
        (
            Some(STATE),
            Some("fedcba9876543211"),
            Some(VerifierErrorReason::SessionMismatch),
        ),
        (
            Some("fedcba987654321"),
            Some("fedcba987654321"),
            Some(VerifierErrorReason::SessionMismatch),
        ),
    ] {
        let mut session = session();
        session.state = retained.map(str::to_owned);
        let response = AuthorizationResponse::single(
            QueryId::parse("pid").expect("test query id is valid"),
            vec![PresentationValue::Compact("presentation".to_owned())],
            returned.map(str::to_owned),
        )
        .expect("test response is valid");

        let result = diagnose_authorization_response_with_options(
            &session,
            &response,
            10,
            ResponseValidationOptions {
                holder_binding_verifier: Some(&FixtureHolderBindingVerifier),
            },
        );
        assert_eq!(result.err().map(VerifierError::reason), expected_error);
    }
}

#[test]
fn rejects_non_url_safe_retained_state_even_when_the_response_echoes_it() {
    let mut session = session();
    session.state = Some("0123456789abcdef+".to_owned());
    let response = AuthorizationResponse {
        vp_token: BTreeMap::new(),
        state: session.state.clone(),
    };
    assert_eq!(
        diagnose_authorization_response(&session, &response, 10).map_err(|error| error.reason()),
        Err(VerifierErrorReason::SessionMismatch)
    );
}

#[test]
fn rejects_empty_vp_token_object() {
    let response = AuthorizationResponse {
        vp_token: BTreeMap::new(),
        state: Some("fedcba9876543210".to_owned()),
    };

    let err = diagnose_authorization_response(&session(), &response, 10)
        .expect_err("empty vp_token object is rejected");

    assert_eq!(err.reason(), VerifierErrorReason::EmptyVpToken);
}

#[test]
fn rejects_empty_presentation_list_for_query() {
    let mut vp_token = BTreeMap::new();
    vp_token.insert(
        QueryId::parse("pid").expect("test query id is valid"),
        Vec::new(),
    );
    let response = AuthorizationResponse {
        vp_token,
        state: Some("fedcba9876543210".to_owned()),
    };

    let err = diagnose_authorization_response(&session(), &response, 10)
        .expect_err("empty per-query presentation list is rejected");

    assert_eq!(err.reason(), VerifierErrorReason::EmptyPresentationList);
}

#[test]
fn rejects_unknown_vp_token_query_id() {
    let response = AuthorizationResponse::single(
        QueryId::parse("other").expect("test query id is valid"),
        vec![PresentationValue::Compact("presentation".to_owned())],
        Some("fedcba9876543210".to_owned()),
    )
    .expect("test response is valid");

    let err = diagnose_authorization_response_with_options(
        &session(),
        &response,
        10,
        ResponseValidationOptions {
            holder_binding_verifier: Some(&FixtureHolderBindingVerifier),
        },
    )
    .expect_err("response query ids must match session DCQL");

    assert_eq!(err.reason(), VerifierErrorReason::VpTokenQueryMismatch);
}

#[test]
fn accepts_one_complete_required_credential_set_alternative() {
    let mut session = session();
    let mut address = session.dcql_query.credentials[0].clone();
    address.id = QueryId::parse("address").expect("test query id is valid");
    let mut passport = session.dcql_query.credentials[0].clone();
    passport.id = QueryId::parse("passport").expect("test query id is valid");
    session.dcql_query.credentials.extend([address, passport]);
    session.dcql_query.credential_sets = Some(vec![CredentialSetQuery {
        options: vec![
            vec![
                QueryId::parse("pid").expect("test query id is valid"),
                QueryId::parse("address").expect("test query id is valid"),
            ],
            vec![QueryId::parse("passport").expect("test query id is valid")],
        ],
        required: true,
    }]);

    let passport_response = AuthorizationResponse::single(
        QueryId::parse("passport").expect("test query id is valid"),
        vec![PresentationValue::Compact("presentation".to_owned())],
        Some("fedcba9876543210".to_owned()),
    )
    .expect("test response is valid");
    validate_vp_token_query_coverage(&session, &passport_response)
        .expect("one complete required-set alternative is sufficient");

    let partial_response = AuthorizationResponse::single(
        QueryId::parse("pid").expect("test query id is valid"),
        vec![PresentationValue::Compact("presentation".to_owned())],
        Some("fedcba9876543210".to_owned()),
    )
    .expect("test response is valid");
    let error = validate_vp_token_query_coverage(&session, &partial_response)
        .expect_err("a partial required-set alternative must fail closed");
    assert_eq!(error.reason(), VerifierErrorReason::VpTokenQueryMismatch);
}

#[test]
fn rejects_multiple_presentations_for_single_query() {
    let response = AuthorizationResponse::single(
        QueryId::parse("pid").expect("test query id is valid"),
        vec![
            PresentationValue::Compact("presentation-one".to_owned()),
            PresentationValue::Compact("presentation-two".to_owned()),
        ],
        Some("fedcba9876543210".to_owned()),
    )
    .expect("test response is valid");

    let err = diagnose_authorization_response_with_options(
        &session(),
        &response,
        10,
        ResponseValidationOptions {
            holder_binding_verifier: Some(&FixtureHolderBindingVerifier),
        },
    )
    .expect_err("multiple:false query accepts one presentation");

    assert_eq!(
        err.reason(),
        VerifierErrorReason::VpTokenCardinalityMismatch
    );
}

#[test]
fn rejects_expired_request_binding_before_response_shape_checks() {
    let mut session = session();
    session.binding.request_time_unix = 1;
    session.binding.expiry_unix = 9;
    let response = AuthorizationResponse::single(
        QueryId::parse("pid").expect("test query id is valid"),
        vec![PresentationValue::Compact("presentation".to_owned())],
        Some("fedcba9876543210".to_owned()),
    )
    .expect("test response is valid");

    let err = diagnose_authorization_response(&session, &response, 10)
        .expect_err("expired session binding is rejected");

    assert_eq!(err.reason(), VerifierErrorReason::BindingExpired);
}

fn zk_response() -> AuthorizationResponse {
    zk_response_for_binding(build_zk_presentation_binding(
        "0123456789abcdef",
        "x509_san_dns:verifier.example",
        None,
    ))
}

fn zk_response_for_binding(
    binding: reallyme_openid4vp_formats::ZkPresentationBinding,
) -> AuthorizationResponse {
    let stages = [
        (ZkPresentationStageKind::Session, "session"),
        (
            ZkPresentationStageKind::CredentialEnvelope,
            "credential_envelope",
        ),
        (ZkPresentationStageKind::CredentialRoot, "credential_root"),
        (ZkPresentationStageKind::Claim, "claim"),
    ]
    .into_iter()
    .enumerate()
    .map(|(index, (stage, stage_name))| ZkPresentationStage {
        stage,
        circuit_ref: ZkPresentationCircuitRef {
            hash_strategy: "sha256".to_owned(),
            family: "credential_subject_claim_v1".to_owned(),
            stage: stage_name.to_owned(),
            version: 1,
        },
        artifact_identity: reallyme_openid4vp_formats::ZkPresentationArtifactIdentity::Manifest(
            [41_u8; 32],
        ),
        proof: vec![u8::try_from(index).expect("four stages fit in u8") + 1],
        public_inputs: vec![7_u8; 32],
    })
    .collect();
    let presentation = ZkPresentation {
        type_: ZK_PRESENTATION_TYPE.to_owned(),
        profile: ZkPresentationProfile::CredentialSubjectClaimV1,
        proof_suite: ZkPresentationProofSuite::BarretenbergUltraHonkKeccakZkNoIpa,
        stages,
        derived_claims: Vec::new(),
        binding,
    };
    AuthorizationResponse::single(
        QueryId::parse("pid").expect("test query id is valid"),
        vec![
            encode_zk_presentation_value(presentation).expect("valid test presentation serializes")
        ],
        Some("fedcba9876543210".to_owned()),
    )
    .expect("test response is valid")
}

fn transaction_bound_session() -> SessionRecord {
    let mut session = session();
    session.binding.transaction_data_bindings = vec![TransactionDataBinding {
        query_id: QueryId::parse("pid").expect("test query id is valid"),
        algorithm: TransactionDataHashAlgorithm::Sha256,
        digest: [3; 32],
    }];
    session
}

fn transaction_bound_zk_session() -> SessionRecord {
    let mut session = transaction_bound_session();
    session.dcql_query.credentials[0].format =
        CredentialFormat::new(CredentialFormat::REALLYME_ZK_V1.to_owned())
            .expect("test ZK format is valid");
    session
}

fn transaction_bound_zk_response() -> AuthorizationResponse {
    zk_response_for_binding(build_zk_presentation_binding(
        "0123456789abcdef",
        "x509_san_dns:verifier.example",
        Some([3; 32]),
    ))
}

#[test]
fn accepts_transaction_binding_extracted_from_verified_holder_proof() {
    let response = AuthorizationResponse::single(
        QueryId::parse("pid").expect("test query id is valid"),
        vec![PresentationValue::Compact("presentation".to_owned())],
        Some("fedcba9876543210".to_owned()),
    )
    .expect("test response is valid");

    diagnose_authorization_response_with_options(
        &transaction_bound_session(),
        &response,
        10,
        ResponseValidationOptions {
            holder_binding_verifier: Some(&FixtureHolderBindingVerifier),
        },
    )
    .expect("the verified holder proof carries the transaction-data binding");
}

#[test]
fn rejects_zk_presentation_without_injected_format_verifier() {
    let err = diagnose_authorization_response(&zk_session(), &zk_response(), 10)
        .expect_err("zk presentation requires an injected format verifier");

    assert_eq!(err.reason(), VerifierErrorReason::UnsupportedFormat);
}

#[test]
fn accepts_zk_presentation_from_injected_format_verifier() {
    diagnose_authorization_response_with_options(
        &zk_session(),
        &zk_response(),
        10,
        ResponseValidationOptions {
            holder_binding_verifier: Some(&FixtureHolderBindingVerifier),
        },
    )
    .expect("a composed verifier can authorize a validated ZK presentation");
}

#[test]
fn accepts_transaction_bound_zk_from_injected_format_verifier() {
    diagnose_authorization_response_with_options(
        &transaction_bound_zk_session(),
        &transaction_bound_zk_response(),
        10,
        ResponseValidationOptions {
            holder_binding_verifier: Some(&FixtureHolderBindingVerifier),
        },
    )
    .expect("verified claims carry the transaction-data binding");
}

#[test]
fn rejects_duplicate_transaction_bindings_for_a_single_digest_zk_presentation() {
    let mut session = transaction_bound_zk_session();
    let duplicate = session.binding.transaction_data_bindings[0].clone();
    session.binding.transaction_data_bindings.push(duplicate);

    let error = diagnose_authorization_response_with_options(
        &session,
        &transaction_bound_zk_response(),
        10,
        ResponseValidationOptions {
            holder_binding_verifier: Some(&FixtureHolderBindingVerifier),
        },
    )
    .expect_err("the envelope cannot bind two rows even if their bytes match");
    assert_eq!(error.reason(), VerifierErrorReason::InvalidBinding);
}

#[test]
fn rejects_zk_binding_mismatch_before_format_verification() {
    let response = zk_response_for_binding(build_zk_presentation_binding(
        "different-nonce",
        "x509_san_dns:verifier.example",
        None,
    ));
    let err = diagnose_authorization_response_with_options(
        &zk_session(),
        &response,
        10,
        ResponseValidationOptions {
            holder_binding_verifier: Some(&FixtureHolderBindingVerifier),
        },
    )
    .expect_err("envelope replay is rejected before the format verifier runs");

    assert_eq!(err.reason(), VerifierErrorReason::InvalidZkPresentation);
}

#[test]
fn rejects_zk_presentation_for_unrelated_credential_format() {
    let error = diagnose_authorization_response_with_options(
        &session(),
        &zk_response(),
        10,
        ResponseValidationOptions {
            holder_binding_verifier: Some(&FixtureHolderBindingVerifier),
        },
    )
    .expect_err("a ZK proof cannot satisfy an SD-JWT credential query");

    assert_eq!(error.reason(), VerifierErrorReason::VpTokenQueryMismatch);
}

#[test]
fn rejects_non_zk_presentation_for_zk_credential_format() {
    let response = AuthorizationResponse::single(
        QueryId::parse("pid").expect("test query id is valid"),
        vec![PresentationValue::Compact("presentation".to_owned())],
        Some("fedcba9876543210".to_owned()),
    )
    .expect("test response is valid");
    let error = diagnose_authorization_response_with_options(
        &zk_session(),
        &response,
        10,
        ResponseValidationOptions {
            holder_binding_verifier: Some(&FixtureHolderBindingVerifier),
        },
    )
    .expect_err("a compact credential cannot satisfy a ZK credential query");

    assert_eq!(error.reason(), VerifierErrorReason::VpTokenQueryMismatch);
}

#[test]
fn zk_dc_api_binding_uses_browser_origin_as_audience() {
    let mut session = zk_session();
    session.binding.response_uri = None;
    session.binding.dc_api_origin = Some("https://verifier.example".to_owned());
    session.response_mode = reallyme_openid4vp_types::ResponseMode::DcApi;
    let response = zk_response_for_binding(build_zk_presentation_binding(
        "0123456789abcdef",
        "origin:https://verifier.example",
        None,
    ));

    diagnose_authorization_response_with_options(
        &session,
        &response,
        10,
        ResponseValidationOptions {
            holder_binding_verifier: Some(&FixtureHolderBindingVerifier),
        },
    )
    .expect("DC API ZK presentation binds the browser origin");

    let wrong_audience = zk_response();
    let error = diagnose_authorization_response_with_options(
        &session,
        &wrong_audience,
        10,
        ResponseValidationOptions {
            holder_binding_verifier: Some(&FixtureHolderBindingVerifier),
        },
    )
    .expect_err("the client ID is not the DC API holder-proof audience");
    assert_eq!(error.reason(), VerifierErrorReason::InvalidZkPresentation);
}

#[path = "response_transaction_data_tests.rs"]
mod transaction_data_tests;
