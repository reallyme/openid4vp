// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#![allow(clippy::expect_used)]

use reallyme_codec::base64url::base64url_to_bytes;
use reallyme_openid4vp_dcql::{
    ClaimQuery, ClaimSet, ClaimValue, ClaimsPath, ClaimsPathComponent, CredentialFormat,
    CredentialQuery, DcqlQuery, QueryId,
};
use reallyme_openid4vp_formats::mdoc::{
    MdocCertificatePathValidation, MdocIssuerCertificateResolver, VerifiedMdocClaim,
    VerifiedMdocPresentation, VerifiedMdocStatusReference,
};
use reallyme_openid4vp_formats::sd_jwt::{
    SdJwtFormatError, SdJwtTrustProvider, SdJwtVerificationKeyMaterial,
};
use reallyme_openid4vp_types::{ClientIdentifier, PresentationValue, ResponseMode};
use serde_json::{Map as JsonMap, Value as JsonValue};
use zeroize::Zeroizing;

use super::{
    validate_document_type, validate_mdoc_status, validate_supported_mdoc_query,
    HolderBindingVerificationContext, HolderBindingVerifier, MdocHolderBindingVerifier,
    MdocSessionTranscriptProvider, MdocStatusDecision, MdocStatusVerifier,
    OpenId4VpHolderBindingVerifier, RetainedMdocSessionTranscriptProvider, VerifierError,
    VerifierErrorReason,
};
use crate::{RequestBinding, RetainedMdocSessionTranscript, SessionRecord};

#[path = "mdoc_issuer_profile_tests.rs"]
mod issuer_profile;

struct MissingIssuerKey;

impl MdocIssuerCertificateResolver for MissingIssuerKey {
    fn validate_issuer_certificate_path(
        &self,
        _certificate_path_der: &[Vec<u8>],
        _mso_signing_time_unix: u64,
    ) -> Option<MdocCertificatePathValidation> {
        None
    }
}

struct FixedTranscript;

struct FixedStatusDecision(MdocStatusDecision);

impl MdocStatusVerifier for FixedStatusDecision {
    fn verify_status(
        &self,
        _reference: &VerifiedMdocStatusReference,
        _now_unix: u64,
    ) -> MdocStatusDecision {
        self.0
    }
}

const VALID_STATUS: FixedStatusDecision = FixedStatusDecision(MdocStatusDecision::Valid);

impl MdocSessionTranscriptProvider for FixedTranscript {
    fn session_transcript(
        &self,
        _context: HolderBindingVerificationContext<'_>,
    ) -> Result<Zeroizing<Vec<u8>>, VerifierError> {
        Ok(Zeroizing::new(vec![0x83, 0xf6, 0xf6, 0x80]))
    }

    fn validate_session_binding(
        &self,
        _context: HolderBindingVerificationContext<'_>,
        session_transcript_cbor: &[u8],
    ) -> Result<(), VerifierError> {
        if session_transcript_cbor == [0x83, 0xf6, 0xf6, 0x80] {
            return Ok(());
        }
        Err(VerifierError::new(VerifierErrorReason::InvalidBinding))
    }
}

struct FailingSdJwtTrust;

impl SdJwtTrustProvider for FailingSdJwtTrust {
    fn resolve_verification_keys(
        &self,
        _compact: &str,
        _credential_query: &CredentialQuery,
        _now_unix: u64,
    ) -> Result<SdJwtVerificationKeyMaterial, SdJwtFormatError> {
        Err(SdJwtFormatError::new(
            reallyme_openid4vp_formats::sd_jwt::SdJwtFormatErrorReason::KeyResolutionFailed,
        ))
    }

    fn verify_credential_status(
        &self,
        _issuer_payload: &JsonValue,
        _resolved_payload: &JsonValue,
    ) -> Result<(), SdJwtFormatError> {
        Ok(())
    }
}

#[test]
fn rejects_invalid_mdoc_before_returning_synthetic_binding_claims() {
    let verifier =
        MdocHolderBindingVerifier::new(&MissingIssuerKey, &FixedTranscript, &VALID_STATUS);
    let session = session(CredentialFormat::MSO_MDOC);
    let context = HolderBindingVerificationContext::new(
        &session,
        &session.dcql_query.credentials[0],
        1_700_000_001,
    );

    let error = verifier
        .verify_holder_binding(&PresentationValue::Compact("AA".to_owned()), context)
        .expect_err("malformed DeviceResponse must fail closed");

    assert_eq!(error.reason(), VerifierErrorReason::InvalidBinding);
}

#[test]
fn mdl_age_substitution_requires_explicit_opt_in() {
    let mut age_session = session(CredentialFormat::MSO_MDOC);
    let query = &mut age_session.dcql_query.credentials[0];
    let age_claim: ClaimQuery = serde_json::from_value(serde_json::json!({
        "path": ["org.iso.18013.5.1", "age_over_18"],
        "values": [true]
    }))
    .expect("parse mDL age claim fixture");
    query.claims = Some(vec![age_claim]);
    let verifier =
        MdocHolderBindingVerifier::new(&MissingIssuerKey, &FixedTranscript, &VALID_STATUS);
    assert!(!verifier.uses_mdl_age_substitution(query));
    let verifier = verifier.with_mdl_age_substitution();
    assert!(verifier.uses_mdl_age_substitution(query));
    query.meta.insert(
        "doctype_value".to_owned(),
        JsonValue::String("example.pid".to_owned()),
    );
    assert!(!verifier.uses_mdl_age_substitution(query));
}

#[test]
fn dispatches_from_dcql_format_instead_of_presentation_shape() {
    let verifier = OpenId4VpHolderBindingVerifier::new(
        &FailingSdJwtTrust,
        &MissingIssuerKey,
        &FixedTranscript,
        &VALID_STATUS,
    );
    let session = session(CredentialFormat::MSO_MDOC);
    let context = HolderBindingVerificationContext::new(
        &session,
        &session.dcql_query.credentials[0],
        1_700_000_001,
    );

    let error = verifier
        .verify_holder_binding(&PresentationValue::Compact("AA".to_owned()), context)
        .expect_err("malformed mdoc must use the mdoc verifier");

    assert_eq!(error.reason(), VerifierErrorReason::InvalidBinding);
}

#[test]
fn rejects_json_native_value_for_mdoc() {
    let verifier =
        MdocHolderBindingVerifier::new(&MissingIssuerKey, &FixedTranscript, &VALID_STATUS);
    let session = session(CredentialFormat::MSO_MDOC);
    let context = HolderBindingVerificationContext::new(
        &session,
        &session.dcql_query.credentials[0],
        1_700_000_001,
    );

    let error = verifier
        .verify_holder_binding(&PresentationValue::Json(JsonValue::Null), context)
        .expect_err("mdoc DeviceResponse must use base64url compact transport");

    assert_eq!(error.reason(), VerifierErrorReason::UnsupportedFormat);
}

#[test]
fn retained_transcript_provider_rebuilds_the_exact_redirect_handover() {
    for mode in [ResponseMode::DirectPost, ResponseMode::DirectPostJwt] {
        let (session, expected) = transcript_vector_session(mode);
        assert_transcript_vector(&session, &expected);

        let mut changed_nonce = session.clone();
        changed_nonce.binding.nonce.push('1');
        assert_transcript_rejected(&changed_nonce, &expected);

        let mut changed_client = session.clone();
        changed_client.binding.client_id =
            ClientIdentifier::parse("example.com").expect("unprefixed test identifier parses");
        assert_transcript_rejected(&changed_client, &expected);

        let mut changed_uri = session.clone();
        changed_uri.binding.response_uri =
            Some("https://example.com/response?changed=1".to_owned());
        assert_transcript_rejected(&changed_uri, &expected);

        let mut missing_uri = session.clone();
        missing_uri.binding.redirect_uri = missing_uri.binding.response_uri.take();
        assert_transcript_rejected(&missing_uri, &expected);
    }
}

#[test]
fn retained_transcript_provider_rebuilds_the_exact_dc_api_handover() {
    for mode in [ResponseMode::DcApi, ResponseMode::DcApiJwt] {
        let (session, expected) = transcript_vector_session(mode);
        assert_transcript_vector(&session, &expected);

        let mut changed_nonce = session.clone();
        changed_nonce.binding.nonce.push('1');
        assert_transcript_rejected(&changed_nonce, &expected);

        let mut changed_origin = session.clone();
        changed_origin.binding.dc_api_origin = Some("https://example.com:8443".to_owned());
        assert_transcript_rejected(&changed_origin, &expected);

        let mut missing_origin = session.clone();
        missing_origin.binding.dc_api_origin = None;
        missing_origin.binding.response_uri = Some("https://example.com".to_owned());
        assert_transcript_rejected(&missing_origin, &expected);
    }
}

#[test]
fn transcript_binding_rejects_wrong_key_mode_and_persisted_bytes() {
    for (mode, other_mode) in [
        (ResponseMode::DirectPost, ResponseMode::DirectPostJwt),
        (ResponseMode::DirectPostJwt, ResponseMode::DirectPost),
        (ResponseMode::DcApi, ResponseMode::DcApiJwt),
        (ResponseMode::DcApiJwt, ResponseMode::DcApi),
    ] {
        let (session, expected) = transcript_vector_session(mode);
        let mut wrong_mode = session.clone();
        wrong_mode.response_mode = other_mode;
        assert_transcript_rejected(&wrong_mode, &expected);

        let retained = session
            .mdoc_session_transcript
            .as_ref()
            .expect("test bytes are retained");
        let mut changed_bytes = expected.clone();
        *changed_bytes
            .last_mut()
            .expect("fixture contains a handover digest") ^= 1;
        assert_transcript_rejected(&session, &changed_bytes);
        let mut extended_bytes = expected.clone();
        extended_bytes.push(0xf6);
        assert_transcript_rejected(&session, &extended_bytes);

        let mut wrong_retained = session.clone();
        wrong_retained.mdoc_session_transcript = Some(
            RetainedMdocSessionTranscript::new_with_response_key_thumbprint(
                changed_bytes,
                retained.response_key_thumbprint_sha256().copied(),
            )
            .expect("changed fixture is bounded"),
        );
        assert_transcript_rejected(&wrong_retained, &expected);

        if let Some(mut thumbprint) = retained.response_key_thumbprint_sha256().copied() {
            *thumbprint.last_mut().expect("thumbprint has a final byte") ^= 1;
            let mut wrong_key = session.clone();
            wrong_key.mdoc_session_transcript = Some(
                RetainedMdocSessionTranscript::new_with_response_key_thumbprint(
                    expected.clone(),
                    Some(thumbprint),
                )
                .expect("fixture is bounded"),
            );
            assert_transcript_rejected(&wrong_key, &expected);
        }

        let mut missing_transcript = session;
        missing_transcript.mdoc_session_transcript = None;
        assert_transcript_rejected(&missing_transcript, &expected);
        let error = RetainedMdocSessionTranscriptProvider
            .session_transcript(transcript_test_context(&missing_transcript))
            .expect_err("missing retained transcript cannot be returned");
        assert_eq!(error.reason(), VerifierErrorReason::InvalidBinding);
    }
}

fn assert_transcript_vector(session: &SessionRecord, expected: &[u8]) {
    let context = transcript_test_context(session);
    let transcript = RetainedMdocSessionTranscriptProvider
        .session_transcript(context)
        .expect("committed bytes can be read");
    assert_eq!(transcript.as_slice(), expected);
    RetainedMdocSessionTranscriptProvider
        .validate_session_binding(context, expected)
        .expect("production reconstruction matches the independent CBOR vector");
}

fn assert_transcript_rejected(session: &SessionRecord, transcript: &[u8]) {
    let error = RetainedMdocSessionTranscriptProvider
        .validate_session_binding(transcript_test_context(session), transcript)
        .expect_err("a changed binding or transcript must be rejected");
    assert_eq!(error.reason(), VerifierErrorReason::InvalidBinding);
}

fn transcript_test_context(session: &SessionRecord) -> HolderBindingVerificationContext<'_> {
    HolderBindingVerificationContext::new(
        session,
        &session.dcql_query.credentials[0],
        1_700_000_001,
    )
}

fn transcript_vector_session(mode: ResponseMode) -> (SessionRecord, Vec<u8>) {
    // The JWT vectors are the published OpenID4VP 1.0 Appendix B.2.6.1 and
    // B.2.6.2 transcripts. The plaintext variants use the same inputs with
    // the key slot set to CBOR null, encoded and hashed independently.
    let encoded = [
        (
            ResponseMode::DirectPost,
            "g_b2gnFPcGVuSUQ0VlBIYW5kb3ZlclggxnK1Si-s-zKEllxb6DiozR-W99427eNHCx1d4sV9dxk",
        ),
        (
            ResponseMode::DirectPostJwt,
            "g_b2gnFPcGVuSUQ0VlBIYW5kb3ZlclggBIvAU8AEQq-bju1JTO_dnZUkDSVLBGsRtoATciqtOKw",
        ),
        (
            ResponseMode::DcApi,
            "g_b2gnZPcGVuSUQ0VlBEQ0FQSUhhbmRvdmVyWCA1Y7Yp4ovwpzbGum-qy2CpzTB05RQWoEVlAx2GkGOMQw",
        ),
        (
            ResponseMode::DcApiJwt,
            "g_b2gnZPcGVuSUQ0VlBEQ0FQSUhhbmRvdmVyWCD77ONm9CEvl2LHTP2_g7jGnjcdXWjOoJy0xIym2qt2Gg",
        ),
    ]
    .into_iter()
    .find_map(|(fixture_mode, encoded)| (fixture_mode == mode).then_some(encoded))
    .expect("supported transcript fixture mode");
    let expected = base64url_to_bytes(encoded).expect("transcript fixture decodes");
    let thumbprint =
        matches!(mode, ResponseMode::DirectPostJwt | ResponseMode::DcApiJwt).then(|| {
            base64url_to_bytes("QoPsknrg8gjaqi0CaoFPKyLcpSz4X_qPP4Ymxr1mkEc")
                .expect("thumbprint fixture decodes")
                .try_into()
                .expect("thumbprint fixture has SHA-256 length")
        });
    let mut session = session(CredentialFormat::MSO_MDOC);
    session.response_mode = mode;
    session.binding.client_id = ClientIdentifier::parse("x509_san_dns:example.com")
        .expect("published client identifier parses");
    session.binding.nonce = "exc7gBkxjx1rdc9udRrveKvSsJIq80avlXeLHhGwqtA".to_owned();
    if matches!(mode, ResponseMode::DirectPost | ResponseMode::DirectPostJwt) {
        session.binding.response_uri = Some("https://example.com/response".to_owned());
    } else {
        session.binding.response_uri = None;
        session.binding.dc_api_origin = Some("https://example.com".to_owned());
    }
    session.mdoc_session_transcript = Some(
        RetainedMdocSessionTranscript::new_with_response_key_thumbprint(
            expected.clone(),
            thumbprint,
        )
        .expect("published transcript is bounded"),
    );
    (session, expected)
}

#[test]
fn accepts_only_the_exact_dcql_document_type() {
    let session = session(CredentialFormat::MSO_MDOC);
    let context = HolderBindingVerificationContext::new(
        &session,
        &session.dcql_query.credentials[0],
        1_700_000_001,
    );

    validate_document_type(context, &["org.iso.18013.5.1.mDL".to_owned()])
        .expect("exact requested document type is accepted");
    for document_types in [
        Vec::new(),
        vec!["org.example.other".to_owned()],
        vec![
            "org.iso.18013.5.1.mDL".to_owned(),
            "org.iso.18013.5.1.mDL".to_owned(),
        ],
    ] {
        let error = validate_document_type(context, &document_types)
            .expect_err("missing, mismatched, or repeated document types fail closed");
        assert_eq!(error.reason(), VerifierErrorReason::VpTokenQueryMismatch);
    }
}

#[test]
fn matches_mdoc_claim_paths_only_against_authenticated_disclosures() {
    let mut claims_session = session(CredentialFormat::MSO_MDOC);
    let claim_id = QueryId::parse("surname").expect("test claim id parses");
    claims_session.dcql_query.credentials[0].claims = Some(vec![ClaimQuery {
        id: Some(claim_id.clone()),
        path: ClaimsPath(vec![
            ClaimsPathComponent::Name("org.iso.18013.5.1".to_owned()),
            ClaimsPathComponent::Name("family_name".to_owned()),
        ]),
        values: None,
        intent_to_retain: Some(false),
    }]);
    let claims_context = HolderBindingVerificationContext::new(
        &claims_session,
        &claims_session.dcql_query.credentials[0],
        1_700_000_001,
    );
    let verified = VerifiedMdocPresentation {
        document_count: 1,
        document_types: vec!["org.iso.18013.5.1.mDL".to_owned()],
        disclosed_claims: vec![VerifiedMdocClaim {
            document_index: 0,
            namespace: "org.iso.18013.5.1".to_owned(),
            element_identifier: "family_name".to_owned(),
        }],
        status_references: Vec::new(),
        has_unsupported_status_extension: false,
    };
    validate_supported_mdoc_query(claims_context, &verified)
        .expect("issuer-authenticated disclosure satisfies the requested claim");

    let claim = &verified.disclosed_claims[0];
    let mut other_document = verified.clone();
    other_document.disclosed_claims[0].document_index = 1;
    let mut split_path = verified.clone();
    split_path.disclosed_claims = vec![
        VerifiedMdocClaim {
            element_identifier: "given_name".to_owned(),
            ..claim.clone()
        },
        VerifiedMdocClaim {
            namespace: "org.iso.18013.5.1.other".to_owned(),
            ..claim.clone()
        },
    ];
    for evidence in [&other_document, &split_path] {
        let error = validate_supported_mdoc_query(claims_context, evidence)
            .expect_err("one disclosure on document zero must supply the complete path");
        assert_eq!(error.reason(), VerifierErrorReason::VpTokenQueryMismatch);
    }

    let requested = &mut claims_session.dcql_query.credentials[0];
    requested.claim_sets = Some(vec![ClaimSet(vec![claim_id])]);
    let alternatives_context = HolderBindingVerificationContext::new(
        &claims_session,
        &claims_session.dcql_query.credentials[0],
        1_700_000_001,
    );
    let error = validate_supported_mdoc_query(alternatives_context, &verified)
        .expect_err("an available claim cannot satisfy unsupported alternatives");
    assert_eq!(error.reason(), VerifierErrorReason::VpTokenQueryMismatch);

    let requested = &mut claims_session.dcql_query.credentials[0];
    requested.claim_sets = None;
    requested.claims.as_mut().expect("test claims exist")[0].values =
        Some(vec![ClaimValue::String("Example".to_owned())]);
    let constrained_context = HolderBindingVerificationContext::new(
        &claims_session,
        &claims_session.dcql_query.credentials[0],
        1_700_000_001,
    );
    let error = validate_supported_mdoc_query(constrained_context, &verified)
        .expect_err("claim presence cannot satisfy unsupported value constraints");
    assert_eq!(error.reason(), VerifierErrorReason::VpTokenQueryMismatch);

    claims_session.dcql_query.credentials[0].claims = Some(vec![ClaimQuery {
        id: None,
        path: ClaimsPath(vec![
            ClaimsPathComponent::Name("org.iso.18013.5.1".to_owned()),
            ClaimsPathComponent::Name("given_name".to_owned()),
        ]),
        values: None,
        intent_to_retain: None,
    }]);
    let missing_context = HolderBindingVerificationContext::new(
        &claims_session,
        &claims_session.dcql_query.credentials[0],
        1_700_000_001,
    );
    let claims_error = validate_supported_mdoc_query(missing_context, &verified)
        .expect_err("a missing authenticated disclosure must fail closed");
    assert_eq!(
        claims_error.reason(),
        VerifierErrorReason::VpTokenQueryMismatch
    );

    let mut authority_session = session(CredentialFormat::MSO_MDOC);
    authority_session.dcql_query.credentials[0].trusted_authorities = Some(vec![]);
    let authority_context = HolderBindingVerificationContext::new(
        &authority_session,
        &authority_session.dcql_query.credentials[0],
        1_700_000_001,
    );
    let authority_error = validate_supported_mdoc_query(authority_context, &verified)
        .expect_err("mdoc authority constraints must fail closed");
    assert_eq!(
        authority_error.reason(),
        VerifierErrorReason::VpTokenQueryMismatch
    );
}

#[test]
fn enforces_every_authenticated_mdoc_status_reference() {
    let reference = VerifiedMdocStatusReference::StatusList {
        index: 7,
        uri: "https://issuer.example/status".to_owned(),
        certificate_der: None,
    };
    let presentation = VerifiedMdocPresentation {
        document_count: 1,
        document_types: vec!["org.iso.18013.5.1.mDL".to_owned()],
        disclosed_claims: Vec::new(),
        status_references: vec![reference],
        has_unsupported_status_extension: false,
    };

    validate_mdoc_status(&presentation, &VALID_STATUS, 10)
        .expect("fresh active status is accepted");
    for (decision, reason) in [
        (
            MdocStatusDecision::Revoked,
            VerifierErrorReason::CredentialRevoked,
        ),
        (
            MdocStatusDecision::Invalid,
            VerifierErrorReason::InvalidCredentialStatus,
        ),
        (
            MdocStatusDecision::Unavailable,
            VerifierErrorReason::CredentialStatusUnavailable,
        ),
        (
            MdocStatusDecision::Stale,
            VerifierErrorReason::InvalidCredentialStatus,
        ),
    ] {
        let error = validate_mdoc_status(&presentation, &FixedStatusDecision(decision), 10)
            .expect_err("non-valid status decision fails closed");
        assert_eq!(error.reason(), reason);
    }

    let unsupported = VerifiedMdocPresentation {
        document_count: 1,
        document_types: vec!["org.iso.18013.5.1.mDL".to_owned()],
        disclosed_claims: Vec::new(),
        status_references: Vec::new(),
        has_unsupported_status_extension: true,
    };
    let error = validate_mdoc_status(&unsupported, &VALID_STATUS, 10)
        .expect_err("unsupported authenticated status extensions fail closed");
    assert_eq!(error.reason(), VerifierErrorReason::InvalidCredentialStatus);
}

#[test]
fn accepts_mdoc_without_optional_status_reference() {
    let presentation = VerifiedMdocPresentation {
        document_count: 1,
        document_types: vec!["org.iso.18013.5.1.mDL".to_owned()],
        disclosed_claims: Vec::new(),
        status_references: Vec::new(),
        has_unsupported_status_extension: false,
    };

    validate_mdoc_status(&presentation, &VALID_STATUS, 10)
        .expect("the absence of an optional status reference is valid");
}

fn session(format: &str) -> SessionRecord {
    let mut meta = JsonMap::new();
    meta.insert(
        "doctype_value".to_owned(),
        JsonValue::String("org.iso.18013.5.1.mDL".to_owned()),
    );
    SessionRecord {
        binding: RequestBinding {
            client_id: ClientIdentifier::parse("x509_san_dns:verifier.example")
                .expect("test client id parses"),
            nonce: "0123456789abcdef".to_owned(),
            response_uri: Some("https://verifier.example/response".to_owned()),
            redirect_uri: None,
            dc_api_origin: None,
            expiry_unix: 1_800_000_000,
            request_time_unix: 1_700_000_000,
            transaction_data_bindings: Vec::new(),
        },
        state: Some("fedcba9876543210".to_owned()),
        dcql_query: DcqlQuery {
            credentials: vec![CredentialQuery {
                id: QueryId::parse("pid").expect("test query id parses"),
                format: CredentialFormat::new(format.to_owned()).expect("test format parses"),
                multiple: false,
                meta,
                trusted_authorities: None,
                require_cryptographic_holder_binding: true,
                claims: None,
                claim_sets: None,
            }],
            credential_sets: None,
        },
        response_mode: reallyme_openid4vp_types::ResponseMode::DirectPost,
        mdoc_session_transcript: None,
        post_response_redirect_uri: None,
        follow_back_requirement: None,
    }
}
