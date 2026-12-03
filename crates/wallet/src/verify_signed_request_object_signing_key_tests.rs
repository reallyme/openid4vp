// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_openid4vp_types::{ClientIdentifierPrefix, PresentationValue, ResponseMode};
use sha2::{Digest, Sha256};

use super::{
    dc_api_invocation, key_resolver, key_resolver_with_attestation, request,
    signed_request_object_for, verifier, verifier_attestation_request,
    verify_signed_request_object, BoundedX509CertificateChain, ClientIdentifier,
    FixtureKeyResolver, JoseRequestObjectVerification, JoseRequestObjectVerificationResolver,
    JoseSignedRequestObjectVerifier, VerifiedClientIdentifierBinding, VerifiedVerifierAttestation,
    WalletError, WalletErrorReason, WalletInvocationContext, TEST_P256_SECRET, WRONG_P256_SECRET,
};
use crate::{
    build_authorization_response, TransactionDataPresentationVerificationContext,
    TransactionDataPresentationVerifier, WalletAuthorizationRequest, WalletSelectedPresentation,
    WalletSelectedPresentationSet,
};

struct TrustReceiptResolver<'a> {
    signer: &'a FixtureKeyResolver,
    receipt: &'a VerifiedClientIdentifierBinding,
}

impl JoseRequestObjectVerificationResolver for TrustReceiptResolver<'_> {
    fn resolve_request_object_verification(
        &self,
        _jwt: &str,
        _claimed_client_identifier: Option<&ClientIdentifier>,
        _x509_chain: Option<&BoundedX509CertificateChain>,
        _now_unix: u64,
    ) -> Result<JoseRequestObjectVerification, WalletError> {
        Ok(JoseRequestObjectVerification::new(
            self.signer.jwk.clone(),
            self.signer.public_key.clone(),
        )
        .with_client_identifier_binding(self.receipt.clone()))
    }
}

#[test]
fn binds_client_identifier_trust_to_the_key_that_verified_the_request() {
    let signing_key = key_resolver(&TEST_P256_SECRET);
    let other_key = key_resolver(&WRONG_P256_SECRET);
    let signing_key_sha256: [u8; 32] = Sha256::digest(&signing_key.public_key).into();
    for (wire_id, different_subject) in [
        (
            "decentralized_identifier:did:example:verifier",
            "decentralized_identifier:did:example:other",
        ),
        (
            "openid_federation:https://verifier.example",
            "openid_federation:https://other.example",
        ),
    ] {
        let mut signed_request = request(20, 10);
        signed_request.client_id = Some(ClientIdentifier::parse(wire_id).expect("test client id"));
        let jwt = signed_request_object_for(&signed_request);
        // Keep the valid signature and the resolver's verification key fixed.
        // Vary only the subject and key authorized by its trust receipt.
        for (trusted_id, trust_key, should_accept) in [
            (wire_id, &signing_key, true),
            (wire_id, &other_key, false),
            (different_subject, &signing_key, false),
        ] {
            let subject = ClientIdentifier::parse(trusted_id).expect("test trusted client id");
            let receipt =
                VerifiedClientIdentifierBinding::new(subject.clone(), &trust_key.public_key)
                    .expect("test client trust receipt");
            let verifier = JoseSignedRequestObjectVerifier::new(
                TrustReceiptResolver {
                    signer: &signing_key,
                    receipt: &receipt,
                },
                "wallet".to_owned(),
            );
            let result = verify_signed_request_object(&verifier, &jwt, &dc_api_invocation(), 11);
            if should_accept {
                let verified = result.expect("matching signer and identity are accepted");
                if subject.prefix() == ClientIdentifierPrefix::DecentralizedIdentifier {
                    let signer = verified.did_request_signer().expect("DID signer retained");
                    assert_eq!(signer.client_id(), &subject);
                    assert_eq!(signer.verification_key_sha256(), &signing_key_sha256);
                } else {
                    assert!(verified.did_request_signer().is_none());
                }
                assert!(verified.x509_request_signer().is_none());
            } else {
                assert_eq!(
                    result.expect_err("mismatched trust is rejected").reason(),
                    WalletErrorReason::InvalidClientIdentifierTrustBinding,
                );
            }
        }
    }
}

struct RejectTransactionData;

impl TransactionDataPresentationVerifier for RejectTransactionData {
    fn verify_transaction_data_presentation(
        &self,
        _context: TransactionDataPresentationVerificationContext<'_>,
    ) -> Result<(), WalletError> {
        Err(WalletError::new(
            WalletErrorReason::InvalidTransactionDataResponse,
        ))
    }
}

#[test]
fn builds_direct_post_response_for_a_verified_did_request() {
    let mut signed_request = request(20, 10);
    signed_request.response_mode = Some(ResponseMode::DirectPost);
    signed_request.response_uri = Some("https://verifier.example/response".to_owned());
    signed_request.expected_origins = None;
    signed_request.state = Some("fedcba9876543210".to_owned());
    let jwt = signed_request_object_for(&signed_request);
    let verifier = verifier(key_resolver(&TEST_P256_SECRET));

    let verified = verify_signed_request_object(
        &verifier,
        &jwt,
        &WalletInvocationContext::ProtocolTransport,
        11,
    )
    .expect("a signed DID request verifies on protocol transport");
    assert_eq!(
        verified.request().response_mode,
        Some(ResponseMode::DirectPost)
    );
    assert_eq!(verified.request().response_uri, signed_request.response_uri);
    assert!(verified.did_request_signer().is_some());

    let query_id = reallyme_openid4vp_dcql::QueryId::parse("pid").expect("test query id");
    let presentation = PresentationValue::Compact("selected-presentation".to_owned());
    let response = build_authorization_response(
        &verified,
        WalletSelectedPresentationSet::new(vec![WalletSelectedPresentation::new(
            query_id.clone(),
            presentation.clone(),
        )]),
        &RejectTransactionData,
    )
    .expect("the verified direct-post request produces a plain authorization response");

    assert_eq!(response.state, signed_request.state);
    assert_eq!(
        response.vp_token.get(&query_id).map(Vec::as_slice),
        Some(core::slice::from_ref(&presentation))
    );
}

#[test]
fn rejects_attestation_for_a_different_key_after_signature_verification() {
    let jwt = signed_request_object_for(&verifier_attestation_request());
    let other_key = key_resolver(&WRONG_P256_SECRET);
    let attestation = VerifiedVerifierAttestation::new(
        "verifier.example".to_owned(),
        None,
        other_key.public_key,
        100,
    )
    .expect("test attestation");
    let verifier = verifier(key_resolver_with_attestation(Ok(attestation)));

    let error = verify_signed_request_object(
        &verifier,
        &jwt,
        &WalletInvocationContext::ProtocolTransport,
        11,
    )
    .expect_err("the confirmation key must match the key used for the valid JWS");
    assert_eq!(
        error.reason(),
        WalletErrorReason::InvalidVerifierAttestation
    );
}
