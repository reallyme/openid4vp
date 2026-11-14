// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{
    dc_api_invocation, key_resolver, key_resolver_with_attestation, request,
    signed_request_object_for, verifier, verifier_attestation_request,
    verify_signed_request_object, BoundedX509CertificateChain, ClientIdentifier,
    FixtureKeyResolver, JoseRequestObjectVerification, JoseRequestObjectVerificationResolver,
    JoseSignedRequestObjectVerifier, VerifiedClientIdentifierBinding, VerifiedVerifierAttestation,
    WalletError, WalletErrorReason, WalletInvocationContext, TEST_P256_SECRET, WRONG_P256_SECRET,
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
            let receipt = VerifiedClientIdentifierBinding::new(subject, &trust_key.public_key)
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
                result.expect("matching signer and identity are accepted");
            } else {
                assert_eq!(
                    result.expect_err("mismatched trust is rejected").reason(),
                    WalletErrorReason::InvalidClientIdentifierTrustBinding,
                );
            }
        }
    }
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
