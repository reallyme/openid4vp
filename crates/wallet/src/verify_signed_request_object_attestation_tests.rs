// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_openid4vp_types::ResponseMode;

use super::{
    key_resolver_with_attestation, signed_request_object_for, test_public_key, verifier,
    verifier_attestation_request, verify_signed_request_object, VerifiedVerifierAttestation,
    WalletErrorReason, WalletInvocationContext,
};
use crate::{verify_request_transport, AuthorizationRequestTransport};

#[test]
fn rejects_verifier_attestation_jws_failure_from_jose_resolver() {
    let jwt = signed_request_object_for(&verifier_attestation_request());
    let verifier = verifier(key_resolver_with_attestation(Err(
        WalletErrorReason::InvalidVerifierAttestation,
    )));

    let err = verify_signed_request_object(
        &verifier,
        &jwt,
        &WalletInvocationContext::ProtocolTransport,
        11,
    )
    .expect_err("attestation JWS validation failure is rejected");

    assert_eq!(err.reason(), WalletErrorReason::InvalidVerifierAttestation);
}

#[test]
fn rejects_verifier_attestation_subject_from_jose_resolver() {
    let jwt = signed_request_object_for(&verifier_attestation_request());
    let attestation =
        VerifiedVerifierAttestation::new("other.example".to_owned(), None, test_public_key(), 100)
            .expect("test attestation evidence is valid");
    let verifier = verifier(key_resolver_with_attestation(Ok(attestation)));

    let err = verify_signed_request_object(
        &verifier,
        &jwt,
        &WalletInvocationContext::ProtocolTransport,
        11,
    )
    .expect_err("attestation subject binding is rejected");

    assert_eq!(err.reason(), WalletErrorReason::InvalidVerifierAttestation);
}

#[test]
fn requires_an_exact_attested_redirect_on_both_signed_request_paths() {
    const ALLOWED_REDIRECT: &str = "https://verifier.example/cb?tenant=a";
    let attestation = VerifiedVerifierAttestation::new(
        "verifier.example".to_owned(),
        Some(vec![
            "https://verifier.example/unused".to_owned(),
            ALLOWED_REDIRECT.to_owned(),
        ]),
        test_public_key(),
        100,
    )
    .expect("test attestation evidence is valid");
    let verifier = verifier(key_resolver_with_attestation(Ok(attestation)));
    let invocation = WalletInvocationContext::ProtocolTransport;
    let mut request = verifier_attestation_request();

    for (redirect, expected_error) in [
        (ALLOWED_REDIRECT, None),
        (
            "https://VERIFIER.example/cb?tenant=a",
            Some(WalletErrorReason::InvalidVerifierAttestation),
        ),
        (
            "https://verifier.example/cb?tenant=ab",
            Some(WalletErrorReason::InvalidVerifierAttestation),
        ),
    ] {
        request.redirect_uri = Some(redirect.to_owned());
        let jwt = signed_request_object_for(&request);
        let direct = verify_signed_request_object(&verifier, &jwt, &invocation, 11);
        let transport = AuthorizationRequestTransport::RequestJwt {
            jwt,
            expected_client_id: request.client_id.as_ref().map(|id| id.to_wire_value()),
            expected_wallet_nonce: None,
        };
        let transported = verify_request_transport(&verifier, transport, &invocation, 11);
        for result in [direct, transported] {
            assert_eq!(result.err().map(crate::WalletError::reason), expected_error);
        }
    }
}

#[test]
fn attestation_redirect_claim_cannot_be_satisfied_by_response_uri() {
    let mut request = verifier_attestation_request();
    request.response_mode = Some(ResponseMode::DirectPost);
    request.response_uri = request.redirect_uri.take();
    let jwt = signed_request_object_for(&request);
    let invocation = WalletInvocationContext::ProtocolTransport;

    let unrestricted = VerifiedVerifierAttestation::new(
        "verifier.example".to_owned(),
        None,
        test_public_key(),
        100,
    )
    .expect("unrestricted test attestation");
    verify_signed_request_object(
        &verifier(key_resolver_with_attestation(Ok(unrestricted))),
        &jwt,
        &invocation,
        11,
    )
    .expect("the same signed direct_post request works without a redirect restriction");

    let restricted = VerifiedVerifierAttestation::new(
        "verifier.example".to_owned(),
        request.response_uri.clone().map(|uri| vec![uri]),
        test_public_key(),
        100,
    )
    .expect("test attestation restricted to the signed response URI");
    let error = verify_signed_request_object(
        &verifier(key_resolver_with_attestation(Ok(restricted))),
        &jwt,
        &invocation,
        11,
    )
    .expect_err("the response_uri cannot substitute for a missing redirect_uri");
    assert_eq!(
        error.reason(),
        WalletErrorReason::InvalidVerifierAttestation
    );
}
