// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_openid4vp_types::AuthorizationRequestObject;
use zeroize::Zeroizing;

use crate::{
    verify_signed_request_object, JoseSignedRequestObjectVerifier, WalletAuthorizationRequest,
    WalletErrorReason,
};

use super::super::{request_object_header_validation, request_object_temporal_policy};
use super::{
    dc_api_invocation, key_resolver, request, signed_request_object_for, verifier, TEST_P256_SECRET,
};

impl<R> JoseSignedRequestObjectVerifier<R> {
    fn with_policy(
        resolver: R,
        expected_audience: String,
        temporal_policy: reallyme_jose::jwt::JwtTemporalValidationPolicy,
        header_validation: reallyme_jose::jwt::JwtHeaderValidationOptions<'static>,
    ) -> Self {
        Self {
            resolver,
            expected_audience: Zeroizing::new(expected_audience),
            temporal_policy,
            header_validation,
        }
    }
}

#[test]
fn verifies_request_object_without_optional_temporal_claims() {
    let mut request =
        serde_json::to_value(request(20, 10)).expect("test Request Object serializes as JSON");
    let request = request
        .as_object_mut()
        .expect("test Request Object serializes as an object");
    request.remove("exp");
    request.remove("iat");
    let resolver = key_resolver(&TEST_P256_SECRET);
    let jwt = reallyme_jose::jwt::encode_signed_jwt_with_header_options(
        request,
        &resolver.jwk,
        &TEST_P256_SECRET,
        &reallyme_jose::jwt::JwtHeaderEncodeOptions::new(Some("oauth-authz-req+jwt".to_owned())),
    )
    .expect("test Request Object signs");
    let claims_policy = reallyme_jose::jwt::JwtClaimsValidationPolicy::new(
        request_object_temporal_policy(),
        "wallet",
        None,
        None,
    );
    let _: AuthorizationRequestObject =
        reallyme_jose::jwt::decode_verify_jwt_with_claims_validation_and_header_validation(
            &jwt,
            &resolver.jwk,
            &resolver.public_key,
            11,
            claims_policy,
            &request_object_header_validation(),
        )
        .expect("JOSE accepts absent optional temporal claims");
    let verifier = verifier(key_resolver(&TEST_P256_SECRET));

    let verified = verify_signed_request_object(&verifier, &jwt, &dc_api_invocation(), 11)
        .expect("optional temporal claims may be absent");

    assert_eq!(verified.request().nonce, "0123456789abcdef");
}

#[test]
fn rejects_expired_request_object_when_expiration_is_present() {
    let jwt = signed_request_object_for(&request(100, 10));
    let verifier = verifier(key_resolver(&TEST_P256_SECRET));

    let err = verify_signed_request_object(&verifier, &jwt, &dc_api_invocation(), 200)
        .expect_err("present expiration must remain enforced");

    assert_eq!(err.reason(), WalletErrorReason::RequestObjectExpired);
}

#[test]
fn rejects_request_object_with_future_issued_at_when_present() {
    let jwt = signed_request_object_for(&request(2_000, 1_000));
    let verifier = verifier(key_resolver(&TEST_P256_SECRET));

    let err = verify_signed_request_object(&verifier, &jwt, &dc_api_invocation(), 10)
        .expect_err("present issued-at must remain bounded");

    assert_eq!(err.reason(), WalletErrorReason::RequestObjectIssuedInFuture);
}

#[test]
fn applies_one_custom_future_iat_policy_across_both_validation_layers() {
    let temporal_policy =
        reallyme_jose::jwt::JwtTemporalValidationPolicy::new(false, false, false, 60, 5);
    let accepted_request = request(100, 15);
    let accepted_jwt = signed_request_object_for(&accepted_request);
    let accepted_verifier = JoseSignedRequestObjectVerifier::with_policy(
        key_resolver(&TEST_P256_SECRET),
        "wallet".to_owned(),
        temporal_policy,
        request_object_header_validation(),
    );

    verify_signed_request_object(&accepted_verifier, &accepted_jwt, &dc_api_invocation(), 10)
        .expect("iat at the custom future-skew boundary is accepted by both layers");

    let rejected_request = request(100, 16);
    let rejected_jwt = signed_request_object_for(&rejected_request);
    let rejected_verifier = JoseSignedRequestObjectVerifier::with_policy(
        key_resolver(&TEST_P256_SECRET),
        "wallet".to_owned(),
        temporal_policy,
        request_object_header_validation(),
    );
    let error =
        verify_signed_request_object(&rejected_verifier, &rejected_jwt, &dc_api_invocation(), 10)
            .expect_err("iat beyond the custom future-skew boundary is rejected");

    assert_eq!(
        error.reason(),
        WalletErrorReason::RequestObjectIssuedInFuture
    );
}
