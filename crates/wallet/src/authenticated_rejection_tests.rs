// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{
    dc_api_invocation, key_resolver, signed_request_object_with_x5c_header, verifier,
    x509_hash_request, TEST_P256_SECRET, WRONG_P256_SECRET,
};
use crate::{RejectionBinding, RequestErrorCode, RequestObjectSignatureVerifier};
use reallyme_openid4vp_types::{AuthorizationRequestObject, ResponseMode};

const RESPONSE: &str = "https://rp.example/response";
const STATE: &str = "0123456789abcdef";

fn direct_request() -> AuthorizationRequestObject {
    let mut request = x509_hash_request();
    request.response_mode = Some(ResponseMode::DirectPostJwt);
    request.response_uri = Some(RESPONSE.to_owned());
    request.expected_origins = None;
    request.state = Some(STATE.to_owned());
    // The conflicting redirect must trigger an error, never become its target.
    request.redirect_uri = Some("https://other.example/redirect".to_owned());
    request
}

#[test]
fn rejection_requires_signed_destination_and_exact_launch_binding() {
    let request = direct_request();
    let client = request
        .client_id
        .as_ref()
        .expect("fixture client")
        .to_wire_value();
    let jwt = signed_request_object_with_x5c_header(&request);
    let mut resolver = key_resolver(&TEST_P256_SECRET);
    resolver.x509_dns_sans = Some(Vec::new());
    let verifier = verifier(resolver);
    let rejection = verifier
        .authenticate_rejection(&jwt, RejectionBinding::Direct(&client), 11)
        .expect("authenticated request error");
    assert!(rejection.code() == RequestErrorCode::InvalidRequest);
    assert_eq!(rejection.direct_target(), Some((RESPONSE, Some(STATE))));
    assert!(verifier
        .authenticate_rejection(&jwt, RejectionBinding::Direct("other"), 11)
        .is_none());
    assert!(verifier
        .authenticate_rejection(&jwt, RejectionBinding::Direct(&client), 1000)
        .is_none());
    assert!(verifier
        .authenticate_rejection(
            &jwt,
            RejectionBinding::Browser(&dc_api_invocation(), None),
            11
        )
        .is_none());
}

#[test]
fn unauthenticated_or_untrusted_requests_have_no_error_route() {
    let request = direct_request();
    let client = request
        .client_id
        .as_ref()
        .expect("fixture client")
        .to_wire_value();
    let jwt = signed_request_object_with_x5c_header(&request);
    let mut wrong = key_resolver(&WRONG_P256_SECRET);
    wrong.x509_dns_sans = Some(Vec::new());
    for resolver in [wrong, key_resolver(&TEST_P256_SECRET)] {
        assert!(verifier(resolver)
            .authenticate_rejection(&jwt, RejectionBinding::Direct(&client), 11)
            .is_none());
    }
}

#[test]
fn no_error_route_for_uncorrelated_or_unsafe_direct_post() {
    let mut resolver = key_resolver(&TEST_P256_SECRET);
    resolver.x509_dns_sans = Some(Vec::new());
    let verifier = verifier(resolver);
    let client = direct_request()
        .client_id
        .as_ref()
        .expect("fixture client")
        .to_wire_value();
    let mut requests = std::array::from_fn::<_, 5, _>(|_| direct_request());
    requests[0].wallet_nonce = Some(STATE.to_owned());
    requests[1].response_uri = Some("http://rp.example/response".to_owned());
    requests[2].response_uri = None;
    requests[3].response_mode = Some(ResponseMode::DirectPost);
    requests[4].redirect_uri = None;
    for request in requests {
        let jwt = signed_request_object_with_x5c_header(&request);
        assert!(verifier
            .authenticate_rejection(&jwt, RejectionBinding::Direct(&client), 11)
            .is_none());
    }
}
