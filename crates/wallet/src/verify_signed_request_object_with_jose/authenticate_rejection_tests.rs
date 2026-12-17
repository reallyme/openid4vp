// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#![allow(clippy::expect_used)]

use super::{
    ClientIdentifier, ErrorClaims, RejectionBinding, RequestErrorCode, ResponseMode, ResponseType,
    WalletInvocationContext,
};
use crate::VerifiedPlatformOrigin;

const CLIENT: &str = "x509_hash:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
const ENDPOINT: &str = "https://rp.example/response";

fn direct() -> ErrorClaims {
    ErrorClaims {
        client_id: ClientIdentifier::parse(CLIENT).ok(),
        response_type: ResponseType::VpToken,
        response_mode: ResponseMode::DirectPostJwt,
        response_uri: Some(ENDPOINT.to_owned()),
        redirect_uri: None,
        expected_origins: None,
        wallet_nonce: None,
        nonce: None,
        state: Some("correlation".to_owned()),
        transaction_data: None,
    }
}

#[test]
fn missing_nonce_routes_only_to_bound_https_destination() {
    let client = ClientIdentifier::parse(CLIENT).expect("valid test fixture");
    let rejection = direct()
        .route(RejectionBinding::Direct(CLIENT), &client)
        .expect("valid test fixture");
    assert!(rejection.code() == RequestErrorCode::InvalidRequest);
    assert_eq!(
        rejection.direct_target(),
        Some((ENDPOINT, Some("correlation")))
    );
    assert!(direct()
        .route(RejectionBinding::Direct("other"), &client)
        .is_none());
    for uri in [None, Some("http://rp.example"), Some("file:///invalid")] {
        let mut claims = direct();
        claims.response_uri = uri.map(str::to_owned);
        assert!(claims
            .route(RejectionBinding::Direct(CLIENT), &client)
            .is_none());
    }
}

#[test]
fn refuses_uncorrelated_requests_and_valid_challenges() {
    let client = ClientIdentifier::parse(CLIENT).expect("valid test fixture");
    for field in ["nonce", "wallet_nonce", "state"] {
        let mut claims = direct();
        match field {
            "nonce" => claims.nonce = Some("challenge".to_owned()),
            "wallet_nonce" => claims.wallet_nonce = Some("challenge".to_owned()),
            _ => claims.state = Some("\n".to_owned()),
        }
        assert!(claims
            .route(RejectionBinding::Direct(CLIENT), &client)
            .is_none());
    }
    let mut claims = direct();
    claims.nonce = Some("challenge".to_owned());
    claims.redirect_uri = Some("https://other.example".to_owned());
    let error = claims
        .route(RejectionBinding::Direct(CLIENT), &client)
        .expect("valid test fixture");
    assert_eq!(
        error.direct_target().expect("valid test fixture").0,
        ENDPOINT
    );
}

#[test]
fn browser_rejection_requires_bound_origin_and_has_no_callback() {
    let client = ClientIdentifier::parse(CLIENT).expect("valid test fixture");
    let context = WalletInvocationContext::DigitalCredentialsApi(
        VerifiedPlatformOrigin::from_browser_security_context("https://rp.example".to_owned())
            .expect("valid test fixture"),
    );
    let binding = || RejectionBinding::Browser(&context, None);
    assert!(direct().route(binding(), &client).is_none());
    for origin in ["https://rp.example", "https://other.example"] {
        let mut claims = direct();
        claims.response_mode = ResponseMode::DcApiJwt;
        claims.response_uri = None;
        claims.expected_origins = Some(vec![origin.to_owned()]);
        claims.nonce = Some("challenge".to_owned());
        claims.transaction_data = Some(vec!["unsupported".to_owned()]);
        let result = claims.route(binding(), &client);
        if origin == "https://rp.example" {
            let rejection = result.expect("valid test fixture");
            assert!(rejection.code() == RequestErrorCode::InvalidTransactionData);
            assert!(rejection.direct_target().is_none());
        } else {
            assert!(result.is_none());
        }
    }
}
