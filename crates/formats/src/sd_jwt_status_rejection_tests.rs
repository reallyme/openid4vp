// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#![allow(clippy::expect_used)]

use reallyme_codec::base64url::bytes_to_base64url;
use reallyme_jose::jwt::{encode_signed_jwt_with_header_options, JwtHeaderEncodeOptions};
use reallyme_sd_jwt::serialize_sd_jwt_compact;
use serde_json::json;
use sha2::{Digest, Sha256};

use super::{credential_query, current_signing_jwk, presentation, provider, test_key, EXAMPLE_VCT};
use crate::sd_jwt::{
    verify_sd_jwt_presentation, SdJwtFormatError, SdJwtFormatErrorReason,
    SdJwtPresentationVerificationInput,
};

#[test]
fn revoked_presentation_keeps_its_authenticated_holder_expiry() {
    const NOW: u64 = 1_700_000_001;
    const HOLDER_EXPIRY: u64 = NOW + 30;
    const AUDIENCE: &str = "x509_hash:verifier.example";
    const NONCE: &str = "nonce-123";

    let issuer = test_key();
    let holder = test_key();
    let presented = presentation(&issuer, &holder, NONCE);
    let (issuer_jwt, _) = presented
        .rsplit_once('~')
        .expect("fixture has a holder proof");
    let unsecured = serialize_sd_jwt_compact(issuer_jwt, &[]).expect("fixture serializes");
    let holder_jwt = encode_signed_jwt_with_header_options(
        &json!({
            "aud": AUDIENCE,
            "nonce": NONCE,
            "iat": NOW - 1,
            "exp": HOLDER_EXPIRY,
            "sd_hash": bytes_to_base64url(&Sha256::digest(unsecured.as_bytes())),
        }),
        &current_signing_jwk(&holder.jwk),
        &holder.private,
        &JwtHeaderEncodeOptions::new(Some("kb+jwt".to_owned())),
    )
    .expect("fixture holder proof signs");
    let compact = format!("{unsecured}{holder_jwt}");
    let trust = provider(
        &issuer,
        &holder,
        Err(SdJwtFormatError::new(
            SdJwtFormatErrorReason::CredentialRevoked,
        )),
    );
    let query = credential_query(EXAMPLE_VCT);
    let error = verify_sd_jwt_presentation(
        SdJwtPresentationVerificationInput {
            compact: &compact,
            expected_audience: AUDIENCE,
            expected_nonce: NONCE,
            now_unix: NOW,
            credential_query: &query,
        },
        &trust,
    )
    .expect_err("revoked credential must fail");

    assert_eq!(error.reason(), SdJwtFormatErrorReason::CredentialRevoked);
    assert!(error.is_presentation_rejection(NOW, HOLDER_EXPIRY));
    assert!(!error.is_presentation_rejection(NOW, HOLDER_EXPIRY - 1));
    assert!(!error.is_presentation_rejection(HOLDER_EXPIRY, HOLDER_EXPIRY));
}
