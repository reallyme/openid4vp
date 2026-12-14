// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#![allow(clippy::expect_used)]

use reallyme_credential_status::{
    build_token_status_list_payload, issue_token_status_list_jwt, TokenStatusBits,
    TokenStatusListClaims, TokenStatusListProfile,
};
use reallyme_crypto::jwk::Jwk;
use serde_json::{json, Value};

use super::{current_signing_jwk, test_key};
use crate::sd_jwt::{
    SdJwtFormatError, SdJwtFormatErrorReason, SdJwtIssuerIdentity, SdJwtStatusListVerification,
    TokenStatusListFreshnessPolicy,
};

pub(super) const STATUS_URI: &str = "https://issuer.example/status/1";
pub(super) const STATUS_ISSUED_AT: u64 = 1_700_000_000;

pub(super) fn status_jwt(
    expiry: Option<u64>,
    ttl: Option<u64>,
    entries: &[u8],
    subject: &str,
) -> (String, Jwk) {
    let key = test_key();
    let jwk = current_signing_jwk(&key.jwk);
    let claims = TokenStatusListClaims {
        profile: TokenStatusListProfile::default(),
        sub: subject.to_owned(),
        iat: STATUS_ISSUED_AT,
        exp: expiry,
        ttl,
        status_list: build_token_status_list_payload(entries, TokenStatusBits::Two, None)
            .expect("status list compresses"),
    };
    let token =
        issue_token_status_list_jwt(&claims, &jwk, &key.private).expect("status issuer signs");
    (token, jwk)
}

pub(super) const STATUS_CREDENTIAL_ISSUER: &str = "https://issuer.example";

fn payload(uri: &str, index: Value) -> Value {
    json!({"iss": STATUS_CREDENTIAL_ISSUER, "status": {"status_list": {"idx": index, "uri": uri}}})
}

#[test]
fn expires_at_the_earliest_signed_or_configured_boundary() {
    let status = payload(STATUS_URI, json!(0));
    for (expiry, ttl, max_age, expected_delta) in [
        (Some(STATUS_ISSUED_AT + 30), Some(90), 60, 30),
        (Some(STATUS_ISSUED_AT + 90), Some(30), 60, 30),
        (Some(STATUS_ISSUED_AT + 90), Some(60), 30, 30),
        (None, None, 30, 30),
    ] {
        let (compact_jwt, signing_key) = status_jwt(expiry, ttl, &[0], STATUS_URI);
        let credential_issuer =
            SdJwtIssuerIdentity::new(STATUS_CREDENTIAL_ISSUER.to_owned()).expect("issuer");
        let verifier = SdJwtStatusListVerification {
            credential_issuer: &credential_issuer,
            publication_uri: STATUS_URI,
            compact_jwt: &compact_jwt,
            signing_key: &signing_key,
            freshness: TokenStatusListFreshnessPolicy {
                max_age_secs: max_age,
            },
        };
        let deadline = STATUS_ISSUED_AT + expected_delta;
        assert_eq!(
            verifier
                .verify(&status, &status, deadline - 1)
                .expect("last fresh second")
                .get(),
            deadline,
        );
        assert_eq!(
            verifier
                .verify(&status, &status, deadline)
                .map_err(SdJwtFormatError::reason),
            Err(SdJwtFormatErrorReason::CredentialStatusUnavailable),
        );
    }
}

#[test]
fn rejects_revoked_suspended_and_out_of_range_entries() {
    let (compact_jwt, signing_key) = status_jwt(None, Some(60), &[0, 1, 2, 3], STATUS_URI);
    let credential_issuer =
        SdJwtIssuerIdentity::new(STATUS_CREDENTIAL_ISSUER.to_owned()).expect("issuer");
    let verifier = SdJwtStatusListVerification {
        credential_issuer: &credential_issuer,
        publication_uri: STATUS_URI,
        compact_jwt: &compact_jwt,
        signing_key: &signing_key,
        freshness: TokenStatusListFreshnessPolicy::default(),
    };
    for (index, expected) in [
        (json!(1), SdJwtFormatErrorReason::CredentialRevoked),
        (json!(2), SdJwtFormatErrorReason::InvalidCredentialStatus),
        (json!(3), SdJwtFormatErrorReason::InvalidCredentialStatus),
        (json!(4), SdJwtFormatErrorReason::InvalidCredentialStatus),
        (
            json!(u64::MAX),
            SdJwtFormatErrorReason::InvalidCredentialStatus,
        ),
        (json!(-1), SdJwtFormatErrorReason::InvalidCredentialStatus),
        (json!("0"), SdJwtFormatErrorReason::InvalidCredentialStatus),
    ] {
        let status = payload(STATUS_URI, index);
        assert_eq!(
            verifier
                .verify(&status, &status, STATUS_ISSUED_AT + 1)
                .map_err(SdJwtFormatError::reason),
            Err(expected),
        );
    }
}

#[test]
fn publication_receipt_requires_the_same_authenticated_entry_and_time() {
    let (token, key) = status_jwt(None, Some(60), &[0, 0], STATUS_URI);
    let issuer = SdJwtIssuerIdentity::new(STATUS_CREDENTIAL_ISSUER.to_owned()).expect("issuer");
    let verifier = SdJwtStatusListVerification {
        credential_issuer: &issuer,
        publication_uri: STATUS_URI,
        compact_jwt: &token,
        signing_key: &key,
        freshness: TokenStatusListFreshnessPolicy::default(),
    };
    let first = payload(STATUS_URI, json!(0));
    let second = payload(STATUS_URI, json!(1));
    let checked_at = STATUS_ISSUED_AT + 1;
    let publication = verifier
        .verify_with_publication_evidence(&first, &first, checked_at)
        .expect("valid signed entry yields publication evidence");

    assert!(publication.validate_for(&first, &first, checked_at).is_ok());
    assert_eq!(
        publication
            .validate_for(&second, &second, checked_at)
            .map_err(SdJwtFormatError::reason),
        Err(SdJwtFormatErrorReason::InvalidCredentialStatus),
    );
    assert_eq!(
        publication
            .validate_for(&first, &first, checked_at + 1)
            .map_err(SdJwtFormatError::reason),
        Err(SdJwtFormatErrorReason::CredentialStatusUnavailable),
    );
}

#[test]
fn rejects_holder_created_references_wrong_subject_and_wrong_signer() {
    let unauthorized_uri = "https://issuer.example/status/other";
    let (token, key) = status_jwt(None, Some(60), &[0], STATUS_URI);
    let (other_token, _) = status_jwt(None, Some(60), &[0], STATUS_URI);
    let (token_for_other_uri, other_key) = status_jwt(None, Some(60), &[0], unauthorized_uri);
    let trusted = payload(STATUS_URI, json!(0));
    let altered = payload(unauthorized_uri, json!(0));
    let absent = json!({"iss": STATUS_CREDENTIAL_ISSUER});
    let wrong_credential_issuer =
        json!({"iss": "https://other.example", "status": trusted["status"]});
    let extra = json!({"iss": STATUS_CREDENTIAL_ISSUER, "status": {"status_list": {"uri": STATUS_URI, "idx": 0, "nested": {}}}});
    for (compact_jwt, signing_key, signed, disclosed) in [
        (&token, &key, &absent, &trusted),
        (
            &token,
            &key,
            &wrong_credential_issuer,
            &wrong_credential_issuer,
        ),
        (&token, &key, &trusted, &altered),
        (&token, &key, &altered, &altered),
        (&token, &key, &extra, &extra),
        (&other_token, &key, &trusted, &trusted),
        (&token_for_other_uri, &other_key, &trusted, &trusted),
    ] {
        let credential_issuer =
            SdJwtIssuerIdentity::new(STATUS_CREDENTIAL_ISSUER.to_owned()).expect("issuer");
        let verifier = SdJwtStatusListVerification {
            credential_issuer: &credential_issuer,
            publication_uri: STATUS_URI,
            compact_jwt,
            signing_key,
            freshness: TokenStatusListFreshnessPolicy::default(),
        };
        assert_eq!(
            verifier
                .verify(signed, disclosed, STATUS_ISSUED_AT + 1)
                .map_err(SdJwtFormatError::reason),
            Err(SdJwtFormatErrorReason::InvalidCredentialStatus),
        );
    }
}
