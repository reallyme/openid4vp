// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_codec::base64url::bytes_to_base64url;
use reallyme_jose::jwt::{encode_signed_jwt_with_header_options, JwtHeaderEncodeOptions};
use reallyme_openid4vp_dcql::{
    ClaimQuery, ClaimSet, ClaimValue, ClaimsPath, ClaimsPathComponent, CredentialFormat, QueryId,
};
use reallyme_sd_jwt::{build_key_binding_jwt, serialize_sd_jwt_compact, KeyBindingJwtBuildOptions};
use serde_json::json;
use sha2::{Digest, Sha256};

use super::{
    credential_query, provider, test_key, verify_sd_jwt_presentation, SdJwtFormatErrorReason,
    SdJwtPresentationVerificationInput, EXAMPLE_VCT,
};

#[test]
fn authenticated_sd_jwt_claims_must_satisfy_the_selected_query() {
    let issuer = test_key();
    let holder = test_key();
    let disclosure = bytes_to_base64url(br#"["AAECAwQFBgcICQoLDA0ODw","family_name","Visible"]"#);
    let digest = bytes_to_base64url(&Sha256::digest(disclosure.as_bytes()));
    let payload = json!({
        "iss": "https://issuer.example",
        "vct": EXAMPLE_VCT,
        "aka_vcts": ["urn:example:old", "urn:example:base"],
        "_sd_alg": "sha-256",
        "_sd": [digest],
        "cnf": { "jwk": holder.jwk.clone() },
        "age_over_18": true
    });
    let signed = encode_signed_jwt_with_header_options(
        &payload,
        &super::current_signing_jwk(&issuer.jwk),
        &issuer.private,
        &JwtHeaderEncodeOptions::new(Some("dc+sd-jwt".to_owned())),
    )
    .expect("issuer JWT signs");
    let provider = provider(&issuer, &holder, Ok(()));
    let claim = |id: &str, value| ClaimQuery {
        id: Some(QueryId::parse(id).expect("test claim ID parses")),
        path: ClaimsPath(vec![ClaimsPathComponent::Name(id.to_owned())]),
        values: Some(vec![value]),
        intent_to_retain: None,
    };
    let mut all_claims = credential_query(EXAMPLE_VCT);
    all_claims.claims = Some(vec![
        claim("age_over_18", ClaimValue::Boolean(true)),
        claim("family_name", ClaimValue::String("Visible".to_owned())),
    ]);
    let mut alternative = all_claims.clone();
    alternative.claim_sets = Some(vec![
        ClaimSet(vec![QueryId::parse("family_name").expect("valid claim ID")]),
        ClaimSet(vec![QueryId::parse("age_over_18").expect("valid claim ID")]),
    ]);
    let mut wrong_value_type = all_claims.clone();
    wrong_value_type.claims = Some(vec![claim(
        "age_over_18",
        ClaimValue::String("true".to_owned()),
    )]);
    let mut wrong_format = credential_query(EXAMPLE_VCT);
    wrong_format.format =
        CredentialFormat::new(CredentialFormat::MSO_MDOC.to_owned()).expect("test format parses");

    let mut alias = credential_query("urn:example:base");
    alias.claims = all_claims.claims.clone();
    let case_mismatch = credential_query("urn:example:Base");
    let prefix = credential_query("urn:example:bas");
    for (disclosures, query, expected_error) in [
        (vec![disclosure.clone()], &alias, None),
        (
            vec![],
            &alias,
            Some(SdJwtFormatErrorReason::CredentialQueryMismatch),
        ),
        (
            vec![],
            &case_mismatch,
            Some(SdJwtFormatErrorReason::CredentialQueryMismatch),
        ),
        (
            vec![],
            &prefix,
            Some(SdJwtFormatErrorReason::CredentialQueryMismatch),
        ),
        (vec![disclosure], &all_claims, None),
        (vec![], &alternative, None),
        (
            vec![],
            &all_claims,
            Some(SdJwtFormatErrorReason::CredentialQueryMismatch),
        ),
        (
            vec![],
            &wrong_value_type,
            Some(SdJwtFormatErrorReason::CredentialQueryMismatch),
        ),
        (
            vec![],
            &wrong_format,
            Some(SdJwtFormatErrorReason::InvalidPresentation),
        ),
    ] {
        let key_binding = build_key_binding_jwt(
            &signed,
            &disclosures,
            &KeyBindingJwtBuildOptions {
                holder_jwk: &holder.jwk,
                holder_private_key: &holder.private,
                audience: "x509_hash:verifier.example",
                nonce: "nonce-123",
                issued_at_unix: 1_700_000_000,
            },
        )
        .expect("key binding JWT signs for the exact disclosures");
        let without_key_binding =
            serialize_sd_jwt_compact(&signed, &disclosures).expect("SD-JWT serializes");
        let compact = format!("{without_key_binding}{key_binding}");
        let result = verify_sd_jwt_presentation(
            SdJwtPresentationVerificationInput {
                compact: &compact,
                expected_audience: "x509_hash:verifier.example",
                expected_nonce: "nonce-123",
                now_unix: 1_700_000_001,
                credential_query: query,
            },
            &provider,
        );
        assert_eq!(result.err().map(|error| error.reason()), expected_error);
    }
}
