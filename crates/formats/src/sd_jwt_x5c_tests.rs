// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#[cfg(any(feature = "native", feature = "wasm"))]
use core::num::NonZeroU64;

use reallyme_codec::base64url::bytes_to_base64url;
use reallyme_crypto::core::Algorithm;
use reallyme_crypto::dispatch::sign;
use reallyme_sd_jwt::{build_key_binding_jwt, serialize_sd_jwt_compact, KeyBindingJwtBuildOptions};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use super::{credential_query, presentation, provider, test_key, TestKey, EXAMPLE_VCT};
use crate::sd_jwt::{
    verify_sd_jwt_presentation, verify_sd_jwt_presentation_with_issuer_evidence,
    SdJwtFormatErrorReason, SdJwtIssuerKeySource, SdJwtPresentationVerificationInput,
};

const ISSUED_AT: u64 = 1_700_000_000;
const EXPIRES_AT: u64 = ISSUED_AT + 600;
const AUDIENCE: &str = "x509_hash:verifier.example";
const NONCE: &str = "nonce-123";

#[cfg(any(feature = "native", feature = "wasm"))]
use super::{
    status_list_tests::{status_jwt, STATUS_CREDENTIAL_ISSUER, STATUS_ISSUED_AT, STATUS_URI},
    FixtureTrustProvider,
};
#[cfg(any(feature = "native", feature = "wasm"))]
use crate::sd_jwt::{
    SdJwtFormatError, SdJwtIssuerIdentity, SdJwtStatusListVerification, SdJwtTrustProvider,
    SdJwtVerificationKeyMaterial, TokenStatusListFreshnessPolicy,
};

#[test]
fn accepts_only_trust_authenticated_x5c_issuer_headers() {
    let issuer = test_key();
    let holder = test_key();
    let compact = presentation_with_x5c(&issuer, &holder, None);
    let query = credential_query(EXAMPLE_VCT);
    let mut provider = provider(&issuer, &holder, Ok(()));

    let rejected = verify_sd_jwt_presentation(
        SdJwtPresentationVerificationInput {
            compact: &compact,
            expected_audience: "x509_hash:verifier.example",
            expected_nonce: "nonce-123",
            now_unix: 1_700_000_001,
            credential_query: &query,
        },
        &provider,
    )
    .expect_err("an x5c header without correlated trust evidence is rejected");
    assert_eq!(
        rejected.reason(),
        SdJwtFormatErrorReason::InvalidCredentialSignature
    );

    provider.issuer_key_source = SdJwtIssuerKeySource::AuthenticatedX509Header;
    let (_, issuer_evidence) = verify_sd_jwt_presentation_with_issuer_evidence(
        SdJwtPresentationVerificationInput {
            compact: &compact,
            expected_audience: "x509_hash:verifier.example",
            expected_nonce: "nonce-123",
            now_unix: 1_700_000_001,
            credential_query: &query,
        },
        &provider,
    )
    .expect("an authenticated x5c leaf remains bound to the supplied issuer key");
    let issuer_evidence = issuer_evidence.expect("receipt evidence");
    assert_eq!(issuer_evidence.leaf_first_der(), &[vec![1], vec![2]]);
    assert_eq!(issuer_evidence.observed_at_unix(), 1_700_000_001);
    assert_eq!(issuer_evidence.expires_at_unix(), 1_700_000_600);
    assert_eq!(issuer_evidence.status_fresh_until_unix(), None);

    let without_x5c = presentation(&issuer, &holder, "nonce-123");
    let error = verify_sd_jwt_presentation(
        SdJwtPresentationVerificationInput {
            compact: &without_x5c,
            expected_audience: "x509_hash:verifier.example",
            expected_nonce: "nonce-123",
            now_unix: 1_700_000_001,
            credential_query: &query,
        },
        &provider,
    )
    .expect_err("x5c trust evidence cannot authorize a JWT without an x5c path");
    assert_eq!(
        error.reason(),
        SdJwtFormatErrorReason::InvalidCredentialSignature
    );
}

fn presentation_with_x5c(issuer: &TestKey, holder: &TestKey, status: Option<Value>) -> String {
    let jwt = issuer_jwt_with_x5c(issuer, holder, Some(EXPIRES_AT), status, &[]);
    bind_presentation(&jwt, &[], holder, NONCE, ISSUED_AT)
}

fn issuer_jwt_with_x5c(
    issuer: &TestKey,
    holder: &TestKey,
    expires_at: Option<u64>,
    status: Option<Value>,
    disclosures: &[String],
) -> String {
    let mut issuer_payload = json!({
        "iss": "https://issuer.example",
        "vct": EXAMPLE_VCT,
        "_sd_alg": "sha-256",
        "cnf": { "jwk": holder.jwk.clone() },
        "iat": ISSUED_AT,
    });
    if let Some(expires_at) = expires_at {
        issuer_payload["exp"] = json!(expires_at);
    }
    if let Some(status) = status {
        issuer_payload["status"] = status;
    }
    if !disclosures.is_empty() {
        issuer_payload["_sd"] = json!(disclosures
            .iter()
            .map(|disclosure| bytes_to_base64url(&Sha256::digest(disclosure.as_bytes())))
            .collect::<Vec<_>>());
    }
    // Noncanonical spacing makes a digest over a re-encoded header observable.
    let header =
        bytes_to_base64url(br#"{ "x5c": ["AQ==", "Ag=="], "typ":"dc+sd-jwt", "alg":"EdDSA" }"#);
    let payload = bytes_to_base64url(
        &serde_json::to_vec(&issuer_payload).expect("issuer payload serializes"),
    );
    let signing_input = format!("{header}.{payload}");
    let signature = sign(
        Algorithm::Ed25519,
        &issuer.private,
        signing_input.as_bytes(),
    )
    .expect("issuer JWT signs");
    format!("{signing_input}.{}", bytes_to_base64url(&signature))
}

fn bind_presentation(
    issuer_jwt: &str,
    disclosures: &[String],
    holder: &TestKey,
    nonce: &str,
    issued_at: u64,
) -> String {
    let key_binding_jwt = build_key_binding_jwt(
        issuer_jwt,
        disclosures,
        &KeyBindingJwtBuildOptions {
            holder_jwk: &holder.jwk,
            holder_private_key: &holder.private,
            audience: AUDIENCE,
            nonce,
            issued_at_unix: issued_at,
        },
    )
    .expect("key binding JWT signs");
    let compact_without_key_binding =
        serialize_sd_jwt_compact(issuer_jwt, disclosures).expect("SD-JWT serializes");
    format!("{compact_without_key_binding}{key_binding_jwt}")
}

#[test]
fn authenticated_issuer_digest_tracks_the_jws_across_disclosures_and_holder_proofs() {
    let issuer = test_key();
    let holder = test_key();
    let mut trust = provider(&issuer, &holder, Ok(()));
    trust.issuer_key_source = SdJwtIssuerKeySource::AuthenticatedX509Header;
    let disclosures = [
        bytes_to_base64url(br#"["AAECAwQFBgcICQoLDA0ODw","family_name","Visible"]"#),
        bytes_to_base64url(br#"["EBESExQVFhcYGRobHB0eHw","given_name","Synthetic"]"#),
    ];
    let original = issuer_jwt_with_x5c(&issuer, &holder, Some(EXPIRES_AT), None, &disclosures);
    let reissued = issuer_jwt_with_x5c(&issuer, &holder, Some(EXPIRES_AT + 1), None, &disclosures);
    let expected: [u8; 32] = Sha256::digest(original.as_bytes()).into();
    let query = credential_query(EXAMPLE_VCT);
    for (jwt, nonce, disclosed, present, absent, now) in [
        (
            &original,
            NONCE,
            &disclosures[0..1],
            "family_name",
            "given_name",
            ISSUED_AT + 1,
        ),
        (
            &original,
            "new-nonce",
            &disclosures[1..2],
            "given_name",
            "family_name",
            ISSUED_AT + 2,
        ),
        (
            &reissued,
            "reissued-nonce",
            &disclosures[0..1],
            "family_name",
            "given_name",
            ISSUED_AT + 3,
        ),
    ] {
        let compact = bind_presentation(jwt, disclosed, &holder, nonce, now);
        let (verified, evidence) = verify_sd_jwt_presentation_with_issuer_evidence(
            SdJwtPresentationVerificationInput {
                compact: &compact,
                expected_audience: AUDIENCE,
                expected_nonce: nonce,
                now_unix: now,
                credential_query: &query,
            },
            &trust,
        )
        .expect("valid presentation verifies");
        assert!(verified.resolved_payload.get(present).is_some());
        assert!(verified.resolved_payload.get(absent).is_none());
        let evidence = evidence.expect("authenticated issuer evidence");
        let exact_digest: [u8; 32] = Sha256::digest(jwt.as_bytes()).into();
        assert_eq!(evidence.issuer_jwt_sha256(), &exact_digest);
        assert_eq!(evidence.issuer_jwt_sha256() == &expected, jwt == &original);
    }
}

#[test]
fn retains_issuer_receipt_only_before_the_signed_expiry() {
    let issuer = test_key();
    let holder = test_key();
    let mut trust = provider(&issuer, &holder, Ok(()));
    trust.issuer_key_source = SdJwtIssuerKeySource::AuthenticatedX509Header;
    let query = credential_query(EXAMPLE_VCT);
    for (expires_at, now, active) in [
        (Some(EXPIRES_AT), EXPIRES_AT - 1, true),
        (Some(EXPIRES_AT), EXPIRES_AT, false),
        (Some(EXPIRES_AT), EXPIRES_AT + 1, false),
        (None, EXPIRES_AT - 1, false),
    ] {
        let jwt = issuer_jwt_with_x5c(&issuer, &holder, expires_at, None, &[]);
        let compact = bind_presentation(&jwt, &[], &holder, NONCE, now);
        let (_, evidence) = verify_sd_jwt_presentation_with_issuer_evidence(
            SdJwtPresentationVerificationInput {
                compact: &compact,
                expected_audience: AUDIENCE,
                expected_nonce: NONCE,
                now_unix: now,
                credential_query: &query,
            },
            &trust,
        )
        .expect("presentation is accepted within the credential time policy");
        assert_eq!(evidence.is_some(), active);
    }
}

#[cfg(any(feature = "native", feature = "wasm"))]
struct StatusTrustProvider<'a> {
    keys: FixtureTrustProvider,
    list: SdJwtStatusListVerification<'a>,
}

#[cfg(any(feature = "native", feature = "wasm"))]
impl SdJwtTrustProvider for StatusTrustProvider<'_> {
    fn resolve_verification_keys(
        &self,
        compact: &str,
        query: &reallyme_openid4vp_dcql::CredentialQuery,
        now_unix: u64,
    ) -> Result<SdJwtVerificationKeyMaterial, SdJwtFormatError> {
        self.keys
            .resolve_verification_keys(compact, query, now_unix)
    }

    fn verify_credential_status(&self, _: &Value, _: &Value) -> Result<(), SdJwtFormatError> {
        Err(SdJwtFormatError::new(
            SdJwtFormatErrorReason::CredentialStatusUnavailable,
        ))
    }

    fn verify_credential_status_with_freshness(
        &self,
        issuer_payload: &Value,
        resolved_payload: &Value,
        now_unix: u64,
    ) -> Result<Option<NonZeroU64>, SdJwtFormatError> {
        self.list
            .verify(issuer_payload, resolved_payload, now_unix)
            .map(Some)
    }
}

#[cfg(any(feature = "native", feature = "wasm"))]
#[test]
fn signed_status_deadline_reaches_authenticated_issuer_evidence() {
    let issuer = test_key();
    let holder = test_key();
    let (token, signing_key) =
        status_jwt(Some(STATUS_ISSUED_AT + 100), Some(50), &[0, 1], STATUS_URI);
    let mut keys = provider(&issuer, &holder, Ok(()));
    keys.issuer_key_source = SdJwtIssuerKeySource::AuthenticatedX509Header;
    let credential_issuer =
        SdJwtIssuerIdentity::new(STATUS_CREDENTIAL_ISSUER.to_owned()).expect("issuer");
    let trust = StatusTrustProvider {
        keys,
        list: SdJwtStatusListVerification {
            credential_issuer: &credential_issuer,
            publication_uri: STATUS_URI,
            compact_jwt: &token,
            signing_key: &signing_key,
            freshness: TokenStatusListFreshnessPolicy { max_age_secs: 120 },
        },
    };
    let query = credential_query(EXAMPLE_VCT);

    for (index, now, expected) in [
        (0, STATUS_ISSUED_AT + 1, Ok(Some(STATUS_ISSUED_AT + 50))),
        (
            1,
            STATUS_ISSUED_AT + 1,
            Err(SdJwtFormatErrorReason::CredentialRevoked),
        ),
        (
            0,
            STATUS_ISSUED_AT + 50,
            Err(SdJwtFormatErrorReason::CredentialStatusUnavailable),
        ),
    ] {
        let compact = presentation_with_x5c(
            &issuer,
            &holder,
            Some(json!({"status_list": {"uri": STATUS_URI, "idx": index}})),
        );
        let result = verify_sd_jwt_presentation_with_issuer_evidence(
            SdJwtPresentationVerificationInput {
                compact: &compact,
                expected_audience: "x509_hash:verifier.example",
                expected_nonce: "nonce-123",
                now_unix: now,
                credential_query: &query,
            },
            &trust,
        );
        let deadline = result
            .map(|(_, evidence)| evidence.expect("issuer evidence").status_fresh_until_unix())
            .map_err(|error| {
                assert_eq!(
                    error.is_presentation_rejection(now, now + 100),
                    error.reason() == SdJwtFormatErrorReason::CredentialRevoked,
                );
                error.reason()
            });
        assert_eq!(deadline, expected);
    }
}
