// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::{num::NonZeroU64, sync::Arc};

use reallyme_codec::base64url::bytes_to_base64url;
use reallyme_credential_status::{
    build_token_status_list_payload, issue_token_status_list_jwt, TokenStatusBits,
    TokenStatusListClaims, TokenStatusListProfile,
};
use reallyme_crypto::jwk::{p256_public_key_to_jwk, Jwk, JwkOptions};
use reallyme_openid4vp_dcql::CredentialQuery;
use reallyme_openid4vp_formats::sd_jwt::{
    SdJwtFormatError, SdJwtFormatErrorReason, SdJwtIssuerIdentity, SdJwtIssuerKeySource,
    SdJwtStatusListVerification, SdJwtTrustProvider, SdJwtVerificationKeyMaterial,
    TokenStatusListFreshnessPolicy,
};
use reallyme_openid4vp_types::PresentationValue;
use reallyme_openid4vp_verifier::{
    HolderBindingVerificationContext, HolderBindingVerifier, SdJwtHolderBindingVerifier,
    VerifiedHolderBinding, VerifierError,
};
use reallyme_sd_jwt::{build_key_binding_jwt, KeyBindingJwtBuildOptions};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use super::{
    session, FixtureClock, FixtureRequestObjectStore, FixtureSessionStore, RuntimeHttpMethod,
    RuntimeHttpRequest, VerifierHttpEndpoint, VerifierHttpRuntime, VerifierRuntimeConfig,
    VerifierRuntimeService, TEST_P256_EPHEMERAL_SECRET, TEST_P256_RECIPIENT_SECRET,
};

const ISSUER: &str = "https://issuer.example";
const STATUS_URI: &str = "https://issuer.example/status";
const CREDENTIAL_EXPIRY: u64 = 60;
const STATUS_ISSUED_AT: u64 = 9;
const STATUS_TTL: u64 = 6;
const STATUS_DEADLINE: u64 = STATUS_ISSUED_AT + STATUS_TTL;
const OBSERVED_AT: u64 = 10;

struct IssuerTrustFixture {
    issuer: SdJwtIssuerIdentity,
    issuer_jwk: Jwk,
    issuer_public_key: Vec<u8>,
    holder_jwk: Jwk,
    holder_public_key: Vec<u8>,
    status_list: String,
}

impl SdJwtTrustProvider for IssuerTrustFixture {
    fn resolve_verification_keys(
        &self,
        _: &str,
        _: &CredentialQuery,
        _: u64,
    ) -> Result<SdJwtVerificationKeyMaterial, SdJwtFormatError> {
        // Model the host's trust decision without depending on its certificate
        // store. The fixture issuer still has to authenticate the signed x5c.
        Ok(SdJwtVerificationKeyMaterial::new(
            self.issuer_jwk.clone(),
            self.issuer_public_key.clone(),
            self.holder_jwk.clone(),
            self.holder_public_key.clone(),
            SdJwtIssuerKeySource::AuthenticatedX509Header,
            SdJwtIssuerIdentity::new(ISSUER.to_owned())?,
        ))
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
        SdJwtStatusListVerification {
            credential_issuer: &self.issuer,
            publication_uri: STATUS_URI,
            compact_jwt: &self.status_list,
            signing_key: &self.issuer_jwk,
            freshness: TokenStatusListFreshnessPolicy { max_age_secs: 20 },
        }
        .verify(issuer_payload, resolved_payload, now_unix)
        .map(Some)
    }
}

impl HolderBindingVerifier for IssuerTrustFixture {
    fn verify_holder_binding(
        &self,
        presentation: &PresentationValue,
        context: HolderBindingVerificationContext<'_>,
    ) -> Result<VerifiedHolderBinding, VerifierError> {
        SdJwtHolderBindingVerifier::new(self).verify_holder_binding(presentation, context)
    }
}

fn test_key(secret_key: &[u8; 32]) -> (Jwk, Vec<u8>) {
    let (public_key, _secret) =
        reallyme_crypto::p256::generate_p256_keypair_from_secret_key(secret_key)
            .expect("fixture P-256 key");
    let jwk = p256_public_key_to_jwk(
        &public_key,
        JwkOptions {
            alg: true,
            use_sig: true,
            use_enc: false,
            kid: None,
        },
    )
    .expect("fixture JWK");
    (Jwk::Ec(jwk), public_key)
}

fn signed_presentation(index: u32) -> (IssuerTrustFixture, String, [u8; 32]) {
    let (issuer_jwk, issuer_public_key) = test_key(&TEST_P256_RECIPIENT_SECRET);
    let (holder_jwk, holder_public_key) = test_key(&TEST_P256_EPHEMERAL_SECRET);
    let status = TokenStatusListClaims {
        profile: TokenStatusListProfile::default(),
        sub: STATUS_URI.to_owned(),
        iat: STATUS_ISSUED_AT,
        exp: Some(50),
        ttl: Some(STATUS_TTL),
        status_list: build_token_status_list_payload(&[0, 1], TokenStatusBits::One, None)
            .expect("fixture status list"),
    };
    let status_list =
        issue_token_status_list_jwt(&status, &issuer_jwk, &TEST_P256_RECIPIENT_SECRET)
            .expect("fixture status list signs");
    let payload = json!({
        "iss": ISSUER,
        "vct": "https://credentials.example.com/identity_credential",
        "iat": STATUS_ISSUED_AT,
        "exp": CREDENTIAL_EXPIRY,
        "cnf": {"jwk": &holder_jwk},
        "status": {"status_list": {"uri": STATUS_URI, "idx": index}},
    });
    let header = bytes_to_base64url(br#"{"alg":"ES256","typ":"dc+sd-jwt","x5c":["AQ==","Ag=="]}"#);
    let payload = bytes_to_base64url(&serde_json::to_vec(&payload).expect("fixture claims"));
    let input = format!("{header}.{payload}");
    let signature = reallyme_jose::jws::suites::es256::sign_p256_jose_prehash(
        &TEST_P256_RECIPIENT_SECRET,
        input.as_bytes(),
    )
    .expect("fixture issuer JWS signs");
    let issuer_jws = format!("{input}.{}", bytes_to_base64url(&signature));
    let digest = Sha256::digest(issuer_jws.as_bytes()).into();
    let session = session();
    let binding = &session.binding;
    let audience = binding.client_id.to_wire_value();
    let holder_proof = build_key_binding_jwt(
        &issuer_jws,
        &[],
        &KeyBindingJwtBuildOptions {
            holder_jwk: &holder_jwk,
            holder_private_key: &TEST_P256_EPHEMERAL_SECRET,
            audience: &audience,
            nonce: &binding.nonce,
            issued_at_unix: OBSERVED_AT,
        },
    )
    .expect("fixture holder proof signs");
    let trust = IssuerTrustFixture {
        issuer: SdJwtIssuerIdentity::new(ISSUER.to_owned()).expect("fixture issuer identifier"),
        issuer_jwk,
        issuer_public_key,
        holder_jwk,
        holder_public_key,
        status_list,
    };
    (trust, format!("{issuer_jws}~{holder_proof}"), digest)
}

#[test]
fn commits_authenticated_sd_jwt_issuer_receipt() {
    for (status_index, expected_status) in [(0, 200), (1, 400)] {
        let (trust, compact, issuer_digest) = signed_presentation(status_index);
        let store = Arc::new(FixtureSessionStore::new());
        let runtime = VerifierHttpRuntime::new(
            Arc::new(VerifierRuntimeService::new(
                VerifierRuntimeConfig::new().with_holder_binding_verifier(Arc::new(trust)),
            )),
            store.clone(),
            Arc::new(FixtureRequestObjectStore),
            Arc::new(FixtureClock),
        );
        let token = serde_json::to_string(&json!({"pid": [compact]})).expect("fixture VP Token");
        let body = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("vp_token", &token)
            .append_pair("state", "fedcba9876543210")
            .finish();
        let response = runtime.handle(
            VerifierHttpEndpoint::DirectPost {
                session_key: "session",
            },
            &RuntimeHttpRequest {
                method: RuntimeHttpMethod::Post,
                accept: None,
                content_type: Some("application/x-www-form-urlencoded".to_owned()),
                body: body.into_bytes(),
            },
        );
        assert_eq!(response.status, expected_status);
        let committed = store.persisted_outcome();
        if status_index == 1 {
            assert!(committed.is_none());
            continue;
        }
        let (_, result, _) = committed.expect("validated result is committed");
        let presentation = result
            .presentations()
            .first()
            .expect("verified PID presentation");
        let receipt = presentation
            .holder_binding()
            .sd_jwt_issuer()
            .expect("committed issuer receipt");
        assert_eq!(receipt.leaf_first_der(), &[vec![1], vec![2]]);
        assert_eq!(receipt.issuer_jwt_sha256(), &issuer_digest);
        assert_eq!(receipt.observed_at_unix(), OBSERVED_AT);
        assert_eq!(receipt.expires_at_unix(), CREDENTIAL_EXPIRY);
        assert_eq!(receipt.status_fresh_until_unix(), Some(STATUS_DEADLINE));
    }
}
