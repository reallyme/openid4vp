// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::sync::Arc;

use reallyme_codec::base64url::bytes_to_base64url;
use reallyme_credential_status::{
    build_token_status_list_payload, issue_token_status_list_jwt, TokenStatusBits,
    TokenStatusListClaims, TokenStatusListProfile,
};
use reallyme_crypto::jwk::{p256_public_key_to_jwk, Jwk, JwkOptions};
use reallyme_openid4vp_dcql::{
    process_json_claims_path, ClaimQuery, ClaimValue, ClaimsPath, ClaimsPathComponent,
    CredentialQuery, DcqlErrorReason,
};
use reallyme_openid4vp_formats::sd_jwt::{
    SdJwtFormatError, SdJwtFormatErrorReason, SdJwtIssuerIdentity, SdJwtIssuerKeySource,
    SdJwtStatusListVerification, SdJwtStatusVerification, SdJwtTrustProvider,
    SdJwtVerificationKeyMaterial, TokenStatusListFreshnessPolicy,
};
use reallyme_openid4vp_types::{AuthorizationResponse, PresentationValue};
use reallyme_openid4vp_verifier::{
    diagnose_authorization_response_with_options, HolderBindingVerificationContext,
    HolderBindingVerifier, ResponseValidationOptions, SdJwtClaimOrigin, SdJwtHolderBindingVerifier,
    VerifiedDisclosureSet, VerifiedHolderBinding, VerifierError, VerifierErrorReason,
};
use reallyme_sd_jwt::{
    build_key_binding_jwt, create_array_element_disclosure, create_object_property_disclosure,
    digest_disclosure, serialize_sd_jwt_compact, Disclosure, KeyBindingJwtBuildOptions,
    SdJwtHashAlgorithm,
};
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
    issuer_key_source: SdJwtIssuerKeySource,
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
            self.issuer_key_source,
            SdJwtIssuerIdentity::new(ISSUER.to_owned())?,
        ))
    }

    fn verify_credential_status(&self, _: &Value, _: &Value) -> Result<(), SdJwtFormatError> {
        Err(SdJwtFormatError::new(
            SdJwtFormatErrorReason::CredentialStatusUnavailable,
        ))
    }

    fn verify_credential_status_with_evidence(
        &self,
        issuer_payload: &Value,
        resolved_payload: &Value,
        now_unix: u64,
    ) -> Result<SdJwtStatusVerification, SdJwtFormatError> {
        SdJwtStatusListVerification {
            credential_issuer: &self.issuer,
            publication_uri: STATUS_URI,
            compact_jwt: &self.status_list,
            signing_key: &self.issuer_jwk,
            freshness: TokenStatusListFreshnessPolicy { max_age_secs: 20 },
        }
        .verify_with_publication_evidence(issuer_payload, resolved_payload, now_unix)
        .map(SdJwtStatusVerification::AuthenticatedPublication)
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

fn signed_presentation(
    index: u32,
    issuer_key_source: SdJwtIssuerKeySource,
) -> (IssuerTrustFixture, String, [u8; 32]) {
    let binding = &session().binding;
    signed_for(
        index,
        issuer_key_source,
        &binding.client_id.to_wire_value(),
        &binding.nonce,
    )
}

fn signed_for(
    index: u32,
    issuer_key_source: SdJwtIssuerKeySource,
    audience: &str,
    nonce: &str,
) -> (IssuerTrustFixture, String, [u8; 32]) {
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
    let locality = create_object_property_disclosure(
        "AAECAwQFBgcICQoLDA0ODw",
        "locality",
        json!("Example City"),
    )
    .expect("fixture locality disclosure");
    let street = create_object_property_disclosure(
        "EBESExQVFhcYGRobHB0eHw",
        "street_address",
        json!("Undisclosed Street"),
    )
    .expect("fixture street disclosure");
    let unpresented_address =
        create_array_element_disclosure("ICEiIyQlJicoKSorLC0uLw", json!({"postal_code": "30000"}))
            .expect("unpresented array element disclosure");
    let presented_address =
        create_array_element_disclosure("MDEyMzQ1Njc4OTo7PD0-Pw", json!({"postal_code": "20000"}))
            .expect("presented array element disclosure");
    let condition =
        create_object_property_disclosure("QEFCQ0RFRkdISUpLTE1OTw", "age_over_18", json!(true))
            .expect("fixture condition disclosure");
    let disclosure_digest = |disclosure: &Disclosure| {
        digest_disclosure(disclosure.encoded(), SdJwtHashAlgorithm::Sha256)
            .expect("fixture disclosure digest")
    };
    let address_digests = [&locality, &street].map(disclosure_digest);
    let payload = json!({
        "iss": ISSUER,
        "vct": "https://credentials.example.com/identity_credential",
        "iat": STATUS_ISSUED_AT,
        "exp": CREDENTIAL_EXPIRY,
        "cnf": {"jwk": &holder_jwk},
        "status": {"status_list": {"uri": STATUS_URI, "idx": index}},
        "address": {"_sd": address_digests, "region": "Example Region"},
        "address.locality": "Literal Key",
        "addresses": [
            {"...": disclosure_digest(&unpresented_address)},
            {"postal_code": "10000"},
            {"...": disclosure_digest(&presented_address)}
        ],
        "_sd": [disclosure_digest(&condition)],
    });
    let header = bytes_to_base64url(match issuer_key_source {
        SdJwtIssuerKeySource::Resolved => br#"{"alg":"ES256","typ":"dc+sd-jwt"}"#,
        SdJwtIssuerKeySource::AuthenticatedX509Header => {
            br#"{"alg":"ES256","typ":"dc+sd-jwt","x5c":["AQ==","Ag=="]}"#
        }
    });
    let payload = bytes_to_base64url(&serde_json::to_vec(&payload).expect("fixture claims"));
    let input = format!("{header}.{payload}");
    let signature = reallyme_jose::jws::suites::es256::sign_p256_jose_prehash(
        &TEST_P256_RECIPIENT_SECRET,
        input.as_bytes(),
    )
    .expect("fixture issuer JWS signs");
    let issuer_jws = format!("{input}.{}", bytes_to_base64url(&signature));
    let digest = Sha256::digest(issuer_jws.as_bytes()).into();
    let disclosures = [&locality, &presented_address, &condition]
        .map(|disclosure| disclosure.encoded().to_owned());
    let holder_proof = build_key_binding_jwt(
        &issuer_jws,
        &disclosures,
        &KeyBindingJwtBuildOptions {
            holder_jwk: &holder_jwk,
            holder_private_key: &TEST_P256_EPHEMERAL_SECRET,
            audience,
            nonce,
            issued_at_unix: OBSERVED_AT,
        },
    )
    .expect("fixture holder proof signs");
    let presentation = serialize_sd_jwt_compact(&issuer_jws, &disclosures)
        .expect("fixture presentation serializes");
    let trust = IssuerTrustFixture {
        issuer: SdJwtIssuerIdentity::new(ISSUER.to_owned()).expect("fixture issuer identifier"),
        issuer_jwk,
        issuer_public_key,
        holder_jwk,
        holder_public_key,
        status_list,
        issuer_key_source,
    };
    (trust, format!("{presentation}{holder_proof}"), digest)
}

#[test]
fn commits_authenticated_sd_jwt_issuer_receipt() {
    use SdJwtIssuerKeySource::{AuthenticatedX509Header, Resolved};

    for (key_source, status_index, expected_status) in [
        (AuthenticatedX509Header, 0, 200),
        (Resolved, 0, 200),
        (AuthenticatedX509Header, 1, 400),
    ] {
        let (trust, compact, issuer_digest) = signed_presentation(status_index, key_source);
        let status_digest: [u8; 32] = Sha256::digest(trust.status_list.as_bytes()).into();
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
        let publication = presentation
            .holder_binding()
            .sd_jwt_status_publication()
            .expect("verified signed status publication");
        assert_eq!(publication.publication_sha256(), &status_digest);
        assert_eq!(publication.checked_at_unix(), OBSERVED_AT);
        assert_eq!(publication.fresh_until_unix(), STATUS_DEADLINE);

        if key_source == Resolved {
            assert!(presentation.holder_binding().sd_jwt_issuer().is_none());
            continue;
        }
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

#[test]
fn retains_exact_disclosure_origins_from_verified_sd_jwt() {
    use ClaimsPathComponent::{All, Index, Name};

    let locality = ClaimsPath(vec![Name("address".into()), Name("locality".into())]);
    let region = ClaimsPath(vec![Name("address".into()), Name("region".into())]);
    let dotted_key = ClaimsPath(vec![Name("address.locality".into())]);
    let postal_code = ClaimsPath(vec![
        Name("addresses".into()),
        Index(1),
        Name("postal_code".into()),
    ]);
    let omitted = ClaimsPath(vec![Name("address".into()), Name("street_address".into())]);
    let condition = ClaimsPath(vec![Name("age_over_18".into())]);
    let claim = |path: &ClaimsPath, values| ClaimQuery {
        id: None,
        path: path.clone(),
        values,
        intent_to_retain: None,
    };
    let (trust, compact, _) = signed_presentation(0, SdJwtIssuerKeySource::Resolved);
    let mut session = session();
    let query = &mut session.dcql_query.credentials[0];
    let query_id = query.id.clone();
    query.claims = Some(vec![
        claim(&locality, None),
        claim(&region, None),
        claim(&postal_code, None),
        claim(&condition, Some(vec![ClaimValue::Boolean(true)])),
    ]);
    let response = AuthorizationResponse::single(
        query_id.clone(),
        vec![PresentationValue::Compact(compact)],
        session.state.clone(),
    )
    .expect("fixture authorization response");
    let options = ResponseValidationOptions {
        holder_binding_verifier: Some(&trust),
    };
    let result =
        diagnose_authorization_response_with_options(&session, &response, OBSERVED_AT, options)
            .expect("issuer and holder signatures, status, and retained query verify");
    assert_eq!(result.verified_presentations().len(), 1);
    let presentation = result
        .verified_presentations()
        .first()
        .expect("verified presentation for the requested credential");
    assert_eq!(presentation.query_id(), &query_id);
    let claims = match presentation.holder_binding().disclosures() {
        VerifiedDisclosureSet::SdJwt(claims) => Some(claims),
        _ => None,
    }
    .expect("authenticated SD-JWT claim tree");
    let payload = claims.as_value();

    // Preserve the full authenticated view for legacy callers and the condition
    // verifier. The release policy below admits only exact, direct disclosures.
    assert_eq!(payload.get("age_over_18"), Some(&json!(true)));
    assert_eq!(payload.get("address.locality"), Some(&json!("Literal Key")));
    assert_eq!(claims.as_value().get("iss"), Some(&json!(ISSUER)));
    assert_eq!(
        process_json_claims_path(payload, &postal_code)
            .expect("processed array position resolves")
            .values(),
        &[&json!("20000")]
    );
    let missing = process_json_claims_path(payload, &omitted).expect_err("street is undisclosed");
    assert_eq!(missing.reason(), DcqlErrorReason::ClaimsPathMismatch);

    for (path, expected) in [
        (&locality, Some(SdJwtClaimOrigin::DirectDisclosure)),
        (&region, Some(SdJwtClaimOrigin::IssuerCleartext)),
        (&dotted_key, Some(SdJwtClaimOrigin::IssuerCleartext)),
        (&postal_code, Some(SdJwtClaimOrigin::AncestorDisclosure)),
        (&condition, Some(SdJwtClaimOrigin::DirectDisclosure)),
        (&omitted, None),
    ] {
        assert_eq!(claims.sd_jwt_claim_origin(path), Ok(expected));
    }
    let reveal_paths = [&locality, &region, &postal_code, &omitted];
    let released = reveal_paths.map(|path| {
        claims
            .directly_disclosed_sd_jwt_value(path)
            .expect("exact authorized path")
    });
    assert_eq!(released, [Some(&json!("Example City")), None, None, None]);
    for invalid in [
        ClaimsPath(vec![Name("addresses".into()), All]),
        ClaimsPath(vec![Name("addresses".into()), Index(1)]),
    ] {
        assert_eq!(
            claims
                .directly_disclosed_sd_jwt_value(&invalid)
                .expect_err("only exact scalar values are released")
                .reason(),
            VerifierErrorReason::InvalidBinding
        );
    }

    session.dcql_query.credentials[0].claims = Some(vec![claim(&omitted, None)]);
    let rejected =
        diagnose_authorization_response_with_options(&session, &response, OBSERVED_AT, options)
            .expect_err("the response omits a required nested claim");
    assert_eq!(rejected.reason(), VerifierErrorReason::VpTokenQueryMismatch);
}

#[path = "verify_digital_credential_tests.rs"]
mod digital_credential;
