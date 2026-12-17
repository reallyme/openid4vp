// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#![allow(clippy::expect_used)]

use core::sync::atomic::{AtomicUsize, Ordering};

use reallyme_openid4vp_dc_api::JwsJsonGeneral;
use reallyme_openid4vp_dcql::{CredentialFormat, CredentialQuery, DcqlQuery, QueryId};
use reallyme_openid4vp_types::{
    AuthorizationRequestObject, ClientIdentifier, ClientIdentifierPrefix, ResponseMode,
    ResponseType,
};
use serde_json::Map as JsonMap;
use sha2::{Digest, Sha256};

use crate::{
    verify_multisigned_request_object, verify_signed_request_object, BoundedX509CertificateChain,
    JoseRequestObjectVerification, JoseRequestObjectVerificationResolver,
    JoseSignedRequestObjectVerifier, TrustedX509RequestObjectSigner,
    VerifiedClientIdentifierBinding, VerifiedPlatformOrigin, VerifiedVerifierAttestation,
    WalletAuthorizationRequest, WalletError, WalletErrorReason, WalletInvocationContext,
    X509RequestObjectTrustDecision, X509TrustDecisionContext,
};

use x509_chain_tests::signed_request_object_with_x5c_header;

const TEST_LEAF_CERTIFICATE_DER: &[u8] = b"test";

fn dc_api_invocation() -> WalletInvocationContext {
    WalletInvocationContext::DigitalCredentialsApi(
        VerifiedPlatformOrigin::from_browser_security_context("https://rp.example".to_owned())
            .expect("test origin is valid"),
    )
}

static TEST_P256_SECRET: [u8; 32] = [
    0x21, 0x4f, 0x8b, 0x6c, 0xa2, 0x9d, 0x33, 0x10, 0x95, 0x47, 0x66, 0x12, 0x72, 0x83, 0xaf, 0xee,
    0x0d, 0x19, 0x41, 0x5b, 0x7c, 0x22, 0xd4, 0x39, 0x51, 0x8a, 0xb0, 0x65, 0x2f, 0x91, 0xc3, 0x44,
];
static WRONG_P256_SECRET: [u8; 32] = [
    0x6a, 0x10, 0x45, 0xf2, 0x33, 0x9e, 0x80, 0x12, 0xab, 0x74, 0xc6, 0x28, 0xde, 0x91, 0x07, 0x5b,
    0x49, 0xef, 0x32, 0x18, 0x84, 0x2d, 0xbc, 0x60, 0x13, 0xa5, 0x77, 0xc9, 0x0e, 0x4b, 0x26, 0xd1,
];

struct FixtureKeyResolver {
    calls: AtomicUsize,
    jwk: reallyme_crypto::jwk::Jwk,
    public_key: Vec<u8>,
    verifier_attestation: Option<Result<VerifiedVerifierAttestation, WalletErrorReason>>,
    x509_dns_sans: Option<Vec<String>>,
    x509_leaf_public_key: Option<Vec<u8>>,
    x509_chain_override: Option<BoundedX509CertificateChain>,
}

impl JoseRequestObjectVerificationResolver for FixtureKeyResolver {
    fn resolve_request_object_verification(
        &self,
        _jwt: &str,
        claimed_client_identifier: Option<&ClientIdentifier>,
        x509_chain: Option<&BoundedX509CertificateChain>,
        _now_unix: u64,
    ) -> Result<JoseRequestObjectVerification, WalletError> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        let mut verification =
            JoseRequestObjectVerification::new(self.jwk.clone(), self.public_key.clone());
        if let Some(client_id) = claimed_client_identifier.filter(|client_id| {
            matches!(
                client_id.prefix(),
                ClientIdentifierPrefix::DecentralizedIdentifier
                    | ClientIdentifierPrefix::OpenIdFederation
            )
        }) {
            verification = verification.with_client_identifier_binding(
                VerifiedClientIdentifierBinding::new(client_id.clone(), &self.public_key)?,
            );
        }
        if let Some(attestation) = self.verifier_attestation.as_ref() {
            verification = verification.with_verifier_attestation(match attestation {
                Ok(attestation) => attestation.clone(),
                Err(reason) => return Err(WalletError::new(*reason)),
            });
        }
        if let Some(dns_sans) = self.x509_dns_sans.as_ref() {
            let chain = match self.x509_chain_override.as_ref() {
                Some(chain) => chain.clone(),
                None => x509_chain.cloned().ok_or_else(|| {
                    WalletError::new(WalletErrorReason::MissingX509CertificateChain)
                })?,
            };
            let context = X509TrustDecisionContext::new(1, [1_u8; 32], [2_u8; 32], 10, 20)?;
            let signer = TrustedX509RequestObjectSigner::new(
                chain,
                self.x509_leaf_public_key
                    .clone()
                    .unwrap_or_else(|| self.public_key.clone()),
                dns_sans.clone(),
                context,
            )?;
            verification = verification
                .with_x509_trust_decision(X509RequestObjectTrustDecision::Trusted(signer));
        }
        Ok(verification)
    }
}

fn request(exp: u64, iat: u64) -> AuthorizationRequestObject {
    AuthorizationRequestObject {
        client_id: Some(
            ClientIdentifier::parse("decentralized_identifier:did:example:verifier")
                .expect("test client id is valid"),
        ),
        response_type: ResponseType::VpToken,
        response_mode: Some(ResponseMode::DcApiJwt),
        response_uri: None,
        redirect_uri: None,
        nonce: "0123456789abcdef".to_owned(),
        wallet_nonce: None,
        state: None,
        dcql_query: DcqlQuery {
            credentials: vec![CredentialQuery {
                id: QueryId::parse("pid").expect("test query id is valid"),
                format: CredentialFormat::new(CredentialFormat::MSO_MDOC.to_owned())
                    .expect("test format is valid"),
                multiple: false,
                meta: {
                    let mut meta = JsonMap::new();
                    meta.insert(
                        "doctype_value".to_owned(),
                        serde_json::json!("org.iso.18013.5.1.mDL"),
                    );
                    meta
                },
                trusted_authorities: None,
                require_cryptographic_holder_binding: true,
                claims: None,
                claim_sets: None,
            }],
            credential_sets: None,
        },
        transaction_data: None,
        client_metadata: None,
        client_metadata_uri: None,
        verifier_info: None,
        expected_origins: Some(vec!["https://rp.example".to_owned()]),
        iss: Some("decentralized_identifier:did:example:verifier".to_owned()),
        aud: Some(vec!["wallet".to_owned()]),
        iat: Some(iat),
        exp: Some(exp),
    }
}

fn key_resolver(secret: &[u8; 32]) -> FixtureKeyResolver {
    let (public_key, _secret_key) =
        reallyme_crypto::p256::generate_p256_keypair_from_secret_key(secret)
            .expect("test P-256 key is valid");
    let jwk = reallyme_crypto::jwk::p256_public_key_to_jwk(
        &public_key,
        reallyme_crypto::jwk::JwkOptions {
            alg: true,
            use_sig: true,
            use_enc: false,
            kid: Some("verifier-key-1".to_owned()),
        },
    )
    .expect("test JWK is valid");
    FixtureKeyResolver {
        calls: AtomicUsize::new(0),
        jwk: reallyme_crypto::jwk::Jwk::Ec(jwk),
        public_key,
        verifier_attestation: None,
        x509_dns_sans: None,
        x509_leaf_public_key: None,
        x509_chain_override: None,
    }
}

fn key_resolver_with_attestation(
    verifier_attestation: Result<VerifiedVerifierAttestation, WalletErrorReason>,
) -> FixtureKeyResolver {
    let mut resolver = key_resolver(&TEST_P256_SECRET);
    resolver.verifier_attestation = Some(verifier_attestation);
    resolver
}

fn test_public_key() -> Vec<u8> {
    key_resolver(&TEST_P256_SECRET).public_key
}

fn verifier(resolver: FixtureKeyResolver) -> JoseSignedRequestObjectVerifier<FixtureKeyResolver> {
    JoseSignedRequestObjectVerifier::new(resolver, "wallet".to_owned())
}

fn signed_request_object() -> String {
    signed_request_object_for(&request(20, 10))
}

fn signed_request_object_for(request: &AuthorizationRequestObject) -> String {
    signed_request_object_for_typ(request, Some("oauth-authz-req+jwt".to_owned()))
}

fn signed_request_object_for_typ(
    request: &AuthorizationRequestObject,
    typ: Option<String>,
) -> String {
    let resolver = key_resolver(&TEST_P256_SECRET);
    reallyme_jose::jwt::encode_signed_jwt_with_header_options(
        request,
        &resolver.jwk,
        &TEST_P256_SECRET,
        &reallyme_jose::jwt::JwtHeaderEncodeOptions::new(typ),
    )
    .expect("test request object signs")
}

fn signed_request_object_with_embedded_jwk_header() -> String {
    let resolver = key_resolver(&TEST_P256_SECRET);
    let header = serde_json::json!({
        "alg": "ES256",
        "typ": "oauth-authz-req+jwt",
        "kid": "verifier-key-1",
        "jwk": resolver.jwk,
    });
    let protected = reallyme_codec::base64url::bytes_to_base64url(
        &serde_json::to_vec(&header).expect("test JOSE header serializes"),
    );
    let payload = reallyme_codec::base64url::bytes_to_base64url(
        &serde_json::to_vec(&request(20, 10)).expect("test request serializes"),
    );
    let signing_input = format!("{protected}.{payload}");
    let signature = reallyme_jose::jws::suites::es256::sign_p256_jose_prehash(
        &TEST_P256_SECRET,
        signing_input.as_bytes(),
    )
    .expect("test request signs");
    let encoded_signature = reallyme_codec::base64url::bytes_to_base64url(&signature);
    format!("{signing_input}.{encoded_signature}")
}

fn x509_hash_request() -> AuthorizationRequestObject {
    let digest = Sha256::digest(TEST_LEAF_CERTIFICATE_DER);
    let encoded_hash = reallyme_codec::base64url::bytes_to_base64url(&digest);
    let mut client_id = "x509_hash:".to_owned();
    client_id.push_str(&encoded_hash);
    let mut request = request(20, 10);
    request.client_id =
        Some(ClientIdentifier::parse(&client_id).expect("test x509 client id is valid"));
    request.iss = Some(client_id);
    request
}

fn signed_request_object_with_header_bytes(
    request: &AuthorizationRequestObject,
    header: &[u8],
) -> String {
    let protected = reallyme_codec::base64url::bytes_to_base64url(header);
    let payload = reallyme_codec::base64url::bytes_to_base64url(
        &serde_json::to_vec(request).expect("test request serializes"),
    );
    let signing_input = format!("{protected}.{payload}");
    let signature = reallyme_jose::jws::suites::es256::sign_p256_jose_prehash(
        &TEST_P256_SECRET,
        signing_input.as_bytes(),
    )
    .expect("test request signs");
    let encoded_signature = reallyme_codec::base64url::bytes_to_base64url(&signature);
    format!("{signing_input}.{encoded_signature}")
}

fn multisigned_request_object_with_one_invalid_signature() -> Vec<u8> {
    let mut request = x509_hash_request();
    let client_id = request
        .client_id
        .as_ref()
        .expect("test request has a client identifier")
        .to_wire_value();
    request.client_id = None;
    let header = serde_json::json!({
        "alg": "ES256",
        "typ": "oauth-authz-req+jwt",
        "kid": "verifier-key-1",
        "client_id": client_id,
        "x5c": ["dGVzdA=="],
        "verifier_info": [{
            "format": "registration_cert",
            "data": "Y2VydGlmaWNhdGU"
        }],
    });
    let protected = reallyme_codec::base64url::bytes_to_base64url(
        &serde_json::to_vec(&header).expect("test JOSE header serializes"),
    );
    let payload = reallyme_codec::base64url::bytes_to_base64url(
        &serde_json::to_vec(&request).expect("test request serializes"),
    );
    let signing_input = format!("{protected}.{payload}");
    let signature = reallyme_jose::jws::suites::es256::sign_p256_jose_prehash(
        &TEST_P256_SECRET,
        signing_input.as_bytes(),
    )
    .expect("test request signs");
    let encoded_signature = reallyme_codec::base64url::bytes_to_base64url(&signature);
    serde_json::to_vec(&serde_json::json!({
        "payload": payload,
        "signatures": [
            {
                "protected": protected,
                "signature": "aW52YWxpZA"
            },
            {
                "protected": protected,
                "signature": encoded_signature
            }
        ]
    }))
    .expect("test JWS JSON serializes")
}

fn verifier_attestation_request() -> AuthorizationRequestObject {
    let mut request = request(20, 10);
    request.client_id = Some(
        ClientIdentifier::parse("verifier_attestation:verifier.example")
            .expect("test verifier attestation client id is valid"),
    );
    request.iss = Some("verifier_attestation:verifier.example".to_owned());
    request.response_mode = Some(ResponseMode::FormPost);
    request.redirect_uri = Some("https://verifier.example/cb".to_owned());
    request.expected_origins = None;
    request
}

#[test]
fn verifies_signed_request_object_with_jose() {
    let jwt = signed_request_object();
    let resolver = key_resolver(&TEST_P256_SECRET);
    let signing_key_sha256: [u8; 32] = Sha256::digest(&resolver.public_key).into();
    let verifier = verifier(resolver);
    let verified = verify_signed_request_object(&verifier, &jwt, &dc_api_invocation(), 11)
        .expect("signed Request Object verifies");

    assert_eq!(verified.request().nonce, "0123456789abcdef");
    let signer = verified
        .did_request_signer()
        .expect("authenticated DID signer");
    assert_eq!(
        signer.client_id(),
        verified
            .request()
            .client_id
            .as_ref()
            .expect("signed client ID")
    );
    assert_eq!(signer.verification_key_sha256(), &signing_key_sha256);
}

#[test]
fn rejects_signed_request_object_with_wrong_key() {
    let jwt = signed_request_object();
    let verifier = verifier(key_resolver(&WRONG_P256_SECRET));
    let err = verify_signed_request_object(&verifier, &jwt, &dc_api_invocation(), 11)
        .expect_err("wrong key must not verify");

    assert_eq!(
        err.reason(),
        WalletErrorReason::InvalidRequestObjectSignature
    );
}

#[test]
fn rejects_signed_request_object_for_another_wallet_audience() {
    let jwt = signed_request_object();
    let verifier = JoseSignedRequestObjectVerifier::new(
        key_resolver(&TEST_P256_SECRET),
        "another-wallet".to_owned(),
    );
    let err = verify_signed_request_object(&verifier, &jwt, &dc_api_invocation(), 11)
        .expect_err("a Request Object for another wallet must not verify");

    assert_eq!(err.reason(), WalletErrorReason::InvalidRequestObject);
}

#[test]
fn rejects_signed_request_object_without_typ() {
    let jwt = signed_request_object_for_typ(&request(20, 10), None);
    let verifier = verifier(key_resolver(&TEST_P256_SECRET));
    let err = verify_signed_request_object(&verifier, &jwt, &dc_api_invocation(), 11)
        .expect_err("missing typ is rejected");

    assert_eq!(err.reason(), WalletErrorReason::InvalidRequestObject);
    assert_eq!(verifier.resolver.calls.load(Ordering::Relaxed), 0);
}

#[test]
fn rejects_signed_request_object_with_generic_jwt_typ() {
    let jwt = signed_request_object_for_typ(&request(20, 10), Some("JWT".to_owned()));
    let verifier = verifier(key_resolver(&TEST_P256_SECRET));
    let err = verify_signed_request_object(&verifier, &jwt, &dc_api_invocation(), 11)
        .expect_err("generic JWT typ is rejected");

    assert_eq!(err.reason(), WalletErrorReason::InvalidRequestObject);
    assert_eq!(verifier.resolver.calls.load(Ordering::Relaxed), 0);
}

#[test]
fn rejects_malformed_request_object_types_before_resolver_use() {
    let request = request(20, 10);
    let verifier = verifier(key_resolver(&TEST_P256_SECRET));
    let headers: &[&[u8]] = &[
        br#"{"alg":"ES256","kid":"verifier-key-1","typ":null}"#,
        br#"{"alg":"ES256","kid":"verifier-key-1","typ":42}"#,
        br#"{"alg":"ES256","kid":"verifier-key-1","typ":"oauth-authz-req+jwt;charset=utf-8"}"#,
        br#"{"alg":"ES256","kid":"verifier-key-1","typ":"oauth-authz-req+jwt","typ":"oauth-authz-req+jwt"}"#,
    ];

    for header in headers {
        let jwt = signed_request_object_with_header_bytes(&request, header);
        let err = verify_signed_request_object(&verifier, &jwt, &dc_api_invocation(), 11)
            .expect_err("malformed typ is rejected");

        assert_eq!(err.reason(), WalletErrorReason::InvalidRequestObject);
        assert_eq!(verifier.resolver.calls.load(Ordering::Relaxed), 0);
    }
}

#[test]
fn accepts_request_object_types_supported_by_jose() {
    let request = request(20, 10);

    for typ in [
        "oauth-authz-req+jwt",
        "APPLICATION/OAuth-Authz-Req+JWT",
        "oauth-authz-req+jwt; ",
    ] {
        let jwt = signed_request_object_for_typ(&request, Some(typ.to_owned()));
        let verifier = verifier(key_resolver(&TEST_P256_SECRET));

        verify_signed_request_object(&verifier, &jwt, &dc_api_invocation(), 11)
            .expect("a JOSE-equivalent Request Object type is accepted");
        assert_eq!(verifier.resolver.calls.load(Ordering::Relaxed), 1);
    }
}

#[test]
fn rejects_signed_request_object_with_embedded_jwk_header() {
    let jwt = signed_request_object_with_embedded_jwk_header();
    let verifier = verifier(key_resolver(&TEST_P256_SECRET));
    let err = verify_signed_request_object(&verifier, &jwt, &dc_api_invocation(), 11)
        .expect_err("embedded JOSE keys must not be trusted by the wallet verifier");

    assert_eq!(err.reason(), WalletErrorReason::InvalidRequestObject);
}

#[test]
fn rejects_remote_or_critical_jose_key_selection_headers() {
    let request = request(20, 10);
    for forbidden_member in [
        serde_json::json!({"jku": "https://attacker.example/jwks.json"}),
        serde_json::json!({"x5u": "https://attacker.example/chain.pem"}),
        serde_json::json!({"crit": ["attacker-extension"]}),
    ] {
        let mut header = serde_json::json!({
            "alg": "ES256",
            "typ": "oauth-authz-req+jwt",
            "kid": "verifier-key-1",
        });
        let header_object = header
            .as_object_mut()
            .expect("test header literal is an object");
        let forbidden_object = forbidden_member
            .as_object()
            .expect("test forbidden-member literal is an object");
        for (name, value) in forbidden_object {
            header_object.insert(name.clone(), value.clone());
        }
        let encoded = serde_json::to_vec(&header).expect("test header serializes");
        let jwt = signed_request_object_with_header_bytes(&request, &encoded);
        let error = verify_signed_request_object(
            &verifier(key_resolver(&TEST_P256_SECRET)),
            &jwt,
            &dc_api_invocation(),
            11,
        )
        .expect_err("remote and critical JOSE selectors are rejected");
        assert_eq!(error.reason(), WalletErrorReason::InvalidRequestObject);
    }
}

#[test]
fn accepts_x509_request_with_x5c_and_matching_certificate_evidence() {
    let mut request = x509_hash_request();
    request.verifier_info = Some(vec![reallyme_openid4vp_types::VerifierInfoEntry::try_new(
        "registration_cert".to_owned(),
        serde_json::json!("signed-registration"),
        None,
    )
    .expect("bounded attestation fixture")]);
    let jwt = signed_request_object_with_x5c_header(&request);
    let mut resolver = key_resolver(&TEST_P256_SECRET);
    resolver.x509_dns_sans = Some(Vec::new());

    let verified =
        verify_signed_request_object(&verifier(resolver), &jwt, &dc_api_invocation(), 11)
            .expect("x509 Request Object with matching x5c evidence verifies");

    assert_eq!(verified.request().nonce, "0123456789abcdef");
    assert_eq!(
        verified.request().verifier_info.as_ref().map(Vec::len),
        Some(1)
    );
    assert!(verified.did_request_signer().is_none());
    let signer = verified
        .x509_request_signer()
        .expect("X.509 signer provenance survives verification");
    let expected_signer_digest: [u8; 32] = Sha256::digest(TEST_LEAF_CERTIFICATE_DER).into();
    assert_eq!(signer.leaf_certificate_sha256(), &expected_signer_digest);
    assert_eq!(
        signer.certificate_chain().leaf_der(),
        TEST_LEAF_CERTIFICATE_DER
    );
    assert_eq!(signer.certificate_chain().certificates_der().len(), 1);
}

#[test]
fn accepts_multisigned_x509_request_when_one_signature_is_valid() {
    let general_jws = multisigned_request_object_with_one_invalid_signature();
    let general_jws = JwsJsonGeneral::from_json(&general_jws).expect("test JWS JSON is valid");
    let mut resolver = key_resolver(&TEST_P256_SECRET);
    resolver.x509_dns_sans = Some(Vec::new());

    let verified = verify_multisigned_request_object(
        &verifier(resolver),
        &general_jws,
        &dc_api_invocation(),
        11,
    )
    .expect("one valid X.509 signature accepts the multi-signed request");

    assert_eq!(
        verified
            .request()
            .client_id
            .as_ref()
            .map(ClientIdentifier::prefix),
        Some(ClientIdentifierPrefix::X509Hash)
    );
    assert_eq!(
        verified
            .request()
            .verifier_info
            .as_ref()
            .and_then(|entries| entries.first())
            .map(reallyme_openid4vp_types::VerifierInfoEntry::format),
        Some("registration_cert")
    );
}

#[test]
fn rejects_non_x509_request_with_x5c_header() {
    let jwt = signed_request_object_with_x5c_header(&request(20, 10));
    let verifier = verifier(key_resolver(&TEST_P256_SECRET));

    let err = verify_signed_request_object(&verifier, &jwt, &dc_api_invocation(), 11)
        .expect_err("x5c is valid only for an X.509 client identifier");

    assert_eq!(err.reason(), WalletErrorReason::InvalidRequestObject);
}

#[test]
fn rejects_x509_request_when_resolver_omits_trust_decision() {
    let request = x509_hash_request();
    let jwt = signed_request_object_with_x5c_header(&request);
    let verifier = verifier(key_resolver(&TEST_P256_SECRET));

    let err = verify_signed_request_object(&verifier, &jwt, &dc_api_invocation(), 11)
        .expect_err("an x5c chain without a trust decision is indeterminate");

    assert_eq!(
        err.reason(),
        WalletErrorReason::X509TrustEvidenceUnavailable
    );
}

#[test]
fn rejects_x509_request_without_x5c_header() {
    let request = x509_hash_request();
    let jwt = signed_request_object_for(&request);
    let mut resolver = key_resolver(&TEST_P256_SECRET);
    resolver.x509_dns_sans = Some(Vec::new());

    let err = verify_signed_request_object(&verifier(resolver), &jwt, &dc_api_invocation(), 11)
        .expect_err("an X.509 client identifier requires an x5c header");

    assert_eq!(err.reason(), WalletErrorReason::MissingX509CertificateChain);
}

#[test]
fn rejects_malformed_and_oversized_x5c_headers_before_trust_resolution() {
    let request = x509_hash_request();
    let invalid_base64 = serde_json::json!({
        "alg": "ES256",
        "typ": "oauth-authz-req+jwt",
        "kid": "verifier-key-1",
        "x5c": ["not base64"],
    });
    let too_many = serde_json::json!({
        "alg": "ES256",
        "typ": "oauth-authz-req+jwt",
        "kid": "verifier-key-1",
        "x5c": vec!["dGVzdA=="; crate::MAX_X509_CHAIN_CERTIFICATES + 1],
    });
    let encoded_certificate_too_large = serde_json::json!({
        "alg": "ES256",
        "typ": "oauth-authz-req+jwt",
        "kid": "verifier-key-1",
        "x5c": ["A".repeat(super::header::MAX_X509_CERTIFICATE_BASE64_BYTES + 1)],
    });
    let malformed_after_valid_certificate = serde_json::json!({
        "alg": "ES256",
        "typ": "oauth-authz-req+jwt",
        "kid": "verifier-key-1",
        "x5c": ["dGVzdA==", "not base64"],
    });
    for header in [
        invalid_base64,
        too_many,
        encoded_certificate_too_large,
        malformed_after_valid_certificate,
    ] {
        let encoded = serde_json::to_vec(&header).expect("test header serializes");
        let jwt = signed_request_object_with_header_bytes(&request, &encoded);
        let err = verify_signed_request_object(
            &verifier(key_resolver(&TEST_P256_SECRET)),
            &jwt,
            &dc_api_invocation(),
            11,
        )
        .expect_err("malformed x5c is rejected");
        assert_eq!(
            err.reason(),
            WalletErrorReason::MalformedX509CertificateChain
        );
    }
}

#[test]
fn rejects_oversized_and_non_compact_jws_before_resolver_use() {
    let verifier = verifier(key_resolver(&TEST_P256_SECRET));
    let oversized = "a".repeat(super::header::MAX_SIGNED_REQUEST_OBJECT_BYTES + 1);
    let oversized_error =
        verify_signed_request_object(&verifier, &oversized, &dc_api_invocation(), 11)
            .expect_err("oversized compact JWS is rejected");
    assert_eq!(
        oversized_error.reason(),
        WalletErrorReason::RequestObjectTooLarge
    );

    for malformed in ["header.payload", "header..signature", "a.b.c.d"] {
        let error = verify_signed_request_object(&verifier, malformed, &dc_api_invocation(), 11)
            .expect_err("malformed compact JWS is rejected");
        assert_eq!(error.reason(), WalletErrorReason::InvalidRequestObject);
    }
}

#[test]
fn rejects_duplicate_x5c_header_members_before_resolver_use() {
    let request = x509_hash_request();
    let header = br#"{"alg":"ES256","typ":"oauth-authz-req+jwt","kid":"verifier-key-1","x5c":["dGVzdA=="],"x5c":["dGVzdA=="]}"#;
    let jwt = signed_request_object_with_header_bytes(&request, header);

    let err = verify_signed_request_object(
        &verifier(key_resolver(&TEST_P256_SECRET)),
        &jwt,
        &dc_api_invocation(),
        11,
    )
    .expect_err("duplicate security header is rejected");
    assert_eq!(err.reason(), WalletErrorReason::InvalidRequestObject);
}

#[test]
fn rejects_trust_result_bound_to_a_different_leaf_key_or_chain() {
    let request = x509_hash_request();
    let jwt = signed_request_object_with_x5c_header(&request);

    let mut wrong_key = key_resolver(&TEST_P256_SECRET);
    wrong_key.x509_dns_sans = Some(Vec::new());
    wrong_key.x509_leaf_public_key = Some(b"different leaf key".to_vec());
    let err = verify_signed_request_object(&verifier(wrong_key), &jwt, &dc_api_invocation(), 11)
        .expect_err("trust evidence for a different leaf key is rejected");
    assert_eq!(err.reason(), WalletErrorReason::X509LeafKeyMismatch);

    let mut wrong_chain = key_resolver(&TEST_P256_SECRET);
    wrong_chain.x509_dns_sans = Some(Vec::new());
    wrong_chain.x509_chain_override = Some(
        BoundedX509CertificateChain::new(vec![b"other leaf".to_vec()])
            .expect("bounded alternate chain"),
    );
    let err = verify_signed_request_object(&verifier(wrong_chain), &jwt, &dc_api_invocation(), 11)
        .expect_err("trust evidence for a different x5c chain is rejected");
    assert_eq!(err.reason(), WalletErrorReason::X509LeafKeyMismatch);
}

#[test]
fn accepts_verifier_attestation_evidence_from_jose_resolver() {
    let jwt = signed_request_object_for(&verifier_attestation_request());
    let attestation = VerifiedVerifierAttestation::new(
        "verifier.example".to_owned(),
        Some(vec!["https://verifier.example/cb".to_owned()]),
        test_public_key(),
        100,
    )
    .expect("test attestation evidence is valid");
    let verifier = verifier(key_resolver_with_attestation(Ok(attestation)));

    let verified = verify_signed_request_object(
        &verifier,
        &jwt,
        &WalletInvocationContext::ProtocolTransport,
        11,
    )
    .expect("host-verified attestation evidence is accepted");

    assert_eq!(
        verified
            .request()
            .client_id
            .as_ref()
            .map(ClientIdentifier::prefix),
        Some(ClientIdentifierPrefix::VerifierAttestation)
    );
}

#[path = "verify_signed_request_object_attestation_tests.rs"]
mod attestation_tests;
#[path = "verify_signed_request_object_signing_key_tests.rs"]
mod signing_key_tests;
#[path = "verify_signed_request_object_temporal_tests.rs"]
mod temporal_tests;
#[path = "verify_signed_request_object_x509_chain_tests.rs"]
mod x509_chain_tests;

#[test]
fn static_discovery_audience_works_without_an_id_token() {
    const STATIC_AUDIENCE: &str = "https://self-issued.me/v2";
    let verifier = JoseSignedRequestObjectVerifier::new(
        key_resolver(&TEST_P256_SECRET),
        STATIC_AUDIENCE.to_owned(),
    );
    for audience in [STATIC_AUDIENCE, "https://self-issued.me/v2/", "wallet"] {
        let mut object = request(20, 10);
        object.aud = Some(vec![audience.to_owned()]);
        let signed = signed_request_object_for(&object);
        let result = verify_signed_request_object(&verifier, &signed, &dc_api_invocation(), 11);
        if audience == STATIC_AUDIENCE {
            result.expect("the static audience is independent of SIOPv2");
        } else {
            assert_eq!(
                result.expect_err("exact audience is required").reason(),
                WalletErrorReason::InvalidRequestObject
            );
        }
    }
}

#[path = "authenticated_rejection_tests.rs"]
mod authenticated_rejection_tests;
