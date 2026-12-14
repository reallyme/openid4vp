// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_cose::{
    cose_key_from_signature_public_bytes, cose_key_to_vec, CoseSignatureAlgorithm,
};
use reallyme_crypto::core::{Algorithm, CryptoError, RngOutputKind};
use reallyme_crypto::csprng::{OsSecureRandom, SecureRandom};
use reallyme_crypto::ed25519::generate_ed25519_keypair_from_seed;
use reallyme_crypto::jwk::{ed25519_public_key_to_jwk, p256_public_key_to_jwk, Jwk, JwkOptions};
use reallyme_crypto::p256::generate_p256_keypair_from_secret_key;
use reallyme_jose::jwe::{
    decrypt_compact_jwe_bytes, encrypt_compact_jwe_bytes, CompactJweEncryptRequest,
    CompactJwePolicy, JweContentEncryptionAlgorithm, P256EcdhEsJweKeyEncryptor,
    P256EcdhEsJweKeyResolver,
};
use reallyme_jose::jwt::{
    decode_verify_jwt_signature_only_with_header_validation, encode_signed_jwt_with_header_options,
    JwtHeaderEncodeOptions, JwtHeaderValidationOptions,
};
use reallyme_mdoc::issue::build_mso_mdoc_with_random;
use reallyme_mdoc::{
    build_mdoc_device_response_cbor, verify_mdoc_device_response, BuildMdocDeviceResponseInput,
    CoseDeviceAuthSigner, CoseIssuerAuthSigner, MdocElement, MdocIssueConfig, ValidityInfo,
};
use reallyme_openid4vp_dc_api::{
    build_redirect_handover_digest, build_redirect_session_transcript,
    CanonicalMdocHandoverCborEncoder, OpenId4VpRedirectHandover,
};
use reallyme_openid4vp_dcql::{CredentialFormat, CredentialQuery, DcqlQuery, QueryId};
use reallyme_openid4vp_types::{
    canonical_authorization_response_bytes, AuthorizationRequestObject, AuthorizationResponse,
    ClientIdentifier, ClientMetadata, PresentationValue, ResponseMode, ResponseType,
    TransactionData, TransactionDataHash,
};
use reallyme_sd_jwt::{
    build_key_binding_jwt, serialize_sd_jwt_compact, verify_sd_jwt, KeyBindingJwtBuildOptions,
    KeyBindingVerificationOptions, SdJwtReceiptJwk, SdJwtVerificationOptions,
};
use serde_json::{json, Map};

pub(super) const ISSUED_AT: u64 = 1_700_000_000;
pub(super) const AUDIENCE: &str = "x509_san_dns:verifier.example";
pub(super) const VCT: &str = "https://credentials.example.com/identity_credential";
pub(super) const ISSUER: &str = "https://issuer.example";
pub(super) const PID: &str = "pid";
pub(super) const MDL_NONCE: &str = "mdoc-nonce-0001";
pub(super) const MDL_RESPONSE_URI: &str = "https://verifier.example/direct_post/session-3";
pub(super) const SIGNED_REQUEST_VERIFIER: &str =
    "decentralized_identifier:did:example:fixture-verifier";
const REQUEST_OBJECT_TYPE: &str = "oauth-authz-req+jwt";
const ENCRYPTION_KEY_ID: &str = "fixture-response-key";
const RECIPIENT_SCALAR: [u8; 32] = [0x52; 32];

pub(super) fn fixture_query() -> DcqlQuery {
    DcqlQuery {
        credentials: vec![CredentialQuery {
            id: QueryId::parse(PID).expect("parse the fixture query identifier"),
            format: CredentialFormat::new(CredentialFormat::DC_SD_JWT.to_owned())
                .expect("parse the fixture credential format"),
            multiple: false,
            meta: Map::from_iter([("vct_values".to_owned(), json!([VCT]))]),
            trusted_authorities: None,
            require_cryptographic_holder_binding: true,
            claims: None,
            claim_sets: None,
        }],
        credential_sets: None,
    }
}

pub(super) fn request(mode: ResponseMode) -> AuthorizationRequestObject {
    let dc_api = matches!(mode, ResponseMode::DcApi | ResponseMode::DcApiJwt);
    AuthorizationRequestObject {
        client_id: Some(ClientIdentifier::parse(AUDIENCE).expect("parse the fixture verifier ID")),
        response_type: ResponseType::VpToken,
        response_mode: Some(mode),
        response_uri: (!dc_api).then(|| "https://verifier.example/response".to_owned()),
        redirect_uri: None,
        nonce: "fixture-nonce-0001".to_owned(),
        wallet_nonce: None,
        state: (!dc_api).then(|| "fixture-state-0001".to_owned()),
        dcql_query: fixture_query(),
        transaction_data: None,
        client_metadata: None,
        client_metadata_uri: None,
        verifier_info: None,
        expected_origins: None,
        iss: (!dc_api).then(|| AUDIENCE.to_owned()),
        aud: (!dc_api).then(|| vec!["openid4vp://".to_owned()]),
        iat: (!dc_api).then_some(ISSUED_AT),
        exp: (!dc_api).then_some(ISSUED_AT + 120),
    }
}

pub(super) fn signed_browser_request(origin: &str, nonce: &str) -> AuthorizationRequestObject {
    let mut request = request(ResponseMode::DcApiJwt);
    set_verifier(&mut request, SIGNED_REQUEST_VERIFIER);
    request.expected_origins = Some(vec![origin.to_owned()]);
    request.nonce = nonce.to_owned();
    request.aud = Some(vec!["openid4vp://".to_owned()]);
    request.iat = Some(ISSUED_AT);
    request.exp = Some(ISSUED_AT + 120);
    request.client_metadata = Some(encryption_metadata());
    request
}

pub(super) fn set_verifier(request: &mut AuthorizationRequestObject, audience: &str) {
    request.client_id = Some(ClientIdentifier::parse(audience).expect("parse fixture verifier ID"));
    request.iss = Some(audience.to_owned());
}

pub(super) fn sign_request(request: &AuthorizationRequestObject) -> String {
    let (public, private) = generate_ed25519_keypair_from_seed(&[0x59; 32])
        .expect("derive the synthetic request signer");
    let jwk = public_jwk(&public);
    let signed = encode_signed_jwt_with_header_options(
        request,
        &jwk,
        &private,
        &JwtHeaderEncodeOptions::new(Some(REQUEST_OBJECT_TYPE.to_owned())),
    )
    .expect("sign the synthetic request");
    let verified: AuthorizationRequestObject =
        decode_verify_jwt_signature_only_with_header_validation(
            &signed,
            &jwk,
            &public,
            &JwtHeaderValidationOptions::new(false, false, &[REQUEST_OBJECT_TYPE]),
        )
        .expect("verify the exact signed request");
    assert_eq!(&verified, request);
    signed
}

pub(super) fn encryption_metadata() -> ClientMetadata {
    let (public_key, _) = generate_p256_keypair_from_secret_key(&RECIPIENT_SCALAR)
        .expect("derive the synthetic response key");
    let mut jwk = p256_public_key_to_jwk(
        &public_key,
        JwkOptions {
            kid: Some(ENCRYPTION_KEY_ID.to_owned()),
            ..JwkOptions::default()
        },
    )
    .expect("encode the synthetic public response key");
    jwk.alg = Some("ECDH-ES".to_owned());
    jwk.use_ = Some("enc".to_owned());
    ClientMetadata {
        raw: json!({
            "jwks": { "keys": [jwk] },
            "vp_formats_supported": { "dc+sd-jwt": {
                "sd-jwt_alg_values": ["EdDSA"],
                "kb-jwt_alg_values": ["EdDSA"],
            } },
            "encrypted_response_enc_values_supported": ["A128GCM"],
        }),
    }
}

pub(super) fn encrypted_response(
    response: &AuthorizationResponse,
    existing: Option<&str>,
) -> String {
    let plaintext =
        canonical_authorization_response_bytes(response).expect("encode the response payload");
    let (public, private) = generate_p256_keypair_from_secret_key(&RECIPIENT_SCALAR)
        .expect("derive the synthetic response key");
    // The production encryptor selects a fresh ephemeral key. Regeneration
    // creates fresh ciphertext and check mode authenticates the checked-in
    // ciphertext against the independently generated protocol payload.
    let compact = match existing {
        Some(compact) => compact.to_owned(),
        None => encrypt_compact_jwe_bytes(
            &CompactJweEncryptRequest::new(&plaintext, JweContentEncryptionAlgorithm::A128Gcm)
                .with_kid(ENCRYPTION_KEY_ID)
                .with_cty("json"),
            &mut P256EcdhEsJweKeyEncryptor::new(&public),
            &mut OsSecureRandom,
        )
        .expect("encrypt the synthetic response"),
    };
    let decrypted = decrypt_compact_jwe_bytes(
        &compact,
        &CompactJwePolicy::openid4vp_direct_post_jwt().with_expected_kid(ENCRYPTION_KEY_ID),
        &P256EcdhEsJweKeyResolver::new(&private),
    )
    .expect("authenticate the synthetic response");
    assert!(decrypted.as_slice() == plaintext.as_slice());
    compact
}

pub(super) fn response(request: &AuthorizationRequestObject) -> AuthorizationResponse {
    let audience = request
        .expected_origins
        .as_deref()
        .and_then(|origins| origins.first())
        .map_or_else(
            || {
                request
                    .client_id
                    .as_ref()
                    .map_or_else(|| AUDIENCE.to_owned(), ClientIdentifier::to_wire_value)
            },
            |origin| format!("origin:{origin}"),
        );
    AuthorizationResponse::single(
        QueryId::parse(PID).expect("parse the fixture query identifier"),
        vec![PresentationValue::Compact(sd_jwt_with_transactions(
            &audience,
            &request.nonce,
            request.transaction_data.as_deref().unwrap_or_default(),
        ))],
        request.state.clone(),
    )
    .expect("build the protocol response from the generated presentation")
}

pub(super) fn public_jwk(public_key: &[u8]) -> Jwk {
    Jwk::Okp(
        ed25519_public_key_to_jwk(
            public_key,
            JwkOptions {
                alg: true,
                use_sig: true,
                ..JwkOptions::default()
            },
        )
        .expect("encode the synthetic public key")
        .into(),
    )
}

pub(super) fn sd_jwt(audience: &str, nonce: &str) -> String {
    sd_jwt_with_transactions(audience, nonce, &[])
}

fn sd_jwt_with_transactions(
    audience: &str,
    nonce: &str,
    transactions: &[TransactionData],
) -> String {
    // Public fixture seeds make signatures reproducible. The private keys
    // are zeroized by Crypto and never serialized into the repository.
    let (issuer_public, issuer_private) =
        generate_ed25519_keypair_from_seed(&[0x19; 32]).expect("derive the fixture issuer key");
    let (holder_public, holder_private) =
        generate_ed25519_keypair_from_seed(&[0x23; 32]).expect("derive the fixture holder key");
    let holder_jwk = public_jwk(&holder_public);
    let issuer_claims = json!({
        "iss": ISSUER,
        "vct": VCT,
        "iat": ISSUED_AT,
        "exp": ISSUED_AT + 120,
        "_sd_alg": "sha-256",
        "cnf": { "jwk": holder_jwk },
        "given_name": "Fixture",
        "family_name": "Holder",
        "age_over_18": true,
        "birth_date": "1990-05-20"
    });
    let issuer_jwt = encode_signed_jwt_with_header_options(
        &issuer_claims,
        &public_jwk(&issuer_public),
        &issuer_private,
        &JwtHeaderEncodeOptions::new(Some("dc+sd-jwt".to_owned())),
    )
    .expect("sign the fixture credential");
    let holder_receipt_jwk = receipt_jwk(&holder_jwk);
    let mut holder_proof = build_key_binding_jwt(
        &issuer_jwt,
        &[],
        &KeyBindingJwtBuildOptions {
            holder_jwk: &holder_receipt_jwk,
            holder_private_key: &holder_private,
            audience,
            nonce,
            issued_at_unix: ISSUED_AT,
        },
    )
    .expect("sign the fixture Holder Binding JWT");
    if !transactions.is_empty() {
        let mut claims: serde_json::Value =
            decode_verify_jwt_signature_only_with_header_validation(
                &holder_proof,
                &holder_jwk,
                &holder_public,
                &JwtHeaderValidationOptions::new(false, false, &["kb+jwt"]),
            )
            .expect("verify the SSI-produced proof before adding OpenID4VP transaction claims");
        let digests: Vec<_> = transactions
            .iter()
            .map(|data| {
                let digest = TransactionDataHash::sha256_transaction_data(data)
                    .expect("hash the exact transaction data");
                reallyme_codec::base64url::bytes_to_base64url(&digest.digest)
            })
            .collect();
        claims["transaction_data_hashes"] = json!(digests);
        claims["transaction_data_hashes_alg"] = json!("sha-256");
        holder_proof = encode_signed_jwt_with_header_options(
            &claims,
            &holder_jwk,
            &holder_private,
            &JwtHeaderEncodeOptions::new(Some("kb+jwt".to_owned())),
        )
        .expect("sign the transaction-aware fixture proof");
    }
    let mut compact =
        serialize_sd_jwt_compact(&issuer_jwt, &[]).expect("serialize the fixture issuer envelope");
    compact.push_str(&holder_proof);
    let now_unix = ISSUED_AT + 1;
    let mut verification = SdJwtVerificationOptions::new(now_unix);
    verification.require_key_binding = true;
    verification.key_binding = Some(KeyBindingVerificationOptions {
        holder_jwk: &holder_receipt_jwk,
        holder_public_key: &holder_public,
        expected_audience: audience,
        expected_nonce: nonce,
        now_unix,
        max_future_iat_skew_seconds: 60,
        max_iat_age_seconds: 120,
    });
    verify_sd_jwt(
        &compact,
        &receipt_jwk(&public_jwk(&issuer_public)),
        &issuer_public,
        &verification,
    )
    .expect("the issuer signature and Holder Binding verify before any mutation");
    compact
}

fn receipt_jwk(key: &Jwk) -> SdJwtReceiptJwk {
    serde_json::from_value(serde_json::to_value(key).expect("serialize public JWK"))
        .expect("SSI consumes the same public JWK")
}

// Only one digest ID is allocated for this synthetic document. Keeping
// the source deterministic lets the checked-in CBOR be compared bytewise.
struct FixtureDigestId;

impl SecureRandom for FixtureDigestId {
    fn fill_secure(&mut self, output: &mut [u8], _: RngOutputKind) -> Result<(), CryptoError> {
        output.fill(0x42);
        Ok(())
    }
}

pub(super) struct MdocFixture {
    pub(super) device_response: Vec<u8>,
    pub(super) transcript: Vec<u8>,
    pub(super) digest: [u8; 32],
}

pub(super) fn mdoc() -> MdocFixture {
    let handover = OpenId4VpRedirectHandover {
        client_id: ClientIdentifier::parse(AUDIENCE).expect("parse the mdoc Verifier ID"),
        nonce: MDL_NONCE.to_owned(),
        jwk_thumbprint_sha256: None,
        response_uri: MDL_RESPONSE_URI.to_owned(),
    };
    let encoder = CanonicalMdocHandoverCborEncoder;
    let digest = build_redirect_handover_digest(handover.clone(), &encoder)
        .expect("encode and hash the mdoc handover")
        .digest;
    let transcript = build_redirect_session_transcript(handover, &encoder)
        .expect("encode the mdoc SessionTranscript")
        .as_bytes()
        .to_vec();
    let (issuer_public, issuer_private) =
        generate_p256_keypair_from_secret_key(&[0x31; 32]).expect("derive the mdoc issuer key");
    let (device_public, device_private) =
        generate_p256_keypair_from_secret_key(&[0x32; 32]).expect("derive the mdoc device key");
    let device_key =
        cose_key_from_signature_public_bytes(CoseSignatureAlgorithm::Es256, &device_public)
            .expect("derive the fixture device COSE key");
    let config = MdocIssueConfig::new(
        "org.iso.18013.5.1.mDL",
        ValidityInfo {
            signed: ISSUED_AT,
            valid_from: ISSUED_AT,
            valid_until: ISSUED_AT + 120,
            expected_update: None,
        },
        cose_key_to_vec(&device_key)
            .expect("encode the fixture device key")
            .to_vec(),
    );
    let issuer = CoseIssuerAuthSigner {
        alg: Algorithm::P256,
        private_key: &issuer_private,
        kid: Some(b"fixture-issuer"),
    };
    let (issuer_signed, _) = build_mso_mdoc_with_random(
        &config,
        &[MdocElement {
            namespace: "org.iso.18013.5.1".to_owned(),
            element_identifier: "age_over_18".to_owned(),
            element_value_cbor: vec![0xf5],
            random: vec![0x11; 16],
        }],
        &issuer,
        &mut FixtureDigestId,
    )
    .expect("issue the synthetic mdoc");
    let device_response = build_mdoc_device_response_cbor(
        BuildMdocDeviceResponseInput {
            issuer_signed,
            session_transcript_cbor: transcript.clone(),
            device_name_spaces_cbor: None,
            issuer_namespaces: None,
        },
        &CoseDeviceAuthSigner {
            alg: Algorithm::P256,
            private_key: &device_private,
            kid: None,
        },
    )
    .expect("build and sign the fixture DeviceResponse");
    verify_mdoc_device_response(
        &device_response,
        |_, _| Some(issuer_public.clone()),
        &transcript,
        ISSUED_AT + 1,
    )
    .expect("the complete fixture verifies before any mutation");
    MdocFixture {
        device_response,
        transcript,
        digest,
    }
}
