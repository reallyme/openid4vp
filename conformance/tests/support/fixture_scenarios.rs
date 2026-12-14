// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_openid4vp_dc_api::{
    DcApiProtocol, DcApiRequestKind, DigitalCredentialGetRequest,
    EncryptedDcApiAuthorizationResponse,
};
use reallyme_openid4vp_dcql::{
    ClaimQuery, ClaimSet, ClaimValue, ClaimsPath, ClaimsPathComponent, DcqlQuery, QueryId,
};
use reallyme_openid4vp_formats::{
    build_zk_presentation_binding, encode_zk_presentation_value, parse_zk_presentation_value,
    validate_zk_presentation_binding, ZkFormatErrorReason, ZkPresentation,
    ZkPresentationArtifactIdentity, ZkPresentationCircuitRef, ZkPresentationProfile,
    ZkPresentationProofSuite, ZkPresentationStage, ZkPresentationStageKind, ZK_PRESENTATION_TYPE,
};
use reallyme_openid4vp_proto::generated::proto::reallyme::openid4vp::v1 as pb;
use reallyme_openid4vp_proto_codec::{
    authorization_request_transport_to_proto, client_identifier_to_proto,
};
use reallyme_openid4vp_types::{
    AuthorizationRequestObject, AuthorizationResponse, ClientIdentifier, RequestUriMethod,
    ResponseMode, TransactionData,
};
use reallyme_openid4vp_wallet::{
    parse_authorization_request_transport, AuthorizationRequestTransport, RequestTransportPolicy,
};
use serde::Serialize;
use serde_json::{json, Value};

use super::{protocol, Fixtures};

// Only the descriptive scenario metadata is carried over from the published
// documents. Every request, presentation and encrypted response is generated.
fn document(fixtures: &Fixtures, name: &str) -> Value {
    let input = std::fs::read(fixtures.root.join(name)).expect("read scenario metadata");
    serde_json::from_slice(&input).expect("scenario metadata is JSON")
}

fn field(value: &impl Serialize) -> Value {
    serde_json::to_value(value).expect("serialize the protocol-owned wire format")
}

fn encrypted(
    fixtures: &Fixtures,
    response: &AuthorizationResponse,
    existing: &Value,
) -> EncryptedDcApiAuthorizationResponse {
    let compact = protocol::encrypted_response(
        response,
        if fixtures.write {
            None
        } else {
            Some(
                existing
                    .as_str()
                    .expect("encrypted fixture carries a compact response"),
            )
        },
    );
    EncryptedDcApiAuthorizationResponse::new(compact).expect("wrap the compact JWE")
}

fn browser_entry(request: &AuthorizationRequestObject) -> DigitalCredentialGetRequest {
    DigitalCredentialGetRequest::new_signed_request_object(
        DcApiProtocol::v1(DcApiRequestKind::Signed),
        protocol::sign_request(request),
    )
    .expect("build the signed W3C browser entry")
}

fn claims_query(names: &[&str], options: &[&str]) -> DcqlQuery {
    let mut query = protocol::fixture_query();
    let credential = &mut query.credentials[0];
    credential.claims = Some(
        names
            .iter()
            .map(|name| ClaimQuery {
                id: Some(QueryId::parse(name).expect("valid claim ID")),
                path: ClaimsPath(vec![ClaimsPathComponent::Name((*name).to_owned())]),
                values: (*name == "age_over_18").then_some(vec![ClaimValue::Boolean(true)]),
                intent_to_retain: None,
            })
            .collect(),
    );
    if !options.is_empty() {
        credential.claim_sets = Some(
            options
                .iter()
                .map(|name| ClaimSet(vec![QueryId::parse(name).expect("valid claim-set ID")]))
                .collect(),
        );
    }
    reallyme_openid4vp_dcql::validate_query(&query).expect("validate the fixture query");
    query
}

#[test]
fn browser_request_fixtures_have_signed_requests_and_authenticated_encrypted_responses() {
    let fixtures = Fixtures::new();
    let path = "vectors/dc-api/openid4vp-browser-request.json";
    let mut vector = document(&fixtures, path);
    let request = protocol::signed_browser_request("https://rp.example", "dc-api-nonce-1");
    let response = protocol::response(&request);
    vector["requests"] = field(&[browser_entry(&request)]);
    vector["response"] = field(&encrypted(
        &fixtures,
        &response,
        &vector["response"]["response"],
    ));
    fixtures.json(path, &vector);

    let path = "conformance/fixtures/ewc/dc-api-wallet-flow.json";
    let mut vector = document(&fixtures, path);
    let mut request =
        protocol::signed_browser_request("https://verifier.ewc.example", "ewc-dc-api-nonce");
    request.dcql_query = claims_query(&["age_over_18"], &[]);
    let response = protocol::response(&request);
    vector["digital_credentials_request"] = field(&browser_entry(&request));
    vector["encrypted_response"] = field(&encrypted(
        &fixtures,
        &response,
        &vector["encrypted_response"]["response"],
    ));
    fixtures.json(path, &vector);
}

fn eudi_request(
    mode: ResponseMode,
    uri: &str,
    nonce: &str,
    state: &str,
) -> AuthorizationRequestObject {
    let mut request = protocol::request(mode);
    protocol::set_verifier(&mut request, "x509_san_dns:verifier.eudi.example");
    request.response_uri = Some(uri.to_owned());
    request.nonce = nonce.to_owned();
    request.state = Some(state.to_owned());
    request
}

#[test]
fn redirect_request_fixtures_use_generated_queries_and_signed_presentations() {
    let fixtures = Fixtures::new();
    let path = "conformance/fixtures/eudi/same-device-presentation.json";
    let mut vector = document(&fixtures, path);
    let mut request = eudi_request(
        ResponseMode::DirectPost,
        "https://verifier.eudi.example/direct_post",
        "eudi-same-device-nonce",
        "eudi-same-device-state",
    );
    request.dcql_query = claims_query(&["family_name", "age_over_18"], &["age_over_18"]);
    vector["authorization_request"] = field(&request);
    vector["authorization_response"] = field(&protocol::response(&request));
    fixtures.json(path, &vector);

    let path = "conformance/fixtures/eudi/reference-verifier-wallet.json";
    let mut vector = document(&fixtures, path);
    let mut request = protocol::request(ResponseMode::DirectPostJwt);
    request.response_uri = Some("https://verifier.example/direct_post.jwt/session-1".to_owned());
    request.nonce = "n-0S6_WzA2Mj".to_owned();
    request.state = Some("state-1".to_owned());
    request.dcql_query = claims_query(&["age_over_18", "family_name"], &["age_over_18"]);
    request.client_metadata = Some(protocol::encryption_metadata());
    let response = protocol::response(&request);
    vector["authorization_request"] = field(&request);
    vector["authorization_response"] = field(&response);
    vector["authorization_response_jwt"] = field(&encrypted(
        &fixtures,
        &response,
        &vector["authorization_response_jwt"]["response"],
    ));
    fixtures.json(path, &vector);

    let path = "conformance/fixtures/ewc/eudi-wallet-rfcs-presentation.json";
    let mut vector = document(&fixtures, path);
    let mut request = protocol::request(ResponseMode::DirectPost);
    protocol::set_verifier(&mut request, "openid_federation:https://verifier.example");
    request.response_uri = Some("https://verifier.example/direct_post/session-2".to_owned());
    request.nonce = "ewc-nonce-1".to_owned();
    request.state = Some("ewc-state-1".to_owned());
    request.dcql_query = claims_query(&["given_name", "birth_date"], &["given_name", "birth_date"]);
    vector["flows"][0]["request"] = field(&request);
    vector["flows"][0]["response"] = field(&protocol::response(&request));
    fixtures.json(path, &vector);

    let path = "conformance/fixtures/eudi/cross-device-presentation.json";
    let mut vector = document(&fixtures, path);
    let mut request = eudi_request(
        ResponseMode::DirectPostJwt,
        "https://verifier.eudi.example/direct_post.jwt",
        "eudi-cross-device-nonce",
        "eudi-cross-device-state",
    );
    request.wallet_nonce = Some("wallet-nonce-cross-device".to_owned());
    let mut form = url::form_urlencoded::Serializer::new(String::new());
    form.append_pair("client_id", "x509_san_dns:verifier.eudi.example")
        .append_pair(
            "request_uri",
            "https://verifier.eudi.example/request/eudi-cross-device.jwt",
        )
        .append_pair("request_uri_method", "post");
    let mut transport =
        parse_authorization_request_transport(&form.finish(), RequestTransportPolicy::default())
            .expect("parse the cross-device request-by-reference parameters");
    let wallet_nonce = match &mut transport {
        AuthorizationRequestTransport::RequestUri {
            method: RequestUriMethod::Post,
            wallet_nonce,
            ..
        } => Some(wallet_nonce),
        _ => None,
    }
    .expect("the generated request must select POST retrieval");
    *wallet_nonce = request.wallet_nonce.clone();
    vector["authorization_request_transport"] =
        field(&authorization_request_transport_to_proto(&transport));
    request.client_metadata = Some(protocol::encryption_metadata());
    request.transaction_data = Some(vec![TransactionData::new(
        "eudi_pid_age_check".to_owned(),
        vec![protocol::PID.to_owned()],
        json!({ "purpose": "age_over_18" }),
    )
    .expect("encode the final-spec transaction data")]);
    request.dcql_query = claims_query(&["age_over_18"], &["age_over_18"]);
    let response = protocol::response(&request);
    vector["authorization_request"] = field(&request);
    let jwt = &mut vector["authorization_response_jwt"];
    let encrypted = encrypted(&fixtures, &response, &jwt["response"]);
    jwt["payload_shape"] = field(&response);
    jwt["response"] = field(&encrypted.response);
    fixtures.json(path, &vector);
}

#[test]
fn nonce_mismatch_fixture_mutates_a_generated_zk_envelope() {
    let fixtures = Fixtures::new();
    let path = "conformance/fixtures/eudi/negative-nonce-mismatch.json";
    let mut vector = document(&fixtures, path);
    let audience = "x509_san_dns:verifier.eudi.example";
    let nonce = "expected-nonce";
    let expected = build_zk_presentation_binding(nonce, audience, None);
    vector["request_binding"] = field(
        &pb::RequestBinding::default()
            .with_client_id(client_identifier_to_proto(
                &ClientIdentifier::parse(audience).expect("valid Verifier ID"),
            ))
            .with_nonce(nonce)
            .with_response_uri("https://verifier.eudi.example/direct_post")
            .with_expiry_unix(protocol::ISSUED_AT + 120),
    );
    let mut presentation = ZkPresentation {
        type_: ZK_PRESENTATION_TYPE.to_owned(),
        profile: ZkPresentationProfile::CredentialSubjectClaimV1,
        proof_suite: ZkPresentationProofSuite::BarretenbergUltraHonkKeccakZkNoIpa,
        derived_claims: Vec::new(),
        binding: expected.clone(),
        // The nonce check runs before the backend. The stage bytes establish
        // a structurally valid envelope for this test of session binding.
        stages: [
            (ZkPresentationStageKind::Session, "session"),
            (
                ZkPresentationStageKind::CredentialEnvelope,
                "credential_envelope",
            ),
            (ZkPresentationStageKind::CredentialRoot, "credential_root"),
            (ZkPresentationStageKind::Claim, "claim"),
        ]
        .into_iter()
        .map(|(stage, name)| ZkPresentationStage {
            stage,
            circuit_ref: ZkPresentationCircuitRef {
                hash_strategy: "sha256".to_owned(),
                family: "credential_subject_claim_v1".to_owned(),
                stage: name.to_owned(),
                version: 1,
            },
            artifact_identity: ZkPresentationArtifactIdentity::Manifest([41; 32]),
            proof: vec![1],
            public_inputs: vec![9, 8, 7],
        })
        .collect(),
    };
    let valid =
        encode_zk_presentation_value(presentation.clone()).expect("encode the valid envelope");
    let valid = parse_zk_presentation_value(&valid)
        .expect("decode the valid envelope")
        .expect("fixture is ZK");
    validate_zk_presentation_binding(&valid.binding, &expected)
        .expect("valid envelope matches the session");
    presentation.binding = build_zk_presentation_binding("different-nonce", audience, None);
    let invalid = encode_zk_presentation_value(presentation).expect("encode the altered envelope");
    let parsed = parse_zk_presentation_value(&invalid)
        .expect("decode the altered envelope")
        .expect("fixture is ZK");
    let rejected = validate_zk_presentation_binding(&parsed.binding, &expected)
        .expect_err("altered nonce must be rejected before proof verification");
    assert_eq!(rejected.reason(), ZkFormatErrorReason::BindingMismatch);
    let response = AuthorizationResponse::single(
        QueryId::parse(protocol::PID).expect("valid query identifier"),
        vec![invalid],
        Some("binding-state".to_owned()),
    )
    .expect("build the mismatched presentation response");
    vector["authorization_response"] = field(&response);
    fixtures.json(path, &vector);
}
