// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Reproduce the checked-in contract fixtures with the production encoders.

#![cfg(feature = "native")]
#![allow(clippy::expect_used)]

use std::fs;
use std::path::{Path, PathBuf};

use buffa::MessageField;
use reallyme_codec::base64url::bytes_to_base64url;
use reallyme_mdoc::decode_mdoc_device_response_cbor;
use reallyme_openid4vp_conformance::{parse_vectors, run_vector, VectorOutcome};
use reallyme_openid4vp_dc_api::{
    DcApiProtocol, DcApiRequestKind, DigitalCredentialGetRequest, DigitalCredentialRequestOptions,
};
use reallyme_openid4vp_dcql::QueryId;
use reallyme_openid4vp_proto::generated::proto::reallyme::openid4vp::v1 as pb;
use reallyme_openid4vp_proto_codec::{
    authorization_request_to_proto, authorization_response_to_proto,
    digital_credential_request_options_to_proto, openid4vp_proto_to_json, OpenId4VpProtoJson,
    MAX_OPENID4VP_PROTO_MESSAGE_BYTES,
};
use reallyme_openid4vp_types::{
    AuthorizationResponse, ClientIdentifier, PresentationValue, ResponseMode,
};
use reallyme_openid4vp_wallet::{
    parse_authorization_request_transport, validate_wallet_request_object, RequestTransportPolicy,
};
use serde::Serialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

#[path = "support/fixture_protocol.rs"]
mod protocol;
#[path = "support/fixture_scenarios.rs"]
mod scenarios;

struct Fixtures {
    root: PathBuf,
    write: bool,
}

impl Fixtures {
    fn new() -> Self {
        Self {
            root: Path::new(env!("CARGO_MANIFEST_DIR"))
                .parent()
                .expect("conformance has a workspace parent")
                .to_path_buf(),
            write: std::env::var_os("OPENID4VP_WRITE_FIXTURES").as_deref()
                == Some(std::ffi::OsStr::new("1")),
        }
    }

    fn bytes(&self, name: &str, expected: &[u8]) {
        let path = self.root.join(name);
        if self.write {
            fs::write(path, expected).expect("write fixture");
        } else {
            let actual = fs::read(path).expect("read fixture");
            assert!(actual == expected, "regenerate stale fixture {name}");
        }
    }

    fn json(&self, name: &str, value: &impl Serialize) {
        let mut bytes = serde_json::to_vec_pretty(value).expect("serialize the generated fixture");
        bytes.push(b'\n');
        self.bytes(name, &bytes);
    }

    fn proto<M: OpenId4VpProtoJson>(&self, name: &str, message: &M) -> Value {
        let encoded = openid4vp_proto_to_json(message).expect("encode generated ProtoJSON");
        let value = serde_json::from_str(&encoded).expect("generated ProtoJSON parses");
        self.json(&format!("vectors/protojson/{name}.json"), &value);
        value
    }

    fn wire<M: OpenId4VpProtoJson>(&self, name: &str, message: &M) {
        let mut wire = Vec::new();
        message
            .try_encode_bounded(
                u32::try_from(MAX_OPENID4VP_PROTO_MESSAGE_BYTES).expect("protobuf limit fits"),
                &mut wire,
            )
            .expect("encode fixture inside the protobuf boundary");
        let hex = hex_line(&wire);
        self.bytes(&format!("vectors/protobuf/{name}.pb.hex"), hex.as_bytes());
    }
}

fn hex_line(wire: &[u8]) -> String {
    use std::fmt::Write;
    let mut hex = String::new();
    for byte in wire {
        write!(hex, "{byte:02x}").expect("write hexadecimal into memory");
    }
    hex.push('\n');
    hex
}

#[test]
fn x509_binding_vectors_use_the_generated_schema() {
    let fixtures = Fixtures::new();
    // This is a hash known-answer input. Certificate parsing is exercised by
    // the X.509 verification tests, which use an actual certificate chain.
    let input = b"test";
    let digest = Sha256::digest(input);
    let identifier = bytes_to_base64url(&digest);
    let mut different = digest;
    different[0] ^= 1;
    let vectors = pb::X509RequestBindingVectors {
        schema: "reallyme.openid4vp.x509_request_binding_vectors.v1".into(),
        normative_basis: [
            "OpenID4VP 1.0 Final Section 5.9.3",
            "RFC 7515 Section 4.1.6",
            "RFC 8399 Section 2.3",
            "RFC 3986 Sections 3.2 and 6.2",
        ]
        .into_iter()
        .map(Into::into)
        .collect(),
        policy_version: 1,
        hash_cases: [
            ("sha256-der-leaf-exact", identifier.clone(), true),
            (
                "sha256-der-leaf-one-byte-different",
                bytes_to_base64url(&different),
                false,
            ),
            (
                "sha256-der-leaf-padding-rejected",
                format!("{identifier}="),
                false,
            ),
            (
                "sha256-der-leaf-standard-base64-rejected",
                identifier.replace('-', "+").replace('_', "/"),
                false,
            ),
        ]
        .into_iter()
        .map(|(id, client_identifier, matches)| pb::X509HashVector {
            id: id.into(),
            leaf_der: input.to_vec().into(),
            client_identifier: client_identifier.into(),
            matches: Some(matches),
        })
        .collect(),
        dns_cases: [
            (
                "idna-u-label-to-a-label",
                "bücher.example",
                "xn--bcher-kva.example",
                true,
            ),
            (
                "ascii-case-insensitive-exact",
                "VERIFIER.example",
                "verifier.EXAMPLE",
                true,
            ),
            (
                "wildcard-is-not-exact-dns-name",
                "verifier.example",
                "*.example",
                false,
            ),
            (
                "trailing-root-dot-rejected-by-policy",
                "verifier.example",
                "verifier.example.",
                false,
            ),
        ]
        .into_iter()
        .map(
            |(id, client_identifier, dns_san, matches)| pb::X509DnsVector {
                id: id.into(),
                client_identifier: client_identifier.into(),
                dns_san: dns_san.into(),
                matches: Some(matches),
            },
        )
        .collect(),
        endpoint_cases: [
            (
                "idna-endpoint-host",
                "https://bücher.example/response",
                "xn--bcher-kva.example",
                true,
            ),
            (
                "percent-encoded-authority-rejected",
                "https://verifier%2eexample/response",
                "verifier.example",
                false,
            ),
            (
                "userinfo-authority-rejected",
                "https://trusted.example@attacker.example/response",
                "attacker.example",
                false,
            ),
            (
                "empty-userinfo-authority-rejected",
                "https://@verifier.example/response",
                "verifier.example",
                false,
            ),
            (
                "whatwg-backslash-normalization-rejected",
                r"https://verifier.example\\@attacker.example/response",
                "attacker.example",
                false,
            ),
        ]
        .into_iter()
        .map(|(id, endpoint, dns_name, matches)| pb::X509EndpointVector {
            id: id.into(),
            endpoint: endpoint.into(),
            dns_name: dns_name.into(),
            matches: Some(matches),
        })
        .collect(),
    };
    fixtures.json("vectors/openid4vp-x509-request-binding.json", &vectors);
}

#[test]
fn repository_proto_fixtures_match_authoritative_encoders() {
    let fixtures = Fixtures::new();
    let direct_request = protocol::request(ResponseMode::DirectPost);
    let request = authorization_request_to_proto(&direct_request).expect("project the request");
    let response = authorization_response_to_proto(&protocol::response(&direct_request))
        .expect("project the response");
    let problem = pb::ProblemDetails {
        r#type: "urn:reallyme:openid4vp:error:invalid_request".into(),
        title: "Invalid OpenID4VP request".into(),
        status: 400,
        instance: Some("urn:reallyme:request:fixture".into()),
        kind: pb::ProblemKind::InvalidRequest.into(),
    };
    let build = pb::BuildAuthorizationRequestRequest {
        request: MessageField::some(request.clone()),
        sign_request_object: true,
        now_unix: protocol::ISSUED_AT,
    };
    let validated = pb::ValidateAuthorizationResponseResponse::default().with_valid(true);
    let dc_entry = DigitalCredentialGetRequest::new(
        DcApiProtocol {
            version: 1,
            kind: DcApiRequestKind::Unsigned,
        },
        protocol::request(ResponseMode::DcApi),
    )
    .expect("build an unsigned Digital Credentials API entry");
    let dc_options = DigitalCredentialRequestOptions::new(vec![dc_entry])
        .expect("build Digital Credentials API options");
    let dc_proto = digital_credential_request_options_to_proto(&dc_options)
        .expect("project Digital Credentials API options");

    let request_json = fixtures.proto("authorization-request", &request);
    fixtures.proto("authorization-response", &response);
    fixtures.proto("dc-api-request-options", &dc_proto);
    let problem_json = fixtures.proto("problem-details", &problem);
    let build_json = fixtures.proto("build-authorization-request", &build);
    let validated_json = fixtures.proto("validate-authorization-response", &validated);
    fixtures.wire("authorization-request", &request);
    fixtures.wire("authorization-response", &response);
    fixtures.wire("problem-details", &problem);
    fixtures.wire("build-authorization-request", &build);

    let duplicate = duplicate_field(&request_json, "nonce", &json!("different-fixture-nonce"));
    fixtures.bytes(
        "vectors/protojson/malicious-duplicate-field.json",
        duplicate.as_bytes(),
    );
    let mut unknown_enum = request_json;
    unknown_enum["responseType"] = json!("RESPONSE_TYPE_FUTURE");
    fixtures.json(
        "vectors/protojson/malicious-unknown-enum.json",
        &unknown_enum,
    );
    fixtures.json(
        "fuzz/corpus/problem_details_proto_json/problem-details.json",
        &problem_json,
    );
    fixtures.json(
        "fuzz/corpus/service_envelope_proto_json/build-authorization-request.json",
        &build_json,
    );
    fixtures.json(
        "fuzz/corpus/service_envelope_proto_json/validate-authorization-response.json",
        &validated_json,
    );

    for (name, stage) in [
        (
            "zk-stage-manifest",
            pb::ZkPresentationStage::default()
                .with_artifact_manifest_sha256(vec![5; 32])
                .with_proof(vec![0xa1, 0xa2])
                .with_public_inputs(vec![0xb1, 0xb2]),
        ),
        (
            "zk-stage-artifact-set",
            pb::ZkPresentationStage::default()
                .with_artifact_set_identity_sha256(vec![7; 32])
                .with_proof(vec![0xa1, 0xa2])
                .with_public_inputs(vec![0xb1, 0xb2]),
        ),
    ] {
        use buffa::Message;
        let hex = hex_line(&stage.encode_to_vec());
        fixtures.bytes(&format!("vectors/protobuf/{name}.pb.hex"), hex.as_bytes());
        fixtures.bytes(
            &format!("crates/proto/tests/fixtures/{name}.pb.hex"),
            hex.as_bytes(),
        );
    }
}

fn duplicate_field(object: &Value, name: &str, value: &Value) -> String {
    assert!(
        object.get(name).is_some(),
        "the valid fixture owns this field"
    );
    let encoded = serde_json::to_string(object).expect("serialize the valid object");
    let tail = encoded.strip_prefix('{').expect("fixture is a JSON object");
    let key = serde_json::to_string(name).expect("serialize the duplicated key");
    format!("{{{key}:{value},{tail}\n")
}

#[test]
fn parser_vectors_are_generated_from_valid_protocol_inputs() {
    use pb::ConformanceVectorExpectation::{
        CONFORMANCE_VECTOR_EXPECTATION_ACCEPT as Accept,
        CONFORMANCE_VECTOR_EXPECTATION_REJECT as Reject,
    };

    let fixtures = Fixtures::new();
    let mut request = protocol::request(ResponseMode::DcApiJwt);
    let client_id = "decentralized_identifier:did:example:verifier";
    request.client_id = Some(ClientIdentifier::parse(client_id).expect("parse fixture DID"));
    request.expected_origins = Some(vec!["https://rp.example".to_owned()]);
    request.iss = Some(client_id.to_owned());
    request.iat = Some(1);
    request.exp = Some(20);
    validate_wallet_request_object(&request, Some("https://rp.example"), 10)
        .expect("the request passes before making invalid variants");
    let query = serde_json::to_string(&request.dcql_query).expect("encode a valid DCQL query");
    let mut repeated_query = request.dcql_query.clone();
    repeated_query
        .credentials
        .push(repeated_query.credentials[0].clone());
    let repeated_query =
        serde_json::to_string(&repeated_query).expect("encode the duplicate query");
    let request_json = serde_json::to_value(&request).expect("encode the OpenID request");
    let duplicate = duplicate_field(
        &request_json,
        "client_id",
        &json!("redirect_uri:https://example.invalid/cb"),
    );
    let mut too_deep = serde_json::to_string(&request_json).expect("encode the OpenID request");
    // Add one layer beyond the conformance reader's nesting limit around an
    // otherwise valid object, with a small, bounded fixture.
    for _ in 0..65 {
        too_deep = format!("[{too_deep}]");
    }
    let mut transport = url::form_urlencoded::Serializer::new(String::new());
    transport
        .append_pair("client_id", protocol::AUDIENCE)
        .append_pair("request_uri", "https://verifier.example/request.jwt");
    let transport = transport.finish();
    parse_authorization_request_transport(&transport, RequestTransportPolicy::default())
        .expect("request-by-reference parameters pass before adding an unknown field");
    let unsupported_parameter = format!("{transport}&unsupported=value");

    let mut old_request_shape = request_json.clone();
    old_request_shape
        .as_object_mut()
        .expect("request object")
        .remove("dcql_query");
    old_request_shape["presentation_definition"] = json!({"id": "legacy"});
    let mut untrusted_metadata = request_json;
    untrusted_metadata["client_metadata_uri"] = json!("https://verifier.example/metadata.json");

    let mut request = protocol::request(ResponseMode::DirectPost);
    request.nonce = "0123456789abcdef".to_owned();
    request.state = Some("fedcba9876543210".to_owned());
    let response =
        serde_json::to_value(protocol::response(&request)).expect("encode a signed response");
    let mut legacy_response = response.clone();
    legacy_response["vp_token"] = response["vp_token"][protocol::PID].clone();
    let mut empty_response = response.clone();
    empty_response["vp_token"][protocol::PID] = json!([]);

    let json = |value: &Value| serde_json::to_string(value).expect("encode a vector input");
    let section = "OpenID4VP 1.0 Final Authorization Response";
    let target = "types::AuthorizationResponse";
    let suite = pb::ConformanceVectorSuite {
        vectors: [
            (
                "dcql-accepts-minimal-final-query",
                "OpenID4VP 1.0 Final 6.1",
                "dcql::DcqlQuery",
                query,
                Accept,
            ),
            (
                "dcql-rejects-duplicate-query-ids",
                "OpenID4VP 1.0 Final DCQL",
                "dcql::DcqlQuery",
                repeated_query,
                Reject,
            ),
            (
                "json-rejects-duplicate-security-field",
                "Local malicious JSON policy",
                "security::StrictJson",
                duplicate,
                Reject,
            ),
            (
                "json-rejects-recursive-depth-bomb",
                "Local malicious JSON policy",
                "security::StrictJson",
                too_deep,
                Reject,
            ),
            (
                "request-rejects-unknown-outer-parameter",
                "OpenID4VP 1.0 Final request-by-reference parameters",
                "wallet::AuthorizationRequestTransport",
                unsupported_parameter,
                Reject,
            ),
            (
                "request-rejects-presentation-exchange-shape",
                "OpenID4VP 1.0 Final removes Presentation Exchange",
                "types::AuthorizationRequestObject",
                json(&old_request_shape),
                Reject,
            ),
            (
                "request-rejects-untrusted-client-metadata-uri",
                "OpenID4VP 1.0 Final Verifier Metadata",
                "types::AuthorizationRequestObject",
                json(&untrusted_metadata),
                Reject,
            ),
            (
                "response-rejects-legacy-array-vp-token",
                section,
                target,
                json(&legacy_response),
                Reject,
            ),
            (
                "response-accepts-dcql-keyed-vp-token-object",
                section,
                target,
                json(&response),
                Accept,
            ),
            (
                "response-rejects-empty-presentation-list",
                section,
                target,
                json(&empty_response),
                Reject,
            ),
        ]
        .into_iter()
        .map(
            |(id, spec_section, target, input, expected)| pb::ConformanceVector {
                id: id.into(),
                spec_section: spec_section.into(),
                target: target.into(),
                input: Some(input.into()),
                expected: expected.into(),
            },
        )
        .collect(),
    };
    let encoded = serde_json::to_string(&suite).expect("encode the generated vector suite");
    for vector in parse_vectors(&encoded).expect("parse the generated vector suite") {
        assert_eq!(
            run_vector(&vector),
            Ok(VectorOutcome::Passed),
            "{}",
            vector.id
        );
    }
    fixtures.json("vectors/openid4vp-malicious-json.json", &suite);
}

#[test]
fn encoded_presentation_fixtures_come_from_signed_protocol_inputs() {
    let fixtures = Fixtures::new();
    let mdoc = protocol::mdoc();
    let mut malformed_cbor = mdoc.device_response.clone();
    assert!(malformed_cbor.pop().is_some());
    assert!(decode_mdoc_device_response_cbor(&malformed_cbor).is_err());
    fixtures.bytes(
        "fuzz/corpus/mdoc_presentation/malformed-device-response.cbor",
        &malformed_cbor,
    );

    let valid_sd_jwt = protocol::sd_jwt(protocol::AUDIENCE, "nonce");
    let (signing_input, _) = valid_sd_jwt
        .rsplit_once('.')
        .expect("find the Holder Binding signature");
    assert!(reallyme_sd_jwt::parse_sd_jwt_or_kb_compact(signing_input).is_err());
    fixtures.bytes(
        "fuzz/corpus/sd_jwt_presentation/malformed-compact.jwt",
        signing_input.as_bytes(),
    );

    let response = AuthorizationResponse::single(
        QueryId::parse("mdl").expect("parse the mDL credential query ID"),
        vec![PresentationValue::Compact(bytes_to_base64url(
            &mdoc.device_response,
        ))],
        Some("mdoc-state-1".to_owned()),
    )
    .expect("build an OpenID4VP response carrying the canonical mdoc bytes");
    fixtures.json(
        "vectors/mdoc/annex-b-handover.json",
        &json!({
            "spdx_file_copyright_text": "2026 ReallyMe Technologies Limited",
            "spdx_license_identifier": "MIT OR Apache-2.0",
            "schema_version": 1,
            "fixture_id": "iso-18013-7-annex-b-openid4vp-handover",
            "synthetic": true,
            "format_boundary": "ReallyMe SSI produces the ISO 18013-5 DeviceResponse CBOR.",
            "openid4vp_inputs": {
                "client_id": protocol::AUDIENCE,
                "response_uri": protocol::MDL_RESPONSE_URI,
                "nonce": protocol::MDL_NONCE,
                "dcql_query_id": "mdl"
            },
            "handover": {
                "session_transcript_cbor_b64url": bytes_to_base64url(&mdoc.transcript),
                "handover_digest_sha256_b64url": bytes_to_base64url(&mdoc.digest)
            },
            "authorization_response": response,
        }),
    );
}
