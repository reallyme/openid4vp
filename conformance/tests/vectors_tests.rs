// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Executes machine-readable conformance vectors against the implementation.

#![allow(clippy::expect_used)]

use reallyme_openid4vp_conformance::{
    parse_vectors, run_vector, validate_strict_json, ConformanceError, ConformanceResult,
    ConformanceVector, ExpectedResult, VectorOutcome,
};
use reallyme_openid4vp_proto::generated::proto::reallyme::openid4vp::v1 as pb;
use reallyme_openid4vp_types::{CanonicalDnsName, ValidatedHttpsEndpoint};
use sha2::{Digest, Sha256};

const MALICIOUS_JSON_VECTORS: &str = include_str!("../../vectors/openid4vp-malicious-json.json");
const X509_BINDING_VECTORS: &str =
    include_str!("../../vectors/openid4vp-x509-request-binding.json");

#[test]
fn malicious_json_vectors_match_implementation_behavior() -> ConformanceResult<()> {
    let vectors = parse_vectors(MALICIOUS_JSON_VECTORS)?;
    assert!(
        !vectors.is_empty(),
        "expected at least one conformance vector"
    );

    for vector in &vectors {
        let outcome = run_vector(vector)?;
        assert_eq!(
            outcome,
            VectorOutcome::Passed,
            "vector {} ({}) did not behave as expected: {outcome:?}",
            vector.id,
            vector.spec_section
        );
    }
    Ok(())
}

#[test]
fn x509_request_binding_vectors_match_implementation() {
    validate_strict_json(X509_BINDING_VECTORS).expect("reviewed X.509 vectors use strict JSON");
    let vectors: pb::X509RequestBindingVectors =
        serde_json::from_str(X509_BINDING_VECTORS).expect("reviewed X.509 vectors parse");
    assert_eq!(
        vectors.schema.as_ref(),
        "reallyme.openid4vp.x509_request_binding_vectors.v1"
    );
    assert_eq!(vectors.policy_version, 1);
    assert!(vectors.normative_basis.len() >= 4);

    assert!(!vectors.hash_cases.is_empty());
    assert!(!vectors.dns_cases.is_empty());
    assert!(!vectors.endpoint_cases.is_empty());
    for case in &vectors.hash_cases {
        assert!(!case.id.is_empty() && !case.client_identifier.is_empty());
        assert!(!case.leaf_der.as_slice().is_empty());
        let actual = reallyme_codec::base64url::bytes_to_base64url(&Sha256::digest(
            case.leaf_der.as_slice(),
        ));
        assert_eq!(
            Some(actual == case.client_identifier.as_ref()),
            case.matches,
            "{}",
            case.id.as_ref()
        );
    }

    for case in &vectors.dns_cases {
        assert!(
            !case.id.is_empty() && !case.client_identifier.is_empty() && !case.dns_san.is_empty()
        );
        let reference = CanonicalDnsName::parse_reference(&case.client_identifier);
        let san = CanonicalDnsName::parse_rfc5280_san(&case.dns_san);
        let actual = matches!((reference, san), (Ok(reference), Ok(san)) if reference == san);
        assert_eq!(Some(actual), case.matches, "{}", case.id.as_ref());
    }

    for case in &vectors.endpoint_cases {
        assert!(!case.id.is_empty() && !case.endpoint.is_empty() && !case.dns_name.is_empty());
        let endpoint = ValidatedHttpsEndpoint::parse(&case.endpoint);
        let dns_name = CanonicalDnsName::parse_reference(&case.dns_name);
        let actual = matches!(
            (endpoint, dns_name),
            (Ok(endpoint), Ok(dns_name)) if endpoint.host_matches_dns_name(&dns_name)
        );
        assert_eq!(Some(actual), case.matches, "{}", case.id.as_ref());
    }
}

#[test]
fn vector_parser_preserves_invalid_protocol_input_and_rejects_invalid_metadata() {
    let document: pb::ConformanceVectorSuite =
        serde_json::from_str(MALICIOUS_JSON_VECTORS).expect("read the generated fixtures");
    let vector = document
        .vectors
        .iter()
        .find(|vector| vector.id.as_ref() == "json-rejects-duplicate-security-field")
        .expect("find the duplicate-field test vector");
    let suite = pb::ConformanceVectorSuite {
        vectors: vec![vector.clone()].into(),
    };
    let valid = serde_json::to_string(&suite).expect("encode the generated suite");
    let parsed = parse_vectors(&valid).expect("fixture parses through the schema");
    assert_eq!(Some(parsed[0].input.as_str()), vector.input.as_deref());
    let id = r#""id":"json-rejects-duplicate-security-field""#;
    let reject = r#""CONFORMANCE_VECTOR_EXPECTATION_REJECT""#;
    for invalid in [
        valid.replace(reject, "0"),
        valid.replace(reject, "\"unrecognized\""),
        valid.replace(id, "\"extra\":\"one\""),
        valid.replace("\"input\":", "\"payload\":"),
        valid.replace(id, &format!("{id},\"id\":\"two\"")),
        "{}".to_owned(),
        " ".repeat(1_048_577),
    ] {
        assert_ne!(invalid, valid);
        assert!(parse_vectors(&invalid).is_err());
    }
}

#[test]
fn unknown_target_fails_loudly() {
    let vector = ConformanceVector {
        id: "unknown".to_owned(),
        spec_section: "n/a".to_owned(),
        target: "types::DoesNotExist".to_owned(),
        input: "{}".to_owned(),
        expected: ExpectedResult::Reject,
    };
    assert_eq!(run_vector(&vector), Err(ConformanceError::UnknownTarget));
}

#[test]
fn accept_expectation_is_enforced() -> ConformanceResult<()> {
    let vector = ConformanceVector {
        id: "accept-dcql-query".to_owned(),
        spec_section: "OpenID4VP 1.0 Final DCQL".to_owned(),
        target: "dcql::DcqlQuery".to_owned(),
        input: r#"{"credentials":[{"id":"pid","format":"dc+sd-jwt","meta":{"vct_values":["https://credentials.example.com/identity_credential"]}}]}"#.to_owned(),
        expected: ExpectedResult::Accept,
    };
    assert_eq!(run_vector(&vector)?, VectorOutcome::Passed);
    Ok(())
}
