// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use sha2::{Digest, Sha256};

use crate::VerifiedX509CertificateBinding;

const TEST_LEAF_CERTIFICATE_DER: &[u8] = b"test leaf certificate DER";

#[test]
fn accepts_x509_san_dns_response_uri_host_binding() {
    let mut request = signed_dc_api_request();
    request.response_mode = Some(ResponseMode::DirectPostJwt);
    request.client_id = Some(
        ClientIdentifier::parse("x509_san_dns:verifier.example").expect("test client id is valid"),
    );
    request.response_uri = Some("https://verifier.example:8443/response".to_owned());
    let evidence = x509_evidence(vec!["verifier.example".to_owned()]);

    validate_wallet_request_object_with_evidence(&request, None, 11, &evidence)
        .expect("x509_san_dns endpoint host binding is accepted");
}

#[test]
fn rejects_x509_san_dns_response_uri_host_mismatch() {
    let mut request = signed_dc_api_request();
    request.response_mode = Some(ResponseMode::DirectPostJwt);
    request.client_id = Some(
        ClientIdentifier::parse("x509_san_dns:verifier.example").expect("test client id is valid"),
    );
    request.response_uri = Some("https://attacker.example/response".to_owned());
    let evidence = x509_evidence(vec!["verifier.example".to_owned()]);

    let err = validate_wallet_request_object_with_evidence(
        &request,
        Some("https://rp.example"),
        11,
        &evidence,
    )
    .expect_err("wallet rejects response endpoint not bound to client_id DNS name");

    assert_eq!(
        err.reason(),
        WalletErrorReason::ResponseEndpointClientIdentifierMismatch
    );
}

#[test]
fn rejects_x509_san_dns_without_certificate_binding() {
    let mut request = signed_dc_api_request();
    request.client_id = Some(
        ClientIdentifier::parse("x509_san_dns:verifier.example").expect("test client id is valid"),
    );

    let err = validate_wallet_request_object(&request, Some("https://rp.example"), 11)
        .expect_err("x509_san_dns requires leaf certificate SAN evidence");

    assert_eq!(err.reason(), WalletErrorReason::MissingX509CertificateChain);
}

#[test]
fn rejects_x509_san_dns_client_identifier_missing_from_leaf_certificate() {
    let mut request = signed_dc_api_request();
    request.client_id = Some(
        ClientIdentifier::parse("x509_san_dns:verifier.example").expect("test client id is valid"),
    );
    let evidence = x509_evidence(vec!["other.example".to_owned()]);

    let err = validate_wallet_request_object_with_evidence(
        &request,
        Some("https://rp.example"),
        11,
        &evidence,
    )
    .expect_err("client identifier must occur in the leaf certificate DNS SAN");

    assert_eq!(err.reason(), WalletErrorReason::X509CertificateSanMismatch);
}

#[test]
fn rejects_x509_hash_without_certificate_binding() {
    let mut request = signed_dc_api_request();
    request.client_id = Some(
        ClientIdentifier::parse(&x509_hash_client_id(TEST_LEAF_CERTIFICATE_DER))
            .expect("test client id is valid"),
    );

    let err = validate_wallet_request_object(&request, Some("https://rp.example"), 11)
        .expect_err("x509_hash requires leaf certificate digest evidence");

    assert_eq!(err.reason(), WalletErrorReason::MissingX509CertificateChain);
}

#[test]
fn rejects_x509_hash_that_does_not_match_leaf_certificate() {
    let mut request = signed_dc_api_request();
    request.client_id = Some(
        ClientIdentifier::parse(&x509_hash_client_id(b"different certificate"))
            .expect("test client id is valid"),
    );
    let evidence = x509_evidence(vec!["verifier.example".to_owned()]);

    let err = validate_wallet_request_object_with_evidence(
        &request,
        Some("https://rp.example"),
        11,
        &evidence,
    )
    .expect_err("x509_hash must equal the leaf certificate DER SHA-256 digest");

    assert_eq!(err.reason(), WalletErrorReason::X509CertificateHashMismatch);
}

#[test]
fn accepts_x509_hash_matching_leaf_certificate() {
    let mut request = signed_dc_api_request();
    request.response_mode = Some(ResponseMode::DirectPostJwt);
    request.client_id = Some(
        ClientIdentifier::parse(&x509_hash_client_id(TEST_LEAF_CERTIFICATE_DER))
            .expect("test client id is valid"),
    );
    request.response_uri = Some("https://verifier.example/response".to_owned());
    let evidence = x509_evidence(vec!["verifier.example".to_owned()]);

    validate_wallet_request_object_with_evidence(&request, None, 11, &evidence)
        .expect("x509_hash matches the verified leaf certificate and endpoint SAN");
}

fn x509_evidence(dns_names: Vec<String>) -> WalletRequestTrustEvidence {
    WalletRequestTrustEvidence {
        client_identifier_binding: None,
        verifier_attestation: None,
        client_metadata_reference: None,
        x509_certificate_binding: Some(
            VerifiedX509CertificateBinding::from_leaf_certificate_der(
                dns_names,
                TEST_LEAF_CERTIFICATE_DER,
            )
            .expect("test certificate binding is valid"),
        ),
    }
}

fn x509_hash_client_id(leaf_certificate_der: &[u8]) -> String {
    let digest = Sha256::digest(leaf_certificate_der);
    let encoded = reallyme_codec::base64url::bytes_to_base64url(&digest);
    let mut client_id = "x509_hash:".to_owned();
    client_id.push_str(&encoded);
    client_id
}
