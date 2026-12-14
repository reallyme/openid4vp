// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{
    dc_api_invocation, key_resolver, signed_request_object_with_header_bytes, verifier,
    x509_hash_request, TEST_LEAF_CERTIFICATE_DER, TEST_P256_SECRET,
};
use crate::{verify_signed_request_object, BoundedX509CertificateChain, WalletErrorReason};
use reallyme_openid4vp_types::AuthorizationRequestObject;

pub(super) fn signed_request_object_with_x5c_header(
    request: &AuthorizationRequestObject,
) -> String {
    signed_request_object_with_x5c_chain(request, &[TEST_LEAF_CERTIFICATE_DER])
}

fn signed_request_object_with_x5c_chain(
    request: &AuthorizationRequestObject,
    chain: &[&[u8]],
) -> String {
    let x5c: Vec<_> = chain
        .iter()
        .map(|der| reallyme_codec::base64::bytes_to_base64(der))
        .collect();
    let header = serde_json::json!({
        "alg": "ES256",
        "typ": "oauth-authz-req+jwt",
        "kid": "verifier-key-1",
        "x5c": x5c,
    });
    signed_request_object_with_header_bytes(
        request,
        &serde_json::to_vec(&header).expect("test JOSE header serializes"),
    )
}

#[test]
fn requires_exact_signed_x5c_chain_when_trust_uses_the_same_leaf_and_key() {
    let leaf = TEST_LEAF_CERTIFICATE_DER;
    // Synthetic certificate bytes exercise binding independently of the host's
    // certificate validation. Keep the leaf and key fixed in every decision.
    let intermediate = vec![0x11; crate::MAX_X509_CERTIFICATE_DER_BYTES];
    let mut changed_intermediate = intermediate.clone();
    *changed_intermediate
        .last_mut()
        .expect("fixture has at least one byte") = 0x12;
    let issuer = b"issuer certificate";
    let signed_chain = [leaf, intermediate.as_slice(), issuer];
    let jwt = signed_request_object_with_x5c_chain(&x509_hash_request(), &signed_chain);

    let verifier_for_chain = |trusted_chain: &[&[u8]]| {
        let mut resolver = key_resolver(&TEST_P256_SECRET);
        resolver.x509_dns_sans = Some(Vec::new());
        resolver.x509_chain_override = Some(
            BoundedX509CertificateChain::new(
                trusted_chain.iter().map(|der| der.to_vec()).collect(),
            )
            .expect("bounded trust chain"),
        );
        verifier(resolver)
    };
    let exact = verify_signed_request_object(
        &verifier_for_chain(&signed_chain),
        &jwt,
        &dc_api_invocation(),
        11,
    )
    .expect("the exact signed chain and signing key are trusted");
    let signer = exact
        .x509_request_signer()
        .expect("verified signer evidence");
    assert!(signer
        .certificate_chain()
        .certificates_der()
        .eq(signed_chain));

    for (case, trusted_chain) in [
        (
            "different intermediate DER",
            vec![leaf, &changed_intermediate, issuer],
        ),
        ("reordered issuers", vec![leaf, issuer, &intermediate]),
        ("omitted issuer", vec![leaf, &intermediate]),
        (
            "appended issuer",
            vec![leaf, &intermediate, issuer, b"extra issuer"],
        ),
    ] {
        let error = verify_signed_request_object(
            &verifier_for_chain(&trusted_chain),
            &jwt,
            &dc_api_invocation(),
            11,
        )
        .expect_err("a different chain cannot authorize the signed Request Object");
        assert_eq!(
            error.reason(),
            WalletErrorReason::X509LeafKeyMismatch,
            "{case}"
        );
    }
}
