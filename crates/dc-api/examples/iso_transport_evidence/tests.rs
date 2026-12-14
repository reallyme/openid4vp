// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#![allow(clippy::expect_used)]

use serde_json::Value;

use super::{build_evidence, pb, PAYLOAD_SEMANTICS, PROFILE};

#[test]
fn generated_evidence_preserves_the_v1_transport_inventory() {
    let value = serde_json::to_value(build_evidence().expect("compiled handovers are valid"))
        .expect("generated transport evidence serializes");
    assert_eq!(
        value["schema"],
        "reallyme.identity.iso_transport_evidence.v1"
    );
    assert_eq!(value["producer"]["repository"], "reallyme/openid4vp");
    assert_eq!(
        value["producer"]["artifact"],
        "compiled-rust-transport-models"
    );
    let transports = value["transports"]
        .as_array()
        .expect("transports are an array");
    assert_eq!(transports.len(), 2);
    for (transport, (flow, rust_type, fields)) in transports.iter().zip([
        (
            "openid4vp_redirect",
            "OpenId4VpRedirectHandover",
            vec![
                "client_id",
                "nonce",
                "jwk_thumbprint_sha256",
                "response_uri",
            ],
        ),
        (
            "digital_credentials_api",
            "OpenId4VpDcApiHandover",
            vec!["origin", "nonce", "jwk_thumbprint_sha256"],
        ),
    ]) {
        assert_eq!(transport["flow"], flow);
        assert_eq!(transport["rust_type"], rust_type);
        assert_eq!(transport["iso_profile"], PROFILE);
        assert_eq!(transport["payload_semantics"], PAYLOAD_SEMANTICS);
        let field_values = transport["fields"].as_array().expect("fields are an array");
        assert_eq!(field_values.len(), fields.len());
        for (field, name) in field_values.iter().zip(fields) {
            assert_eq!(field["name"], name);
            if name == "jwk_thumbprint_sha256" {
                assert_eq!(field["cardinality"], "zero_or_one");
                assert_eq!(field["encoding"], "32_byte_digest");
            }
        }
    }
    assert!(serde_json::from_value::<pb::IsoTransportEvidence>(value).is_ok());
}

#[test]
fn generated_evidence_rejects_unknown_fields_at_each_boundary() {
    let value = serde_json::to_value(build_evidence().expect("compiled handovers are valid"))
        .expect("generated transport evidence serializes");
    let mut unknown = value.clone();
    unknown["unknown"] = Value::Bool(true);
    assert!(serde_json::from_value::<pb::IsoTransportEvidence>(unknown).is_err());
    let mut unknown_field = value;
    unknown_field["transports"][0]["fields"][0]["unknown"] = Value::Bool(true);
    assert!(serde_json::from_value::<pb::IsoTransportEvidence>(unknown_field).is_err());
}
