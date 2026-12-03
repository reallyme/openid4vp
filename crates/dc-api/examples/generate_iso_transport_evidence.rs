// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Emit compiled OpenID4VP-to-mdoc transport evidence.

use std::io::{self, Write};

use reallyme_openid4vp_dc_api::{
    OpenId4VpDcApiHandover, OpenId4VpRedirectHandover, SHA256_DIGEST_BYTES,
};
use reallyme_openid4vp_proto::generated::proto::reallyme::openid4vp::v1 as pb;
use reallyme_openid4vp_types::ClientIdentifier;
use thiserror::Error;

const PROFILE: &str = "iso_conformance_18013_7_2025";
const PAYLOAD_SEMANTICS: &str = "handover_input_only_device_response_remains_opaque";

#[derive(Debug, Error)]
enum EvidenceErrorReason {
    #[error("ISO transport evidence fixture is invalid")]
    InvalidFixture,
    #[error("ISO transport evidence serialization failed")]
    Serialize,
    #[error("ISO transport evidence output failed")]
    Output,
}

fn field(name: &str, encoding: &str, cardinality: &str) -> pb::IsoHandoverFieldEvidence {
    pb::IsoHandoverFieldEvidence {
        name: name.into(),
        encoding: encoding.into(),
        cardinality: cardinality.into(),
    }
}

fn build_evidence() -> Result<pb::IsoTransportEvidence, EvidenceErrorReason> {
    // These exhaustive patterns tie the evidence to both compiled handover
    // types so a field change must be reviewed with the emitted inventory.
    let OpenId4VpRedirectHandover {
        client_id,
        nonce,
        jwk_thumbprint_sha256,
        response_uri,
    } = &OpenId4VpRedirectHandover {
        client_id: ClientIdentifier::parse("evidence.example")
            .map_err(|_| EvidenceErrorReason::InvalidFixture)?,
        nonce: String::new(),
        jwk_thumbprint_sha256: Some([0_u8; SHA256_DIGEST_BYTES]),
        response_uri: String::new(),
    };
    let _ = (client_id, nonce, jwk_thumbprint_sha256, response_uri);
    let redirect = pb::IsoHandoverEvidence {
        iso_profile: PROFILE.into(),
        flow: "openid4vp_redirect".into(),
        rust_type: stringify!(OpenId4VpRedirectHandover).into(),
        fields: [
            field(stringify!(client_id), "openid4vp_client_identifier", "one"),
            field(stringify!(nonce), "tstr", "one"),
            field(
                stringify!(jwk_thumbprint_sha256),
                "32_byte_digest",
                "zero_or_one",
            ),
            field(stringify!(response_uri), "uri_tstr", "one"),
        ]
        .into_iter()
        .collect(),
        payload_semantics: PAYLOAD_SEMANTICS.into(),
    };

    let OpenId4VpDcApiHandover {
        origin,
        nonce,
        jwk_thumbprint_sha256,
    } = &OpenId4VpDcApiHandover {
        origin: String::new(),
        nonce: String::new(),
        jwk_thumbprint_sha256: None,
    };
    let _ = (origin, nonce, jwk_thumbprint_sha256);
    let dc_api = pb::IsoHandoverEvidence {
        iso_profile: PROFILE.into(),
        flow: "digital_credentials_api".into(),
        rust_type: stringify!(OpenId4VpDcApiHandover).into(),
        fields: [
            field(stringify!(origin), "origin_tstr", "one"),
            field(stringify!(nonce), "tstr", "one"),
            field(
                stringify!(jwk_thumbprint_sha256),
                "32_byte_digest",
                "zero_or_one",
            ),
        ]
        .into_iter()
        .collect(),
        payload_semantics: PAYLOAD_SEMANTICS.into(),
    };

    Ok(pb::IsoTransportEvidence {
        schema: "reallyme.identity.iso_transport_evidence.v1".into(),
        producer: pb::IsoEvidenceProducer {
            repository: "reallyme/openid4vp".into(),
            artifact: "compiled-rust-transport-models".into(),
        }
        .into(),
        transports: [redirect, dc_api].into_iter().collect(),
    })
}

fn main() -> Result<(), EvidenceErrorReason> {
    let evidence = build_evidence()?;
    let encoded =
        serde_json::to_vec_pretty(&evidence).map_err(|_| EvidenceErrorReason::Serialize)?;
    let stdout = io::stdout();
    let mut output = stdout.lock();
    output
        .write_all(&encoded)
        .and_then(|()| output.write_all(b"\n"))
        .map_err(|_| EvidenceErrorReason::Output)
}

#[cfg(test)]
#[path = "iso_transport_evidence/tests.rs"]
mod tests;
