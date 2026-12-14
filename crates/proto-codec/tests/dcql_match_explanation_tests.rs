// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Generated wire coverage for privacy-safe DCQL match diagnostics.

use buffa::Message;
use reallyme_openid4vp_dcql::{CredentialMismatch, CredentialSourceMatch};
use reallyme_openid4vp_proto::generated::proto::reallyme::openid4vp::v1 as pb;
use reallyme_openid4vp_proto_codec::{
    dcql_match_explanation_to_proto, openid4vp_proto_from_json, openid4vp_proto_to_json,
    OpenId4VpProtoError,
};

#[test]
fn redacted_match_explanations_round_trip_through_protobuf_and_protojson(
) -> Result<(), OpenId4VpProtoError> {
    use pb::DcqlMatchDisposition;

    for (reason, disposition) in [
        (
            CredentialMismatch::Format,
            DcqlMatchDisposition::FormatMismatch,
        ),
        (
            CredentialMismatch::HolderBinding,
            DcqlMatchDisposition::HolderBindingRequired,
        ),
        (
            CredentialMismatch::Metadata,
            DcqlMatchDisposition::MetadataMismatch,
        ),
        (
            CredentialMismatch::TrustedAuthority,
            DcqlMatchDisposition::TrustedAuthorityMismatch,
        ),
        (
            CredentialMismatch::Claims,
            DcqlMatchDisposition::ClaimsUnsatisfied,
        ),
    ] {
        let explanation =
            dcql_match_explanation_to_proto(&CredentialSourceMatch::Unmatched(reason));
        let expected = pb::DcqlMatchExplanation {
            disposition: disposition.into(),
        };
        assert_eq!(explanation, expected);
        let json = openid4vp_proto_to_json(&explanation)?;
        let decoded = openid4vp_proto_from_json::<pb::DcqlMatchExplanation>(&json)?;
        assert_eq!(decoded.encode_to_vec(), expected.encode_to_vec());
    }
    Ok(())
}
