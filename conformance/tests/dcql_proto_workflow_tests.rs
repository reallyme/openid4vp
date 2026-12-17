// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! DCQL selection through the generated Authorization Request transport.

#![allow(clippy::expect_used)]

use buffa::{Message, MessageField};
use reallyme_openid4vp_dcql::{
    evaluate_query_with_types, sd_jwt_satisfies_query, CredentialCandidate, CredentialFormat,
    DcqlErrorReason, EvaluationCredential, SelectedClaims,
};
use reallyme_openid4vp_proto::generated::proto::reallyme::openid4vp::v1 as pb;
use reallyme_openid4vp_proto_codec::{
    authorization_request_to_proto, proto_to_authorization_request, DcqlMetadataExt,
};
use serde_json::{json, Map};

#[test]
fn evaluate_and_match_a_decoded_request_across_the_generated_boundary() {
    use pb::dcql_claim_value::Value;
    use pb::dcql_claims_path_component::Component;

    let allowed = pb::DcqlClaimValues::default().with_entries(vec![
        pb::DcqlClaimValue::default().with_value(Value::Boolean(true))
    ]);
    let claim = pb::DcqlClaimQuery::default()
        .with_path(vec![pb::DcqlClaimsPathComponent::default()
            .with_component(Component::Name("age_over_18".into()))])
        .with_values(allowed);
    let requested = pb::DcqlCredentialQuery::default()
        .with_id("pid")
        .with_format("dc+sd-jwt")
        .with_sd_jwt_metadata(
            pb::DcqlSdJwtMetadata::default().with_vct_values(vec!["urn:example:pid".into()]),
        )
        .expect("typed metadata")
        .with_claims(pb::DcqlClaims::default().with_entries(vec![claim]))
        .with_require_cryptographic_holder_binding(true);
    let mut request = pb::AuthorizationRequest::default()
        .with_nonce("0123456789abcdef")
        .with_response_type(pb::ResponseType::VpToken);
    request.dcql_query =
        MessageField::some(pb::DcqlQuery::default().with_credentials(vec![requested]));

    let before = proto_to_authorization_request(&request).expect("generated query maps to domain");
    let encoded = authorization_request_to_proto(&before)
        .expect("domain maps to generated authorization request")
        .encode_to_vec();
    let decoded = pb::AuthorizationRequest::decode(&mut encoded.as_slice())
        .expect("decode the generated authorization request");
    let after = proto_to_authorization_request(&decoded).expect("decoded query maps to domain");
    assert_eq!(before.dcql_query, after.dcql_query);

    let mut candidate = CredentialCandidate {
        id: EvaluationCredential::new("candidate".to_owned()).expect("fixture credential id"),
        format: CredentialFormat::new(CredentialFormat::DC_SD_JWT.to_owned())
            .expect("selected credential format"),
        meta: Map::new(),
        claims: json!({"age_over_18": true}),
        cryptographic_holder_binding: true,
    };
    let mut types = reallyme_sd_jwt::SdJwtVcTypeClaims::default().with_vct("urn:example:pid:2");
    types.aka_vcts.push("urn:example:pid".into());
    for query in [&before.dcql_query, &after.dcql_query] {
        assert!(sd_jwt_satisfies_query(&query.credentials[0], &candidate, &types).expect("match"));
        let evaluation =
            evaluate_query_with_types(query, &[(&candidate, Some(&types))]).expect("evaluate");
        assert_eq!(evaluation.matches[0].query_id.as_str(), "pid");
        assert_eq!(
            evaluation.matches[0].credentials[0].credential_id,
            candidate.id
        );
        assert_eq!(
            evaluation.matches[0].credentials[0].claims,
            SelectedClaims::AllRequired
        );
    }

    candidate.claims = json!({"age_over_18": "true"});
    assert!(
        !sd_jwt_satisfies_query(&after.dcql_query.credentials[0], &candidate, &types)
            .expect("the query and candidate are structurally valid")
    );
    assert_eq!(
        evaluate_query_with_types(&after.dcql_query, &[(&candidate, Some(&types))])
            .expect_err("a string cannot satisfy the decoded boolean filter")
            .reason(),
        DcqlErrorReason::UnsatisfiedRequiredCredential
    );
}

fn request_with_metadata(credential: pb::DcqlCredentialQuery) -> pb::AuthorizationRequest {
    pb::AuthorizationRequest::default()
        .with_nonce("0123456789abcdef")
        .with_response_type(pb::ResponseType::VpToken)
        .with_dcql_query(pb::DcqlQuery::default().with_credentials(vec![credential]))
}

#[test]
fn typed_readers_preserve_legacy_bytes_and_reject_unrepresented_extensions() {
    for (format, bytes, typed) in [
        (
            "dc+sd-jwt",
            br#"{"vct_values":["urn:a","urn:b"]}"#.as_slice(),
            true,
        ),
        (
            "mso_mdoc",
            br#"{"doctype_value":"org.iso.18013.5.1.mDL"}"#.as_slice(),
            true,
        ),
        (
            "dc+sd-jwt",
            br#"{"vct_values":["urn:a"],"extension":true}"#.as_slice(),
            false,
        ),
    ] {
        let legacy = request_with_metadata(
            pb::DcqlCredentialQuery::default()
                .with_id("id")
                .with_format(format)
                .with_format_metadata_json(bytes.to_vec()),
        );
        let domain = proto_to_authorization_request(&legacy).expect("read legacy request");
        let upgraded = authorization_request_to_proto(&domain).expect("encode");
        let credential = &upgraded
            .dcql_query
            .as_option()
            .expect("typed query")
            .credentials[0];
        assert_eq!(
            credential.sd_jwt_metadata().is_ok(),
            typed && format == "dc+sd-jwt"
        );
        assert_eq!(
            credential.mdoc_metadata().is_ok(),
            typed && format == "mso_mdoc"
        );
        if typed {
            assert_eq!(credential.format_metadata_json.as_slice(), bytes);
        }
        assert_eq!(
            proto_to_authorization_request(&upgraded)
                .expect("new reader")
                .dcql_query,
            domain.dcql_query
        );
    }
}

#[test]
fn rejects_conflicting_mistyped_or_invalid_metadata() {
    let sd = pb::DcqlSdJwtMetadata::default().with_vct_values(vec!["urn:pid".into()]);
    let mdoc = pb::DcqlMdocMetadata::default().with_doctype_value("org.iso.18013.5.1.mDL");
    let base = pb::DcqlCredentialQuery::default()
        .with_id("pid")
        .with_format("dc+sd-jwt");
    let typed = base
        .clone()
        .with_sd_jwt_metadata(sd.clone())
        .expect("valid SD-JWT query");
    assert_eq!(typed.sd_jwt_metadata().expect("read types"), sd);
    assert!(typed.clone().with_sd_jwt_metadata(sd).is_err());
    assert!(typed.with_format("mso_mdoc").mdoc_metadata().is_err());
    assert!(base.clone().with_mdoc_metadata(mdoc.clone()).is_err());
    let document = base.clone().with_format("mso_mdoc");
    assert_eq!(
        document
            .clone()
            .with_mdoc_metadata(mdoc.clone())
            .expect("valid mdoc")
            .mdoc_metadata()
            .expect("read doctype"),
        mdoc
    );
    assert!(document
        .with_mdoc_metadata(pb::DcqlMdocMetadata::default())
        .is_err());
    assert!(proto_to_authorization_request(&request_with_metadata(base.clone())).is_err());
    for invalid in [
        pb::DcqlSdJwtMetadata::default(),
        pb::DcqlSdJwtMetadata::default().with_vct_values(vec!["urn:pid".into(), "".into()]),
        pb::DcqlSdJwtMetadata::default().with_vct_values(vec!["urn:pid".into(); 129]),
        pb::DcqlSdJwtMetadata::default().with_vct_values(vec!["x".repeat(2049).into()]),
    ] {
        assert!(base.clone().with_sd_jwt_metadata(invalid).is_err());
    }
}

#[test]
fn standalone_query_uses_the_generated_api_and_the_request_validation_rules() {
    use reallyme_openid4vp_proto_codec::{
        dcql_query_to_proto, openid4vp_proto_from_json, openid4vp_proto_to_json,
        proto_to_dcql_query,
    };
    let metadata = pb::DcqlSdJwtMetadata::default()
        .with_vct_values(vec!["https://credentials.example/pid".into()]);
    let requested = pb::DcqlCredentialQuery::default()
        .with_id("pid")
        .with_format("dc+sd-jwt")
        .with_sd_jwt_metadata(metadata)
        .expect("valid metadata");
    let query = pb::DcqlQuery::default().with_credentials(vec![requested]);
    let wire = openid4vp_proto_to_json(&query).expect("generated projection");
    let decoded: pb::DcqlQuery = openid4vp_proto_from_json(&wire).expect("generated decoder");
    assert_eq!(decoded, query);
    let validated = proto_to_dcql_query(&decoded).expect("valid metadata");
    let projected = dcql_query_to_proto(&validated).expect("project");
    assert_eq!(
        proto_to_dcql_query(&projected).expect("validate"),
        validated
    );
    assert!(proto_to_dcql_query(&pb::DcqlQuery::default()).is_err());
    for invalid in [
        r#"{"vct_values":["urn:type"],"aka_vcts":["urn:other"]}"#,
        r#"{"vct_values":["urn:type"],"vct_values":["urn:other"]}"#,
        r#"{"vct_values":[false]}"#,
    ] {
        assert!(openid4vp_proto_from_json::<pb::DcqlSdJwtMetadata>(invalid).is_err());
    }
}
