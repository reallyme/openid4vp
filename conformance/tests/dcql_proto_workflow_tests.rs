// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! DCQL selection through the generated Authorization Request transport.

#![allow(clippy::expect_used)]

use buffa::{Message, MessageField};
use reallyme_openid4vp_dcql::{
    credential_satisfies_query, evaluate_query, CredentialCandidate, CredentialFormat,
    DcqlErrorReason, EvaluationCredential, SelectedClaims,
};
use reallyme_openid4vp_proto::generated::proto::reallyme::openid4vp::v1 as pb;
use reallyme_openid4vp_proto_codec::{
    authorization_request_to_proto, proto_to_authorization_request,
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
        .with_format_metadata_json(br#"{"vct_values":["urn:example:pid"]}"#.to_vec())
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
        meta: Map::from_iter([("vct".to_owned(), json!("urn:example:pid"))]),
        claims: json!({"age_over_18": true}),
        cryptographic_holder_binding: true,
    };
    for query in [&before.dcql_query, &after.dcql_query] {
        assert!(credential_satisfies_query(&query.credentials[0], &candidate).expect("match"));
        let evaluation =
            evaluate_query(query, core::slice::from_ref(&candidate)).expect("evaluate");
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
        !credential_satisfies_query(&after.dcql_query.credentials[0], &candidate)
            .expect("the query and candidate are structurally valid")
    );
    assert_eq!(
        evaluate_query(&after.dcql_query, &[candidate])
            .expect_err("a string cannot satisfy the decoded boolean filter")
            .reason(),
        DcqlErrorReason::UnsatisfiedRequiredCredential
    );
}
