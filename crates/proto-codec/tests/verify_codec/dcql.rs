// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use buffa::Message;
use reallyme_openid4vp_dcql::{
    validate_query, ClaimQuery, ClaimSet, ClaimValue, ClaimsPath, ClaimsPathComponent,
    CredentialFormat, CredentialQuery, CredentialSetQuery, DcqlQuery, QueryId,
    TrustedAuthorityQuery,
};
use reallyme_openid4vp_proto::generated::proto::reallyme::openid4vp::v1 as pb;
use reallyme_openid4vp_proto_codec::{
    dcql_query_to_proto, decode_session_record, encode_session_record, session_record_to_proto,
    OpenId4VpProtoError, MAX_DCQL_JSON_BYTES,
};
use serde_json::{json, Map as JsonMap};

use super::{dcql_query, verifier_session};

#[test]
fn all_elements_selector_retains_its_binary_and_protojson_encoding() {
    // Field 3 carries a zero-length message. Its presence is the selector.
    let wire = [0x1a, 0x00];
    let from_wire = pb::DcqlClaimsPathComponent::decode(&mut wire.as_slice())
        .expect("field 3 decodes as a present selector");
    let expected = pb::DcqlClaimsPathComponent {
        component: Some(pb::dcql_claims_path_component::Component::AllElements(
            Box::new(pb::DcqlClaimsPathAllElements {}),
        )),
    };
    assert_eq!(from_wire, expected);
    assert_eq!(expected.encode_to_vec(), wire);

    let json = json!({"allElements": {}});
    let from_json: pb::DcqlClaimsPathComponent =
        serde_json::from_value(json.clone()).expect("an empty object selects every element");
    assert_eq!(from_json, expected);
    assert_eq!(
        serde_json::to_value(&expected).expect("selector encodes"),
        json
    );
    assert!(pb::DcqlClaimsPathComponent::decode(&mut [0x1a].as_slice()).is_err());
    assert!(serde_json::from_value::<pb::DcqlClaimsPathComponent>(
        json!({"allElements": {"unexpected": true}})
    )
    .is_err());
}

#[test]
fn generated_dcql_round_trips_typed_selectors_and_optional_constraints() {
    let mut session = verifier_session();
    let credential = &mut session.dcql_query.credentials[0];
    let claim_id = QueryId::parse("claim").expect("valid claim identifier");
    let alternate_claim_id = QueryId::parse("alternate").expect("valid alternate claim ID");
    credential.claims = Some(vec![
        ClaimQuery {
            id: Some(claim_id.clone()),
            path: ClaimsPath(vec![
                ClaimsPathComponent::Name("values".to_owned()),
                ClaimsPathComponent::Index(0),
                ClaimsPathComponent::All,
            ]),
            values: Some(vec![
                ClaimValue::String("value".to_owned()),
                ClaimValue::Integer(-23),
                ClaimValue::Boolean(false),
            ]),
            intent_to_retain: None,
        },
        ClaimQuery {
            id: Some(alternate_claim_id.clone()),
            path: ClaimsPath(vec![ClaimsPathComponent::Name("age_over_18".to_owned())]),
            values: Some(vec![ClaimValue::Boolean(true)]),
            intent_to_retain: None,
        },
    ]);
    credential.claim_sets = Some(vec![
        ClaimSet(vec![claim_id]),
        ClaimSet(vec![alternate_claim_id]),
    ]);
    credential.require_cryptographic_holder_binding = false;
    credential.trusted_authorities = Some(vec![TrustedAuthorityQuery {
        authority_type: "openid_federation".to_owned(),
        values: vec!["https://trust.example".to_owned()],
    }]);
    let mdoc_id = QueryId::parse("mdoc").expect("valid mdoc query ID");
    session.dcql_query.credential_sets = Some(vec![CredentialSetQuery {
        options: vec![vec![credential.id.clone()], vec![mdoc_id.clone()]],
        required: false,
    }]);
    session.dcql_query.credentials.push(CredentialQuery {
        id: mdoc_id,
        format: CredentialFormat::new(CredentialFormat::MSO_MDOC.to_owned())
            .expect("valid mdoc format"),
        multiple: false,
        meta: JsonMap::from_iter([("doctype_value".to_owned(), json!("org.iso.18013.5.1.mDL"))]),
        trusted_authorities: None,
        require_cryptographic_holder_binding: true,
        claims: Some(
            [
                ("age_over_18", Some(false)),
                ("age_over_21", None),
                ("age_over_65", Some(true)),
            ]
            .into_iter()
            .map(|(element, intent_to_retain)| ClaimQuery {
                id: None,
                path: ClaimsPath(vec![
                    ClaimsPathComponent::Name("org.iso.18013.5.1".to_owned()),
                    ClaimsPathComponent::Name(element.to_owned()),
                ]),
                values: Some(vec![ClaimValue::Boolean(true)]),
                intent_to_retain,
            })
            .collect(),
        ),
        claim_sets: None,
    });
    let bytes = encode_session_record(&session).expect("encode generated DCQL");
    assert_eq!(
        decode_session_record(&bytes).expect("decode generated DCQL"),
        session
    );

    let standalone = dcql_query_to_proto(&session.dcql_query).expect("project the query alone");
    let mut proto = session_record_to_proto(&session).expect("map the valid session to protobuf");
    assert_eq!(proto.dcql_query.as_option(), Some(&standalone));
    let query = proto
        .dcql_query
        .as_option_mut()
        .expect("typed query is present");
    let claims = query
        .credentials
        .get_mut(0)
        .expect("typed credential is present")
        .claims
        .as_option_mut()
        .expect("typed claims are present");
    let claim = claims.entries.get_mut(0).expect("typed claim is present");
    claim
        .path
        .get_mut(0)
        .expect("typed path is present")
        .component = None;
    assert_eq!(
        decode_session_record(&proto.encode_to_vec()),
        Err(OpenId4VpProtoError::MissingField)
    );
}

#[test]
fn standalone_dcql_projection_rejects_invalid_and_oversized_queries() {
    let empty = DcqlQuery {
        credentials: Vec::new(),
        credential_sets: None,
    };
    assert_eq!(
        dcql_query_to_proto(&empty),
        Err(OpenId4VpProtoError::InvalidField)
    );

    let mut oversized = dcql_query();
    oversized.credentials[0].claims = Some(vec![ClaimQuery {
        id: None,
        path: ClaimsPath(vec![ClaimsPathComponent::Name("given_name".to_owned())]),
        values: Some(vec![ClaimValue::String("x".repeat(MAX_DCQL_JSON_BYTES))]),
        intent_to_retain: None,
    }]);
    // The value fits the domain model. Its encoded query exceeds the transport cap.
    validate_query(&oversized).expect("the oversized query is structurally valid");
    assert_eq!(
        dcql_query_to_proto(&oversized),
        Err(OpenId4VpProtoError::InvalidField)
    );
}
