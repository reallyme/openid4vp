// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#[test]
fn maps_dc_api_request_options() {
    let request = AuthorizationRequestObject {
        client_id: None,
        response_type: ResponseType::VpToken,
        response_mode: Some(ResponseMode::DcApi),
        response_uri: None,
        redirect_uri: None,
        nonce: "0123456789abcdef".to_owned(),
        wallet_nonce: None,
        state: None,
        dcql_query: dcql_query(),
        transaction_data: None,
        client_metadata: None,
        client_metadata_uri: None,
        verifier_info: None,
        expected_origins: None,
        iss: None,
        aud: None,
        iat: None,
        exp: None,
    };
    let entry =
        DigitalCredentialGetRequest::new(DcApiProtocol::v1(DcApiRequestKind::Unsigned), request)
            .expect("test DC API request is valid");
    let options = DigitalCredentialRequestOptions::new(vec![entry])
        .expect("test DC API request options are valid");

    let proto = digital_credential_request_options_to_proto(&options).expect("DC API options map");
    let mapped =
        proto_to_digital_credential_request_options(&proto).expect("DC API options map back");

    assert_eq!(mapped, options);
}
#[test]
fn rejects_dc_api_protocol_data_mismatch_in_proto() {
    let request = AuthorizationRequestObject {
        client_id: None,
        response_type: ResponseType::VpToken,
        response_mode: Some(ResponseMode::DcApi),
        response_uri: None,
        redirect_uri: None,
        nonce: "0123456789abcdef".to_owned(),
        wallet_nonce: None,
        state: None,
        dcql_query: dcql_query(),
        transaction_data: None,
        client_metadata: None,
        client_metadata_uri: None,
        verifier_info: None,
        expected_origins: None,
        iss: None,
        aud: None,
        iat: None,
        exp: None,
    };
    let entry =
        DigitalCredentialGetRequest::new(DcApiProtocol::v1(DcApiRequestKind::Unsigned), request)
            .expect("test DC API request is valid");
    let options = DigitalCredentialRequestOptions::new(vec![entry])
        .expect("test DC API request options are valid");
    let mut proto =
        digital_credential_request_options_to_proto(&options).expect("DC API options map");
    proto.requests.get_mut(0).expect("fixture has a request").protocol = "openid4vp-v1-signed".to_owned().into();

    proto_to_digital_credential_request_options(&proto)
        .expect_err("the protocol identifier must agree with the protobuf oneof");
}

#[test]
fn receives_and_round_trips_plain_dc_api_response() {
    use reallyme_openid4vp_dc_api::DcApiAuthorizationResponse;
    use reallyme_openid4vp_proto_codec::{
        dc_api_authorization_response_to_proto, proto_to_dc_api_authorization_response,
    };

    let data = AuthorizationResponse::single(
        QueryId::parse("pid").expect("valid fixture query id"),
        vec![PresentationValue::Compact(
            "example-presentation".to_owned(),
        )],
        None,
    )
    .expect("valid DC API response");
    let expected = DcApiAuthorizationResponse { data };
    let wire = dc_api_authorization_response_to_proto(&expected)
        .expect("encode DC API response")
        .encode_to_vec();
    let proto = pb::DcApiAuthorizationResponse::decode(&mut wire.as_slice())
        .expect("decode generated response wire bytes");
    let actual = proto_to_dc_api_authorization_response(&proto).expect("decode response data");

    assert_eq!(actual, expected);
    assert!(actual.data.state.is_none());
}

#[test]
fn decodes_dc_api_response_under_the_exact_query_id() {
    use reallyme_openid4vp_proto_codec::proto_to_dc_api_authorization_response;

    let response = AuthorizationResponse::single(
        QueryId::parse("pid").expect("valid query identifier"),
        vec![PresentationValue::Compact("example-presentation".to_owned())],
        None,
    )
    .expect("valid DC API response");
    let producer = pb::DcApiAuthorizationResponse::default().with_data(
        authorization_response_to_proto(&response).expect("valid generated response"),
    );
    let decoded = proto_to_dc_api_authorization_response(&producer).expect("decode response");
    assert_eq!(decoded.data, response);
}

#[test]
fn rejects_missing_or_empty_dc_api_response_data() {
    use reallyme_openid4vp_proto_codec::{
        proto_to_dc_api_authorization_response, proto_to_encrypted_dc_api_authorization_response,
    };

    let missing = pb::DcApiAuthorizationResponse::default();
    assert_eq!(
        proto_to_dc_api_authorization_response(&missing),
        Err(OpenId4VpProtoError::MissingField)
    );

    let mut empty = missing;
    empty.data = MessageField::some(pb::AuthorizationResponse::default());
    assert_eq!(
        proto_to_dc_api_authorization_response(&empty),
        Err(OpenId4VpProtoError::MissingField)
    );
    assert_eq!(
        proto_to_encrypted_dc_api_authorization_response(
            &pb::EncryptedDcApiAuthorizationResponse::default()
        ),
        Err(OpenId4VpProtoError::InvalidField)
    );
}
