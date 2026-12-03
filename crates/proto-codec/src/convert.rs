// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Buffa protobuf transport mappings for OpenID4VP.
//!
//! Protobuf is the primary transport boundary. JSON helpers serialize and parse
//! the generated protobuf JSON shape; they do not define a second wire model.

use buffa::MessageField;
use reallyme_openid4vp_dcql::DcqlQuery;
use reallyme_openid4vp_proto::generated::proto::reallyme::openid4vp::v1 as pb;
use reallyme_openid4vp_types::{
    AuthorizationRequestObject, ClientMetadata, ResponseMode, ResponseType, TransactionData,
    VerifierInfoEntry, MAX_VERIFIER_INFO_DATA_BYTES, MAX_VERIFIER_INFO_ENTRIES,
};
use serde_json::Value as JsonValue;

use crate::map_client_identifier::{client_identifier_to_proto, proto_to_client_identifier};
use crate::report_proto_error::OpenId4VpProtoError;
use crate::sensitive_json::{
    deserialize_sensitive_json, serialize_sensitive_json, MAX_CLIENT_METADATA_JSON_BYTES,
    MAX_DCQL_JSON_BYTES, MAX_TRANSACTION_DATA_JSON_BYTES,
};

/// Map a Rust AuthorizationRequestObject into the generated protobuf message.
pub fn authorization_request_to_proto(
    request: &AuthorizationRequestObject,
) -> Result<pb::AuthorizationRequest, OpenId4VpProtoError> {
    let client_id = match request.client_id.as_ref() {
        Some(client_id) => MessageField::some(client_identifier_to_proto(client_id)),
        None => MessageField::none(),
    };
    let dcql_query_json = serialize_sensitive_json(&request.dcql_query, MAX_DCQL_JSON_BYTES)?;
    let transaction_data = match request.transaction_data.as_ref() {
        Some(values) => values
            .iter()
            .map(transaction_data_to_proto)
            .collect::<Result<Vec<_>, _>>()?,
        None => Vec::new(),
    };
    let verifier_info = match request.verifier_info.as_ref() {
        Some(entries) if !entries.is_empty() && entries.len() <= MAX_VERIFIER_INFO_ENTRIES => {
            MessageField::some(pb::VerifierInfoSet {
                entries: entries
                    .iter()
                    .map(verifier_info_to_proto)
                    .collect::<Result<Vec<_>, _>>()?
                    .into(),
            })
        }
        Some(_) => return Err(OpenId4VpProtoError::InvalidField),
        None => MessageField::none(),
    };
    let client_metadata = match request.client_metadata.as_ref() {
        Some(metadata) => MessageField::some(client_metadata_to_proto(metadata)?),
        None => MessageField::none(),
    };
    let expected_origins = match request.expected_origins.as_ref() {
        Some(origins) => origins.clone(),
        None => Vec::new(),
    };
    let aud = match request.aud.as_ref() {
        Some(audiences) => audiences.clone(),
        None => Vec::new(),
    };

    Ok(pb::AuthorizationRequest {
        client_id,
        response_type: buffa::EnumValue::from(response_type_to_proto(request.response_type)),
        response_mode: request
            .response_mode
            .map(response_mode_to_proto)
            .map(buffa::EnumValue::from),
        response_uri: request.response_uri.clone().map(Into::into),
        redirect_uri: request.redirect_uri.clone().map(Into::into),
        nonce: request.nonce.clone().into(),
        wallet_nonce: request.wallet_nonce.clone().map(Into::into),
        state: request.state.clone().map(Into::into),
        dcql_query_json: dcql_query_json.into(),
        transaction_data: transaction_data.into(),
        client_metadata,
        client_metadata_uri: request.client_metadata_uri.clone().map(Into::into),
        expected_origins: expected_origins.into_iter().map(Into::into).collect(),
        iss: request.iss.clone().map(Into::into),
        aud: aud.into_iter().map(Into::into).collect(),
        iat: request.iat,
        exp: request.exp,
        verifier_info,
    })
}

/// Map a generated protobuf AuthorizationRequest into the Rust request model.
pub fn proto_to_authorization_request(
    request: &pb::AuthorizationRequest,
) -> Result<AuthorizationRequestObject, OpenId4VpProtoError> {
    let response_type = proto_to_response_type(&request.response_type)?;
    let response_mode = match request.response_mode.as_ref() {
        Some(mode) => Some(proto_to_response_mode(mode)?),
        None => None,
    };
    let client_id = match request.client_id.as_option() {
        Some(client_id) => Some(proto_to_client_identifier(client_id)?),
        None => None,
    };
    let dcql_query: DcqlQuery =
        deserialize_sensitive_json(&request.dcql_query_json, MAX_DCQL_JSON_BYTES)?;
    reallyme_openid4vp_dcql::validate_query(&dcql_query)
        .map_err(|_| OpenId4VpProtoError::InvalidField)?;
    let transaction_data = if request.transaction_data.is_empty() {
        None
    } else {
        Some(
            request
                .transaction_data
                .iter()
                .map(proto_to_transaction_data)
                .collect::<Result<Vec<_>, _>>()?,
        )
    };
    let verifier_info = match request.verifier_info.as_option() {
        None => None,
        Some(info) => {
            if info.entries.is_empty() || info.entries.len() > MAX_VERIFIER_INFO_ENTRIES {
                return Err(OpenId4VpProtoError::InvalidField);
            }
            Some(
                info.entries
                    .iter()
                    .map(proto_to_verifier_info)
                    .collect::<Result<Vec<_>, _>>()?,
            )
        }
    };
    let client_metadata = match request.client_metadata.as_option() {
        Some(metadata) => Some(proto_to_client_metadata(metadata)?),
        None => None,
    };
    let expected_origins = if request.expected_origins.is_empty() {
        None
    } else {
        Some(
            request
                .expected_origins
                .iter()
                .map(|value| value.as_ref().to_owned())
                .collect(),
        )
    };
    let aud = if request.aud.is_empty() {
        None
    } else {
        Some(
            request
                .aud
                .iter()
                .map(|value| value.as_ref().to_owned())
                .collect(),
        )
    };

    Ok(AuthorizationRequestObject {
        client_id,
        response_type,
        response_mode,
        response_uri: request.response_uri.as_deref().map(str::to_owned),
        redirect_uri: request.redirect_uri.as_deref().map(str::to_owned),
        nonce: request.nonce.as_ref().to_owned(),
        wallet_nonce: request.wallet_nonce.as_deref().map(str::to_owned),
        state: request.state.as_deref().map(str::to_owned),
        dcql_query,
        transaction_data,
        client_metadata,
        client_metadata_uri: request.client_metadata_uri.as_deref().map(str::to_owned),
        verifier_info,
        expected_origins,
        iss: request.iss.as_deref().map(str::to_owned),
        aud,
        iat: request.iat,
        exp: request.exp,
    })
}

fn client_metadata_to_proto(
    metadata: &ClientMetadata,
) -> Result<pb::ClientMetadata, OpenId4VpProtoError> {
    let json = serialize_sensitive_json(&metadata.raw, MAX_CLIENT_METADATA_JSON_BYTES)?;
    Ok(pb::ClientMetadata { json: json.into() })
}

fn proto_to_client_metadata(
    metadata: &pb::ClientMetadata,
) -> Result<ClientMetadata, OpenId4VpProtoError> {
    let raw = deserialize_sensitive_json(&metadata.json, MAX_CLIENT_METADATA_JSON_BYTES)?;
    Ok(ClientMetadata { raw })
}

fn verifier_info_to_proto(
    entry: &VerifierInfoEntry,
) -> Result<pb::VerifierInfo, OpenId4VpProtoError> {
    entry.validate()?;
    Ok(pb::VerifierInfo {
        format: entry.format().to_owned().into(),
        data_json: serialize_sensitive_json(entry.data(), MAX_VERIFIER_INFO_DATA_BYTES)?.into(),
        credential_ids: entry
            .credential_ids()
            .map_or_else(MessageField::none, |ids| {
                MessageField::some(pb::VerifierInfoCredentialIds {
                    values: ids.iter().cloned().map(Into::into).collect(),
                })
            }),
    })
}

fn proto_to_verifier_info(
    entry: &pb::VerifierInfo,
) -> Result<VerifierInfoEntry, OpenId4VpProtoError> {
    let data: JsonValue =
        deserialize_sensitive_json(&entry.data_json, MAX_VERIFIER_INFO_DATA_BYTES)?;
    let credential_ids = match entry.credential_ids.as_option() {
        None => None,
        Some(ids) if !ids.values.is_empty() => Some(
            ids.values
                .iter()
                .map(|value| value.as_ref().to_owned())
                .collect(),
        ),
        Some(_) => return Err(OpenId4VpProtoError::InvalidField),
    };
    VerifierInfoEntry::try_new(entry.format.as_ref().to_owned(), data, credential_ids)
        .map_err(OpenId4VpProtoError::from)
}

fn transaction_data_to_proto(
    transaction_data: &TransactionData,
) -> Result<pb::TransactionData, OpenId4VpProtoError> {
    let payload_json =
        serialize_sensitive_json(transaction_data.payload(), MAX_TRANSACTION_DATA_JSON_BYTES)?;
    Ok(pb::TransactionData {
        r#type: transaction_data.transaction_type().to_owned().into(),
        credential_ids: transaction_data
            .credential_ids()
            .iter()
            .cloned()
            .map(Into::into)
            .collect(),
        payload_json: payload_json.into(),
        encoded_value: Some(transaction_data.encoded_value().to_owned().into()),
    })
}

fn proto_to_transaction_data(
    transaction_data: &pb::TransactionData,
) -> Result<TransactionData, OpenId4VpProtoError> {
    let payload: JsonValue = deserialize_sensitive_json(
        &transaction_data.payload_json,
        MAX_TRANSACTION_DATA_JSON_BYTES,
    )?;
    let value = match transaction_data.encoded_value.as_deref() {
        Some(encoded) => reallyme_openid4vp_types::decode_transaction_data_string(encoded)
            .map_err(|_| OpenId4VpProtoError::InvalidField)?,
        None => TransactionData::new(
            transaction_data.r#type.as_ref().to_owned(),
            transaction_data
                .credential_ids
                .iter()
                .map(|value| value.as_ref().to_owned())
                .collect(),
            payload.clone(),
        )
        .map_err(|_| OpenId4VpProtoError::InvalidField)?,
    };
    if value.transaction_type() != transaction_data.r#type.as_ref()
        || !value
            .credential_ids()
            .iter()
            .map(String::as_str)
            .eq(transaction_data.credential_ids.iter().map(AsRef::as_ref))
        || value.payload() != &payload
    {
        return Err(OpenId4VpProtoError::InvalidField);
    }
    Ok(value)
}

fn response_type_to_proto(response_type: ResponseType) -> pb::ResponseType {
    match response_type {
        ResponseType::VpToken => pb::ResponseType::VpToken,
    }
}

fn proto_to_response_type(
    response_type: &buffa::EnumValue<pb::ResponseType>,
) -> Result<ResponseType, OpenId4VpProtoError> {
    match response_type.as_known() {
        Some(pb::ResponseType::VpToken) => Ok(ResponseType::VpToken),
        Some(pb::ResponseType::Unspecified) | None => Err(OpenId4VpProtoError::InvalidEnumValue),
    }
}

pub(crate) fn response_mode_to_proto(response_mode: ResponseMode) -> pb::ResponseMode {
    match response_mode {
        ResponseMode::Fragment => pb::ResponseMode::Fragment,
        ResponseMode::FormPost => pb::ResponseMode::FormPost,
        ResponseMode::DirectPost => pb::ResponseMode::DirectPost,
        ResponseMode::DirectPostJwt => pb::ResponseMode::DirectPostJwt,
        ResponseMode::DcApi => pb::ResponseMode::DcApi,
        ResponseMode::DcApiJwt => pb::ResponseMode::DcApiJwt,
    }
}

pub(crate) fn proto_to_response_mode(
    response_mode: &buffa::EnumValue<pb::ResponseMode>,
) -> Result<ResponseMode, OpenId4VpProtoError> {
    match response_mode.as_known() {
        Some(pb::ResponseMode::Fragment) => Ok(ResponseMode::Fragment),
        Some(pb::ResponseMode::FormPost) => Ok(ResponseMode::FormPost),
        Some(pb::ResponseMode::DirectPost) => Ok(ResponseMode::DirectPost),
        Some(pb::ResponseMode::DirectPostJwt) => Ok(ResponseMode::DirectPostJwt),
        Some(pb::ResponseMode::DcApi) => Ok(ResponseMode::DcApi),
        Some(pb::ResponseMode::DcApiJwt) => Ok(ResponseMode::DcApiJwt),
        Some(pb::ResponseMode::Unspecified) | None => Err(OpenId4VpProtoError::InvalidEnumValue),
    }
}
