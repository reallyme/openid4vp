// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::collections::BTreeMap;

use reallyme_openid4vp_dcql::QueryId;
use reallyme_openid4vp_formats::{
    encode_zk_prepared_persona_value, encode_zk_presentation_value,
    parse_zk_prepared_persona_value, parse_zk_presentation_value, proto_to_zk_presentation,
    zk_presentation_to_proto, ZkPresentationProtoErrorReason,
};
use reallyme_openid4vp_proto::generated::proto::reallyme::openid4vp::v1 as pb;
use reallyme_openid4vp_types::{AuthorizationResponse, PresentationValue, VpToken};

use crate::report_proto_error::OpenId4VpProtoError;
use crate::sensitive_json::{
    deserialize_sensitive_json, serialize_sensitive_json, MAX_PRESENTATION_JSON_BYTES,
};

/// Map a Rust AuthorizationResponse into the generated protobuf message.
pub fn authorization_response_to_proto(
    response: &AuthorizationResponse,
) -> Result<pb::AuthorizationResponse, OpenId4VpProtoError> {
    let vp_token = response
        .vp_token
        .iter()
        .map(|(query_id, presentations)| {
            let presentations = presentations
                .iter()
                .map(presentation_value_to_proto)
                .collect::<Result<Vec<_>, _>>()?;
            Ok(pb::VpTokenEntry {
                query_id: query_id.as_str().to_owned().into(),
                presentations: presentations.into(),
            })
        })
        .collect::<Result<Vec<_>, OpenId4VpProtoError>>()?;
    Ok(pb::AuthorizationResponse {
        vp_token: vp_token.into(),
        state: response.state.clone().map(Into::into),
    })
}

/// Map a generated protobuf AuthorizationResponse into the Rust response model.
pub fn proto_to_authorization_response(
    response: &pb::AuthorizationResponse,
) -> Result<AuthorizationResponse, OpenId4VpProtoError> {
    if response.vp_token.is_empty() {
        return Err(OpenId4VpProtoError::MissingField);
    }

    let mut vp_token: VpToken = BTreeMap::new();
    for entry in &response.vp_token {
        let query_id =
            QueryId::parse(&entry.query_id).map_err(|_| OpenId4VpProtoError::InvalidField)?;
        if entry.presentations.is_empty() {
            return Err(OpenId4VpProtoError::MissingField);
        }
        let presentations = entry
            .presentations
            .iter()
            .map(proto_to_presentation_value)
            .collect::<Result<Vec<_>, _>>()?;
        if vp_token.insert(query_id, presentations).is_some() {
            return Err(OpenId4VpProtoError::InvalidField);
        }
    }

    Ok(AuthorizationResponse {
        vp_token,
        state: response.state.as_deref().map(str::to_owned),
    })
}

fn presentation_value_to_proto(
    value: &PresentationValue,
) -> Result<pb::PresentationValue, OpenId4VpProtoError> {
    let kind = match value {
        PresentationValue::Compact(value) => {
            Some(pb::presentation_value::Kind::Compact(value.clone().into()))
        }
        PresentationValue::Json(json) => {
            if let Some(prepared) = parse_zk_prepared_persona_value(value)
                .map_err(|_| OpenId4VpProtoError::InvalidField)?
            {
                return Ok(pb::PresentationValue {
                    kind: Some(pb::presentation_value::Kind::ZkPreparedPersona(
                        prepared.to_vec().into(),
                    )),
                });
            }
            let presentation = parse_zk_presentation_value(value)
                .map_err(|_| OpenId4VpProtoError::InvalidField)?;
            if let Some(presentation) = presentation {
                return Ok(pb::PresentationValue {
                    kind: Some(pb::presentation_value::Kind::Zk(Box::new(
                        zk_presentation_to_proto(&presentation),
                    ))),
                });
            }
            let bytes = serialize_sensitive_json(json, MAX_PRESENTATION_JSON_BYTES)?;
            Some(pb::presentation_value::Kind::Json(bytes.into()))
        }
    };
    Ok(pb::PresentationValue { kind })
}

fn proto_to_presentation_value(
    value: &pb::PresentationValue,
) -> Result<PresentationValue, OpenId4VpProtoError> {
    let Some(kind) = value.kind.as_ref() else {
        return Err(OpenId4VpProtoError::MissingField);
    };
    match kind {
        pb::presentation_value::Kind::Compact(value) => {
            Ok(PresentationValue::Compact(value.as_ref().to_owned()))
        }
        pb::presentation_value::Kind::Json(value) => {
            deserialize_sensitive_json(value, MAX_PRESENTATION_JSON_BYTES)
                .map(PresentationValue::Json)
        }
        pb::presentation_value::Kind::Zk(value) => {
            let presentation =
                proto_to_zk_presentation(value.as_ref()).map_err(|error| match error.reason() {
                    ZkPresentationProtoErrorReason::MissingField => {
                        OpenId4VpProtoError::MissingField
                    }
                    ZkPresentationProtoErrorReason::InvalidEnumValue => {
                        OpenId4VpProtoError::InvalidEnumValue
                    }
                    ZkPresentationProtoErrorReason::InvalidField
                    | ZkPresentationProtoErrorReason::Shape(_) => OpenId4VpProtoError::InvalidField,
                })?;
            // Keep the same size policy as other JSON-native presentation values.
            let value = encode_zk_presentation_value(presentation)
                .map_err(|_| OpenId4VpProtoError::InvalidField)?;
            if let PresentationValue::Json(json) = &value {
                serialize_sensitive_json(json, MAX_PRESENTATION_JSON_BYTES)?;
            }
            Ok(value)
        }
        pb::presentation_value::Kind::ZkPreparedPersona(value) => {
            encode_zk_prepared_persona_value(value).map_err(|_| OpenId4VpProtoError::InvalidField)
        }
    }
}
