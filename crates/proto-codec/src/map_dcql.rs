// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use buffa::{Message, MessageField, SizeCache};
use reallyme_openid4vp_dcql::{
    validate_query, ClaimQuery, ClaimSet, ClaimValue, ClaimsPath, ClaimsPathComponent,
    CredentialFormat, CredentialMismatch, CredentialQuery, CredentialSetQuery,
    CredentialSourceMatch, DcqlError, DcqlQuery, QueryId, TrustedAuthorityQuery,
};
use reallyme_openid4vp_proto::generated::proto::reallyme::openid4vp::v1 as pb;
use reallyme_openid4vp_wallet::{VerifiedWalletRequest, WalletAuthorizationRequest};

use crate::sensitive_json::{
    deserialize_sensitive_json, serialize_sensitive_json, MAX_DCQL_JSON_BYTES,
};
use crate::OpenId4VpProtoError;

const MAX_DCQL_PROTO_BYTES: u32 = 256 * 1024;

/// Project a credential decision without serializing the selected claims.
pub fn dcql_match_explanation_to_proto(
    decision: &CredentialSourceMatch<'_>,
) -> pb::DcqlMatchExplanation {
    use pb::DcqlMatchDisposition;

    let disposition = match decision {
        CredentialSourceMatch::Matched(_) => DcqlMatchDisposition::Matched,
        CredentialSourceMatch::Unmatched(reason) => match reason {
            CredentialMismatch::Format => DcqlMatchDisposition::FormatMismatch,
            CredentialMismatch::HolderBinding => DcqlMatchDisposition::HolderBindingRequired,
            CredentialMismatch::Metadata => DcqlMatchDisposition::MetadataMismatch,
            CredentialMismatch::TrustedAuthority => DcqlMatchDisposition::TrustedAuthorityMismatch,
            CredentialMismatch::Claims => DcqlMatchDisposition::ClaimsUnsatisfied,
        },
    };
    pb::DcqlMatchExplanation {
        disposition: disposition.into(),
    }
}

/// Project the DCQL requirements into the generated protobuf message.
///
/// # Errors
///
/// Returns a codec error if the query is invalid or exceeds the DCQL metadata
/// or protobuf size limits.
pub fn dcql_query_to_proto(query: &DcqlQuery) -> Result<pb::DcqlQuery, OpenId4VpProtoError> {
    validate_query(query).map_err(invalid_dcql)?;
    let message = pb::DcqlQuery {
        credentials: query
            .credentials
            .iter()
            .map(credential_to_proto)
            .collect::<Result<_, _>>()?,
        credential_sets: MessageField::from(query.credential_sets.as_ref().map(|sets| {
            pb::DcqlCredentialSets {
                entries: sets
                    .iter()
                    .map(|set| pb::DcqlCredentialSet {
                        options: set.options.iter().map(|ids| ids_to_proto(ids)).collect(),
                        required: Some(set.required),
                    })
                    .collect(),
            }
        })),
    };
    check_size(&message)?;
    Ok(message)
}

/// Read the requirements from a verified Wallet request for display.
///
/// The result describes what the Verifier requested. Credential availability,
/// matching, and consent are decisions for the Wallet's disclosure flow.
///
/// # Errors
///
/// Returns the same validation and size errors as [`dcql_query_to_proto`].
pub fn explain_presentation_request(
    request: &VerifiedWalletRequest,
) -> Result<pb::DcqlQuery, OpenId4VpProtoError> {
    dcql_query_to_proto(&request.request().dcql_query)
}

/// Validate a generated DCQL request with the same bounds and metadata
/// rules as an embedded authorization request.
pub fn proto_to_dcql_query(query: &pb::DcqlQuery) -> Result<DcqlQuery, OpenId4VpProtoError> {
    decode_dcql_query(Some(query), &[])
}

pub(crate) fn decode_dcql_query(
    typed: Option<&pb::DcqlQuery>,
    legacy_json: &[u8],
) -> Result<DcqlQuery, OpenId4VpProtoError> {
    let query = match (typed, legacy_json) {
        (Some(query), []) => {
            check_size(query)?;
            // Keep converted credentials under the domain's zeroizing owner
            // while decoding later fields that can still fail validation.
            let mut decoded = DcqlQuery {
                credentials: Vec::new(),
                credential_sets: None,
            };
            for credential in &query.credentials {
                decoded.credentials.push(credential_from_proto(credential)?);
            }
            decoded.credential_sets = query
                .credential_sets
                .as_option()
                .map(|sets| {
                    sets.entries
                        .iter()
                        .map(|set| {
                            Ok(CredentialSetQuery {
                                options: set
                                    .options
                                    .iter()
                                    .map(ids_from_proto)
                                    .collect::<Result<_, _>>()?,
                                required: set.required.unwrap_or(true),
                            })
                        })
                        .collect::<Result<_, OpenId4VpProtoError>>()
                })
                .transpose()?;
            decoded
        }
        (None, []) => return Err(OpenId4VpProtoError::MissingField),
        (None, json) => deserialize_sensitive_json(json, MAX_DCQL_JSON_BYTES)?,
        // A consumer must have one authoritative query when binding the
        // presentation. Accepting both forms would permit disagreeing readers.
        (Some(_), _) => return Err(OpenId4VpProtoError::InvalidField),
    };
    validate_query(&query).map_err(invalid_dcql)?;
    Ok(query)
}

fn check_size(query: &pb::DcqlQuery) -> Result<(), OpenId4VpProtoError> {
    if query.compute_size(&mut SizeCache::new()) > MAX_DCQL_PROTO_BYTES {
        return Err(OpenId4VpProtoError::InvalidField);
    }
    Ok(())
}

fn credential_to_proto(
    query: &CredentialQuery,
) -> Result<pb::DcqlCredentialQuery, OpenId4VpProtoError> {
    Ok(pb::DcqlCredentialQuery {
        id: query.id.as_str().into(),
        format: query.format.as_str().into(),
        multiple: query.multiple,
        format_metadata_json: serialize_sensitive_json(&query.meta, MAX_DCQL_JSON_BYTES)?.into(),
        trusted_authorities: MessageField::from(query.trusted_authorities.as_ref().map(
            |authorities| {
                pb::DcqlTrustedAuthorities {
                    entries: authorities
                        .iter()
                        .map(|authority| pb::DcqlTrustedAuthority {
                            r#type: authority.authority_type.as_str().into(),
                            values: authority
                                .values
                                .iter()
                                .map(|value| value.as_str().into())
                                .collect(),
                        })
                        .collect(),
                }
            },
        )),
        require_cryptographic_holder_binding: Some(query.require_cryptographic_holder_binding),
        claims: MessageField::from(query.claims.as_ref().map(|claims| pb::DcqlClaims {
            entries: claims.iter().map(claim_to_proto).collect(),
        })),
        claim_sets: MessageField::from(query.claim_sets.as_ref().map(|sets| {
            pb::DcqlIdOptions {
                options: sets
                    .iter()
                    .map(|claim_set| ids_to_proto(&claim_set.0))
                    .collect(),
            }
        })),
    })
}

pub(super) fn credential_from_proto(
    query: &pb::DcqlCredentialQuery,
) -> Result<CredentialQuery, OpenId4VpProtoError> {
    Ok(CredentialQuery {
        id: QueryId::parse(&query.id).map_err(invalid_dcql)?,
        format: CredentialFormat::new(query.format.to_string()).map_err(invalid_dcql)?,
        multiple: query.multiple,
        meta: deserialize_sensitive_json(&query.format_metadata_json, MAX_DCQL_JSON_BYTES)?,
        trusted_authorities: query.trusted_authorities.as_option().map(|authorities| {
            authorities
                .entries
                .iter()
                .map(|authority| TrustedAuthorityQuery {
                    authority_type: authority.r#type.to_string(),
                    values: authority
                        .values
                        .iter()
                        .map(|value| value.as_ref().to_owned())
                        .collect(),
                })
                .collect()
        }),
        require_cryptographic_holder_binding: query
            .require_cryptographic_holder_binding
            .unwrap_or(true),
        claims: query
            .claims
            .as_option()
            .map(|claims| {
                claims
                    .entries
                    .iter()
                    .map(claim_from_proto)
                    .collect::<Result<_, _>>()
            })
            .transpose()?,
        claim_sets: query
            .claim_sets
            .as_option()
            .map(|sets| {
                sets.options
                    .iter()
                    .map(|ids| ids_from_proto(ids).map(ClaimSet))
                    .collect::<Result<_, _>>()
            })
            .transpose()?,
    })
}

fn claim_to_proto(claim: &ClaimQuery) -> pb::DcqlClaimQuery {
    use pb::dcql_claim_value::Value;
    use pb::dcql_claims_path_component::Component;

    pb::DcqlClaimQuery {
        id: claim.id.as_ref().map(|id| id.as_str().into()),
        path: claim
            .path
            .components()
            .iter()
            .map(|component| pb::DcqlClaimsPathComponent {
                component: Some(match component {
                    ClaimsPathComponent::Name(name) => Component::Name(name.as_str().into()),
                    ClaimsPathComponent::Index(index) => Component::Index(*index),
                    ClaimsPathComponent::All => {
                        Component::AllElements(Box::new(pb::DcqlClaimsPathAllElements {}))
                    }
                }),
            })
            .collect(),
        values: MessageField::from(claim.values.as_ref().map(|values| {
            pb::DcqlClaimValues {
                entries: values
                    .iter()
                    .map(|value| pb::DcqlClaimValue {
                        value: Some(match value {
                            ClaimValue::String(text) => Value::Text(text.as_str().into()),
                            ClaimValue::Integer(integer) => Value::Integer(*integer),
                            ClaimValue::Boolean(boolean) => Value::Boolean(*boolean),
                        }),
                    })
                    .collect(),
            }
        })),
        intent_to_retain: claim.intent_to_retain,
    }
}

fn claim_from_proto(claim: &pb::DcqlClaimQuery) -> Result<ClaimQuery, OpenId4VpProtoError> {
    use pb::dcql_claim_value::Value;
    use pb::dcql_claims_path_component::Component;

    let path = claim
        .path
        .iter()
        .map(|component| match component.component.as_ref() {
            Some(Component::Name(name)) => Ok(ClaimsPathComponent::Name(name.to_string())),
            Some(Component::Index(index)) => Ok(ClaimsPathComponent::Index(*index)),
            Some(Component::AllElements(_)) => Ok(ClaimsPathComponent::All),
            None => Err(OpenId4VpProtoError::MissingField),
        })
        .collect::<Result<_, _>>()?;
    let values = claim
        .values
        .as_option()
        .map(|values| {
            values
                .entries
                .iter()
                .map(|entry| match entry.value.as_ref() {
                    Some(Value::Text(text)) => Ok(ClaimValue::String(text.to_string())),
                    Some(Value::Integer(integer)) => Ok(ClaimValue::Integer(*integer)),
                    Some(Value::Boolean(boolean)) => Ok(ClaimValue::Boolean(*boolean)),
                    None => Err(OpenId4VpProtoError::MissingField),
                })
                .collect::<Result<_, _>>()
        })
        .transpose()?;
    Ok(ClaimQuery {
        id: claim
            .id
            .as_deref()
            .map(QueryId::parse)
            .transpose()
            .map_err(invalid_dcql)?,
        path: ClaimsPath(path),
        values,
        intent_to_retain: claim.intent_to_retain,
    })
}

fn ids_to_proto(ids: &[QueryId]) -> pb::DcqlIdList {
    pb::DcqlIdList {
        ids: ids.iter().map(|id| id.as_str().into()).collect(),
    }
}

fn ids_from_proto(ids: &pb::DcqlIdList) -> Result<Vec<QueryId>, OpenId4VpProtoError> {
    ids.ids
        .iter()
        .map(|id| QueryId::parse(id).map_err(invalid_dcql))
        .collect()
}

fn invalid_dcql(_: DcqlError) -> OpenId4VpProtoError {
    OpenId4VpProtoError::InvalidField
}
