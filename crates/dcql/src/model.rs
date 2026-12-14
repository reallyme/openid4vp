// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use core::fmt;

use serde::de::{value::MapAccessDeserializer, Error as DeError, MapAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::{Map as JsonMap, Value as JsonValue};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{DcqlError, DcqlErrorReason};

#[path = "model_zeroize.rs"]
mod model_zeroize;

/// Maximum query identifier length accepted by this implementation.
pub const MAX_QUERY_ID_BYTES: usize = 128;
/// Maximum encoded DCQL JSON accepted by the public parser.
pub const MAX_DCQL_JSON_BYTES: usize = 256 * 1024;

// Serde's default struct decoder also accepts positional arrays. DCQL objects
// require named members, including when nested inside a signed request object.
macro_rules! dcql_object {
    ($model:ident) => {
        impl<'de> Deserialize<'de> for $model {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                struct ObjectVisitor;

                impl<'de> Visitor<'de> for ObjectVisitor {
                    type Value = $model;

                    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                        formatter.write_str("a DCQL object with named members")
                    }

                    fn visit_map<M: MapAccess<'de>>(self, map: M) -> Result<$model, M::Error> {
                        $model::deserialize(MapAccessDeserializer::new(map))
                    }
                }

                deserializer.deserialize_map(ObjectVisitor)
            }
        }

        impl Serialize for $model {
            fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                $model::serialize(self, serializer)
            }
        }
    };
}

/// Strong identifier for DCQL Credential Queries and claim entries.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct QueryId(String);

impl Zeroize for QueryId {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl Drop for QueryId {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for QueryId {}

impl QueryId {
    /// Parse and validate a DCQL identifier.
    pub fn parse(value: &str) -> Result<Self, DcqlError> {
        if value.is_empty() || value.len() > MAX_QUERY_ID_BYTES {
            return Err(DcqlError::new(DcqlErrorReason::EmptyValue));
        }
        if !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
        {
            return Err(DcqlError::new(DcqlErrorReason::InvalidIdentifier));
        }
        Ok(Self(value.to_owned()))
    }

    /// Return the identifier as a string slice.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl Serialize for QueryId {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for QueryId {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = String::deserialize(deserializer)?;
        Self::parse(&value).map_err(|_| D::Error::custom("invalid DCQL identifier"))
    }
}

/// Strong credential format identifier.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct CredentialFormat(String);

impl CredentialFormat {
    /// IETF SD-JWT VC format identifier used by OpenID4VP final.
    pub const DC_SD_JWT: &'static str = "dc+sd-jwt";
    /// ISO mdoc format identifier used by OpenID4VP final.
    pub const MSO_MDOC: &'static str = "mso_mdoc";
    /// W3C JWT VC JSON format identifier.
    pub const JWT_VC_JSON: &'static str = "jwt_vc_json";
    /// W3C Linked Data Proof VP format identifier.
    pub const LDP_VP: &'static str = "ldp_vp";
    /// ReallyMe's versioned four-stage ZK presentation format.
    pub const REALLYME_ZK_V1: &'static str = "reallyme.openid4vp.zk_presentation.v1";

    /// Construct a credential format identifier.
    pub fn new(value: String) -> Result<Self, DcqlError> {
        if value.is_empty() {
            return Err(DcqlError::new(DcqlErrorReason::EmptyValue));
        }
        Ok(Self(value))
    }

    /// Return the format identifier.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// A full DCQL query.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(remote = "Self")]
pub struct DcqlQuery {
    /// Non-empty list of requested credentials.
    pub credentials: Vec<CredentialQuery>,
    /// Optional credential set constraints.
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub credential_sets: Option<Vec<CredentialSetQuery>>,
}
dcql_object!(DcqlQuery);

// Optional DCQL members may be omitted. A present member must have its declared
// type so a JSON null cannot silently remove a constraint at the wire boundary.
fn deserialize_present<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(deserializer).map(Some)
}

impl DcqlQuery {
    /// Decode and validate a DCQL query from JSON bytes.
    pub fn from_json_slice(bytes: &[u8]) -> Result<Self, DcqlError> {
        if bytes.len() > MAX_DCQL_JSON_BYTES {
            return Err(DcqlError::new(DcqlErrorReason::QueryTooLarge));
        }
        let json = core::str::from_utf8(bytes)
            .map_err(|_| DcqlError::new(DcqlErrorReason::InvalidJson))?;
        let canonical = reallyme_codec::jcs::canonicalize_json_text(json).map_err(map_jcs_error)?;
        let canonical = Zeroizing::new(canonical);
        if canonical.len() > MAX_DCQL_JSON_BYTES {
            return Err(DcqlError::new(DcqlErrorReason::QueryTooLarge));
        }
        let query: Self = serde_json::from_str(&canonical)
            .map_err(|_| DcqlError::new(DcqlErrorReason::InvalidJson))?;
        crate::validate_query(&query)?;
        Ok(query)
    }
}

fn map_jcs_error(error: reallyme_codec::jcs::JcsError) -> DcqlError {
    let reason = match error {
        reallyme_codec::jcs::JcsError::DuplicateProperty => DcqlErrorReason::DuplicateJsonKey,
        reallyme_codec::jcs::JcsError::DepthExceeded => DcqlErrorReason::QueryTooLarge,
        _ => DcqlErrorReason::InvalidJson,
    };
    DcqlError::new(reason)
}

#[cfg(test)]
#[path = "model_json_tests.rs"]
mod json_tests;

/// Credential Query object.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(remote = "Self")]
pub struct CredentialQuery {
    /// Identifier used as the key in the `vp_token` response object.
    pub id: QueryId,
    /// Requested credential format.
    pub format: CredentialFormat,
    /// Whether more than one matching credential may be returned.
    #[serde(default)]
    pub multiple: bool,
    /// Format-specific metadata constraints.
    pub meta: JsonMap<String, JsonValue>,
    /// Optional trusted authority hints.
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub trusted_authorities: Option<Vec<TrustedAuthorityQuery>>,
    /// Whether a cryptographic holder binding proof is required.
    #[serde(default = "default_require_cryptographic_holder_binding")]
    pub require_cryptographic_holder_binding: bool,
    /// Optional requested claim constraints.
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub claims: Option<Vec<ClaimQuery>>,
    /// Optional claim-set alternatives.
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub claim_sets: Option<Vec<ClaimSet>>,
}
dcql_object!(CredentialQuery);

const fn default_require_cryptographic_holder_binding() -> bool {
    true
}

/// Trusted Authorities Query.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(remote = "Self")]
pub struct TrustedAuthorityQuery {
    /// Trust authority type, such as `aki`, `etsi_tl`, or `openid_federation`.
    #[serde(rename = "type")]
    pub authority_type: String,
    /// Type-specific accepted values.
    pub values: Vec<String>,
}
dcql_object!(TrustedAuthorityQuery);

/// Claims Query object.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(remote = "Self")]
pub struct ClaimQuery {
    /// Optional claim identifier. Required when referenced by `claim_sets`.
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub id: Option<QueryId>,
    /// Claims path pointer.
    pub path: ClaimsPath,
    /// Optional exact value constraints.
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub values: Option<Vec<ClaimValue>>,
    /// Optional ISO mdoc retention intent. This property is invalid for other formats.
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub intent_to_retain: Option<bool>,
}
dcql_object!(ClaimQuery);

/// A list of claim identifiers forming one acceptable claims option.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ClaimSet(pub Vec<QueryId>);

/// Claims path pointer.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ClaimsPath(pub Vec<ClaimsPathComponent>);

impl ClaimsPath {
    /// Return path components.
    pub fn components(&self) -> &[ClaimsPathComponent] {
        &self.0
    }
}

/// Claims path component.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum ClaimsPathComponent {
    /// Select an object member by name.
    Name(String),
    /// Select one array element by zero-based index.
    Index(u64),
    /// Select all elements of the current array selection.
    All,
}

impl Serialize for ClaimsPathComponent {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match self {
            Self::Name(name) => serializer.serialize_str(name),
            Self::Index(index) => serializer.serialize_u64(*index),
            Self::All => serializer.serialize_none(),
        }
    }
}

impl<'de> Deserialize<'de> for ClaimsPathComponent {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_any(ClaimsPathComponentVisitor)
    }
}

struct ClaimsPathComponentVisitor;

impl<'de> Visitor<'de> for ClaimsPathComponentVisitor {
    type Value = ClaimsPathComponent;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a string, null, or non-negative integer")
    }

    fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
    where
        E: DeError,
    {
        Ok(ClaimsPathComponent::Name(value.to_owned()))
    }

    fn visit_string<E>(self, value: String) -> Result<Self::Value, E>
    where
        E: DeError,
    {
        Ok(ClaimsPathComponent::Name(value))
    }

    fn visit_u64<E>(self, value: u64) -> Result<Self::Value, E>
    where
        E: DeError,
    {
        Ok(ClaimsPathComponent::Index(value))
    }

    fn visit_none<E>(self) -> Result<Self::Value, E>
    where
        E: DeError,
    {
        Ok(ClaimsPathComponent::All)
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E>
    where
        E: DeError,
    {
        Ok(ClaimsPathComponent::All)
    }
}

/// Claim values supported by DCQL value matching.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ClaimValue {
    /// String claim value.
    String(String),
    /// Integer claim value.
    Integer(i64),
    /// Boolean claim value.
    Boolean(bool),
}

impl ClaimValue {
    /// Compare this DCQL claim value with a JSON credential value.
    pub fn matches_json(&self, value: &JsonValue) -> bool {
        match (self, value) {
            (Self::String(expected), JsonValue::String(actual)) => expected == actual,
            (Self::Integer(expected), JsonValue::Number(actual)) => {
                actual.as_i64() == Some(*expected)
            }
            (Self::Boolean(expected), JsonValue::Bool(actual)) => expected == actual,
            _ => false,
        }
    }
}

/// Credential Set Query.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(remote = "Self")]
pub struct CredentialSetQuery {
    /// Alternative sets of Credential Query ids.
    pub options: Vec<Vec<QueryId>>,
    /// Whether the credential set is mandatory.
    #[serde(default = "default_credential_set_required")]
    pub required: bool,
}
dcql_object!(CredentialSetQuery);

const fn default_credential_set_required() -> bool {
    true
}
