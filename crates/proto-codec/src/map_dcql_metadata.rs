// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_openid4vp_dcql::{validate_credential_query, CredentialFormat};
use reallyme_openid4vp_proto::generated::proto::reallyme::openid4vp::v1 as pb;

use crate::map_dcql::credential_from_proto;
use crate::sensitive_json::{
    deserialize_sensitive_json, serialize_sensitive_json, MAX_DCQL_JSON_BYTES,
};
use crate::OpenId4VpProtoError;

/// Access registered DCQL metadata without changing the wire layout of
/// existing credential queries. Set the query ID and format before attaching
/// metadata. The full codec remains available for queries with extensions.
pub trait DcqlMetadataExt: Sized {
    /// Attach validated SD-JWT metadata to a query without existing metadata.
    fn with_sd_jwt_metadata(
        self,
        metadata: pb::DcqlSdJwtMetadata,
    ) -> Result<Self, OpenId4VpProtoError>;
    /// Attach validated mdoc metadata to a query without existing metadata.
    fn with_mdoc_metadata(
        self,
        metadata: pb::DcqlMdocMetadata,
    ) -> Result<Self, OpenId4VpProtoError>;
    /// Read a complete SD-JWT projection, rejecting unrepresented extensions.
    fn sd_jwt_metadata(&self) -> Result<pb::DcqlSdJwtMetadata, OpenId4VpProtoError>;
    /// Read a complete mdoc projection, rejecting unrepresented extensions.
    fn mdoc_metadata(&self) -> Result<pb::DcqlMdocMetadata, OpenId4VpProtoError>;
}

impl DcqlMetadataExt for pb::DcqlCredentialQuery {
    fn with_sd_jwt_metadata(
        self,
        metadata: pb::DcqlSdJwtMetadata,
    ) -> Result<Self, OpenId4VpProtoError> {
        attach(self, CredentialFormat::DC_SD_JWT, &metadata)
    }

    fn with_mdoc_metadata(
        self,
        metadata: pb::DcqlMdocMetadata,
    ) -> Result<Self, OpenId4VpProtoError> {
        attach(self, CredentialFormat::MSO_MDOC, &metadata)
    }

    fn sd_jwt_metadata(&self) -> Result<pb::DcqlSdJwtMetadata, OpenId4VpProtoError> {
        check(self, CredentialFormat::DC_SD_JWT)?;
        deserialize_sensitive_json(&self.format_metadata_json, MAX_DCQL_JSON_BYTES)
    }

    fn mdoc_metadata(&self) -> Result<pb::DcqlMdocMetadata, OpenId4VpProtoError> {
        check(self, CredentialFormat::MSO_MDOC)?;
        deserialize_sensitive_json(&self.format_metadata_json, MAX_DCQL_JSON_BYTES)
    }
}

fn attach(
    mut query: pb::DcqlCredentialQuery,
    format: &str,
    metadata: &impl serde::Serialize,
) -> Result<pb::DcqlCredentialQuery, OpenId4VpProtoError> {
    // Replacing a verifier constraint could change the meaning of consent.
    if !query.format_metadata_json.is_empty() {
        return Err(OpenId4VpProtoError::InvalidField);
    }
    query.format_metadata_json = serialize_sensitive_json(metadata, MAX_DCQL_JSON_BYTES)?.into();
    check(&query, format)?;
    Ok(query)
}

fn check(query: &pb::DcqlCredentialQuery, format: &str) -> Result<(), OpenId4VpProtoError> {
    if &*query.format != format {
        return Err(OpenId4VpProtoError::InvalidField);
    }
    let credential = credential_from_proto(query)?;
    if credential.meta.len() != 1 {
        return Err(OpenId4VpProtoError::InvalidField);
    }
    validate_credential_query(&credential).map_err(|_| OpenId4VpProtoError::InvalidField)
}
