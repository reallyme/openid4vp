// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use core::num::NonZeroU64;

pub use reallyme_credential_status::TokenStatusListFreshnessPolicy;
use reallyme_credential_status::{
    verify_token_status_list_jwt, TokenStatusListError, TokenStatusValue,
};
use reallyme_crypto::jwk::Jwk;
use serde_json::Value;

use super::status_evidence::{invalid_status, status_unavailable, StatusListReference};
use super::AuthenticatedSdJwtStatusPublication;
use super::{SdJwtFormatError, SdJwtFormatErrorReason, SdJwtIssuerIdentity};

/// A Token Status List from a deployment-authorized source and signing key.
///
/// The caller must select the URI and key from issuer-scoped configuration.
/// An issuer-signed reference selects an entry, and cannot authorize a key.
/// Verification uses the supplied token without network access.
pub struct SdJwtStatusListVerification<'a> {
    /// Credential issuer for which this status list and signing key are authorized.
    pub credential_issuer: &'a SdJwtIssuerIdentity,
    /// Exact publication URI authorized for this credential issuer.
    pub publication_uri: &'a str,
    /// Compact JWT retrieved from the authorized source.
    pub compact_jwt: &'a str,
    /// Public signing key authorized for this credential issuer and list.
    pub signing_key: &'a Jwk,
    /// Maximum accepted age of the status list.
    pub freshness: TokenStatusListFreshnessPolicy,
}

impl SdJwtStatusListVerification<'_> {
    /// Verify the issuer's status reference and return its exclusive deadline.
    ///
    /// Call this only after the issuer payload and its disclosures have been
    /// authenticated. A suspended or unrecognized entry cannot issue a receipt.
    pub fn verify(
        &self,
        issuer_payload: &Value,
        resolved_payload: &Value,
        now_unix: u64,
    ) -> Result<NonZeroU64, SdJwtFormatError> {
        self.verify_list_entry(issuer_payload, resolved_payload, now_unix)
            .map(|(_, deadline)| deadline)
    }

    /// Verify the signed publication and retain an exact publication receipt.
    /// The verifier uses this receipt for the same authenticated credential
    /// reference and evaluation time passed to this method.
    pub fn verify_with_publication_evidence(
        &self,
        issuer_payload: &Value,
        resolved_payload: &Value,
        now_unix: u64,
    ) -> Result<AuthenticatedSdJwtStatusPublication, SdJwtFormatError> {
        let (reference, deadline) =
            self.verify_list_entry(issuer_payload, resolved_payload, now_unix)?;
        Ok(AuthenticatedSdJwtStatusPublication::new(
            self.compact_jwt,
            reference,
            now_unix,
            deadline,
        ))
    }

    fn verify_list_entry<'a>(
        &self,
        issuer_payload: &'a Value,
        resolved_payload: &Value,
        now_unix: u64,
    ) -> Result<(StatusListReference<'a>, NonZeroU64), SdJwtFormatError> {
        if issuer_payload.get("iss").and_then(Value::as_str)
            != Some(self.credential_issuer.as_str())
        {
            return Err(invalid_status());
        }
        let reference = StatusListReference::from_payloads(issuer_payload, resolved_payload)?;
        if reference.uri != self.publication_uri {
            return Err(invalid_status());
        }
        let index = usize::try_from(reference.index).map_err(|_| invalid_status())?;
        let signing_key_bytes = self
            .signing_key
            .public_key_bytes()
            .map_err(|_| invalid_status())?;
        let list = verify_token_status_list_jwt(
            self.compact_jwt,
            self.signing_key,
            &signing_key_bytes,
            self.publication_uri,
            now_unix,
            self.freshness,
        )
        .map_err(|error| match error {
            TokenStatusListError::Expired | TokenStatusListError::Stale => status_unavailable(),
            _ => invalid_status(),
        })?;
        match list.status(index).map_err(|_| invalid_status())? {
            TokenStatusValue::Valid => {}
            TokenStatusValue::Invalid => {
                return Err(SdJwtFormatError::new(
                    SdJwtFormatErrorReason::CredentialRevoked,
                ))
            }
            _ => return Err(invalid_status()),
        }

        // Use the same exclusive boundary as the status verifier so a stored
        // receipt can never outlive the authenticated status it represents.
        let claims = list.claims();
        let max_age = self.freshness.max_age_secs;
        let age = claims.ttl.map_or(max_age, |ttl| ttl.min(max_age));
        let stale_at = claims.iat.checked_add(age).ok_or_else(invalid_status)?;
        let deadline = claims.exp.map_or(stale_at, |expires| expires.min(stale_at));
        NonZeroU64::new(deadline)
            .filter(|deadline| deadline.get() > now_unix)
            .map(|deadline| (reference, deadline))
            .ok_or_else(status_unavailable)
    }
}
