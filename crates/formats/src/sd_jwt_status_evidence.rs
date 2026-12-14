// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use core::{fmt, num::NonZeroU64};

use serde_json::Value;
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop};

use super::{SdJwtFormatError, SdJwtFormatErrorReason};

/// Status evidence available from the deployment's configured status check.
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum SdJwtStatusVerification {
    /// The provider returned no retained evidence. This can include a legacy
    /// provider that checked status successfully and returned only `()`.
    NoReceipt,
    /// The provider established freshness without identifying the publication.
    FreshnessOnly(NonZeroU64),
    /// The exact publication and signed credential entry verified successfully.
    AuthenticatedPublication(AuthenticatedSdJwtStatusPublication),
}

/// Receipt for the exact signed status JWT and entry used by verification.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct AuthenticatedSdJwtStatusPublication {
    publication_sha256: [u8; 32],
    reference_sha256: [u8; 32],
    checked_at_unix: u64,
    fresh_until_unix: u64,
}

impl AuthenticatedSdJwtStatusPublication {
    pub(super) fn new(
        compact_jwt: &str,
        reference: StatusListReference<'_>,
        checked_at_unix: u64,
        fresh_until_unix: NonZeroU64,
    ) -> Self {
        Self {
            publication_sha256: Sha256::digest(compact_jwt.as_bytes()).into(),
            reference_sha256: reference.digest(),
            checked_at_unix,
            fresh_until_unix: fresh_until_unix.get(),
        }
    }

    /// SHA-256 of the exact authenticated compact status-list JWT.
    #[must_use]
    pub const fn publication_sha256(&self) -> &[u8; 32] {
        &self.publication_sha256
    }

    /// Trusted time used to check the signed publication and credential entry.
    #[must_use]
    pub const fn checked_at_unix(&self) -> u64 {
        self.checked_at_unix
    }

    /// Exclusive deadline under the signed list and the local freshness policy.
    #[must_use]
    pub const fn fresh_until_unix(&self) -> u64 {
        self.fresh_until_unix
    }

    pub(super) fn validate_for(
        &self,
        issuer_payload: &Value,
        resolved_payload: &Value,
        now_unix: u64,
    ) -> Result<(), SdJwtFormatError> {
        let reference = StatusListReference::from_payloads(issuer_payload, resolved_payload)?;
        if self.reference_sha256 != reference.digest() {
            return Err(invalid_status());
        }
        if self.checked_at_unix != now_unix || self.fresh_until_unix <= now_unix {
            return Err(status_unavailable());
        }
        Ok(())
    }
}

impl fmt::Debug for AuthenticatedSdJwtStatusPublication {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("AuthenticatedSdJwtStatusPublication(<redacted>)")
    }
}

pub(super) struct StatusListReference<'a> {
    pub(super) issuer: &'a str,
    pub(super) uri: &'a str,
    pub(super) index: u64,
}

impl<'a> StatusListReference<'a> {
    pub(super) fn from_payloads(
        issuer_payload: &'a Value,
        resolved_payload: &Value,
    ) -> Result<Self, SdJwtFormatError> {
        let issuer = issuer_payload
            .get("iss")
            .and_then(Value::as_str)
            .ok_or_else(invalid_status)?;
        let status = match (issuer_payload.get("status"), resolved_payload.get("status")) {
            (Some(signed), Some(resolved)) if signed == resolved => signed,
            (None, None) => return Err(status_unavailable()),
            _ => return Err(invalid_status()),
        };
        let reference = status
            .as_object()
            .filter(|members| members.len() == 1)
            .and_then(|members| members.get("status_list"))
            .and_then(Value::as_object)
            .filter(|members| members.len() == 2)
            .ok_or_else(invalid_status)?;
        let uri = reference
            .get("uri")
            .and_then(Value::as_str)
            .filter(|uri| !uri.is_empty())
            .ok_or_else(invalid_status)?;
        let index = reference
            .get("idx")
            .and_then(Value::as_u64)
            .ok_or_else(invalid_status)?;
        Ok(Self { issuer, uri, index })
    }

    fn digest(&self) -> [u8; 32] {
        // Fixed-size components avoid ambiguity without retaining the issuer,
        // publication URL or credential index in the receipt.
        let mut hash = Sha256::new();
        hash.update(b"OpenID4VP SD-JWT status reference v1");
        hash.update(Sha256::digest(self.issuer.as_bytes()));
        hash.update(Sha256::digest(self.uri.as_bytes()));
        hash.update(self.index.to_be_bytes());
        hash.finalize().into()
    }
}

pub(super) const fn invalid_status() -> SdJwtFormatError {
    SdJwtFormatError::new(SdJwtFormatErrorReason::InvalidCredentialStatus)
}

pub(super) const fn status_unavailable() -> SdJwtFormatError {
    SdJwtFormatError::new(SdJwtFormatErrorReason::CredentialStatusUnavailable)
}
