// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use core::fmt;

use reallyme_openid4vp_types::TransactionDataHashAlgorithm;
use reallyme_sd_jwt::VerifiedSdJwt;
use serde_json::Value as JsonValue;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::parse_transaction_data_binding::parse_transaction_data_binding;
use crate::zeroize_json::zeroize_json_value;

use super::{SdJwtFormatError, SdJwtFormatErrorReason, SdJwtIssuerKeySource};

const SHA256_DIGEST_BYTES: usize = 32;

/// Verified holder-binding claims safe to pass to the verifier engine.
#[derive(Clone, PartialEq, Eq)]
pub struct VerifiedSdJwtHolderBinding {
    /// KB-JWT audience values.
    pub audience: Vec<String>,
    /// KB-JWT nonce.
    pub nonce: String,
    /// Optional KB-JWT expiration; zero when absent.
    pub expiration_unix: u64,
    /// Required KB-JWT issued-at time.
    pub issued_at_unix: u64,
    /// RFC 9901 SD hash.
    pub sd_hash: String,
    /// Transaction-data digests extracted from the verified KB-JWT.
    pub transaction_data_hashes: Vec<[u8; SHA256_DIGEST_BYTES]>,
    /// Explicit transaction-data hash algorithm when the KB-JWT supplied it.
    pub transaction_data_hashes_alg: Option<TransactionDataHashAlgorithm>,
    /// Disclosure-resolved claims authenticated by the issuer signature.
    pub resolved_payload: JsonValue,
    /// Audited provenance of the issuer verification key.
    pub issuer_key_source: SdJwtIssuerKeySource,
}

/// Issuer evidence retained after successful X.509, SD-JWT, and status verification.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct AuthenticatedSdJwtIssuer {
    leaf_first_der: Vec<Vec<u8>>,
    issuer_jwt_sha256: [u8; SHA256_DIGEST_BYTES],
    observed_at_unix: u64,
    expires_at_unix: u64,
    status_fresh_until_unix: Option<u64>,
}

impl AuthenticatedSdJwtIssuer {
    pub(super) const fn new(
        leaf_first_der: Vec<Vec<u8>>,
        issuer_jwt_sha256: [u8; SHA256_DIGEST_BYTES],
        observed_at_unix: u64,
        expires_at_unix: u64,
        status_fresh_until_unix: Option<u64>,
    ) -> Self {
        Self {
            leaf_first_der,
            issuer_jwt_sha256,
            observed_at_unix,
            expires_at_unix,
            status_fresh_until_unix,
        }
    }

    /// Returns the exact public certificates from the authenticated header.
    pub fn leaf_first_der(&self) -> &[Vec<u8>] {
        &self.leaf_first_der
    }

    /// SHA-256 of the authenticated compact issuer JWS, including its signature.
    ///
    /// The digest is stable across different disclosures and holder proofs for
    /// the same issuer-signed credential.
    #[must_use]
    pub const fn issuer_jwt_sha256(&self) -> &[u8; 32] {
        &self.issuer_jwt_sha256
    }

    /// Returns the time at which the verifier evaluated the presentation.
    pub const fn observed_at_unix(&self) -> u64 {
        self.observed_at_unix
    }

    /// Returns the expiry from the issuer signature, independent of the KB-JWT.
    pub const fn expires_at_unix(&self) -> u64 {
        self.expires_at_unix
    }

    /// Returns the exclusive authenticated status deadline when available.
    pub const fn status_fresh_until_unix(&self) -> Option<u64> {
        self.status_fresh_until_unix
    }
}

impl fmt::Debug for VerifiedSdJwtHolderBinding {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("VerifiedSdJwtHolderBinding")
            .field("audience_count", &self.audience.len())
            .field("expiration_unix", &self.expiration_unix)
            .field("issued_at_unix", &self.issued_at_unix)
            .field(
                "transaction_data_hash_count",
                &self.transaction_data_hashes.len(),
            )
            .field(
                "transaction_data_hashes_alg",
                &self.transaction_data_hashes_alg,
            )
            .field("claim_values", &"<redacted>")
            .finish()
    }
}

impl Zeroize for VerifiedSdJwtHolderBinding {
    fn zeroize(&mut self) {
        self.audience.zeroize();
        self.nonce.zeroize();
        self.expiration_unix.zeroize();
        self.issued_at_unix.zeroize();
        self.sd_hash.zeroize();
        self.transaction_data_hashes.zeroize();
        self.transaction_data_hashes_alg = None;
        zeroize_json_value(&mut self.resolved_payload);
    }
}

impl Drop for VerifiedSdJwtHolderBinding {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for VerifiedSdJwtHolderBinding {}

pub(super) fn holder_binding_from_verified(
    verified: &VerifiedSdJwt,
    issuer_key_source: SdJwtIssuerKeySource,
) -> Result<VerifiedSdJwtHolderBinding, SdJwtFormatError> {
    let payload = verified
        .key_binding_payload()
        .ok_or_else(|| SdJwtFormatError::new(SdJwtFormatErrorReason::MissingHolderBindingClaim))?;
    let audience = parse_audience(payload)?;
    let nonce = required_string(payload, "nonce")?.to_owned();
    let issued_at_unix = payload
        .get("iat")
        .and_then(JsonValue::as_u64)
        .ok_or_else(|| SdJwtFormatError::new(SdJwtFormatErrorReason::MissingHolderBindingClaim))?;
    let sd_hash = required_string(payload, "sd_hash")?.to_owned();
    let expiration_unix = payload.get("exp").and_then(JsonValue::as_u64).unwrap_or(0);
    let (transaction_data_hashes, transaction_data_hashes_alg) =
        parse_transaction_data_binding(payload)?;

    Ok(VerifiedSdJwtHolderBinding {
        audience,
        nonce,
        expiration_unix,
        issued_at_unix,
        sd_hash,
        transaction_data_hashes,
        transaction_data_hashes_alg,
        resolved_payload: verified.resolved_payload().clone(),
        issuer_key_source,
    })
}

fn parse_audience(payload: &JsonValue) -> Result<Vec<String>, SdJwtFormatError> {
    match payload.get("aud") {
        Some(JsonValue::String(value)) if !value.is_empty() => Ok(vec![value.clone()]),
        Some(JsonValue::Array(values)) if !values.is_empty() => values
            .iter()
            .map(|value| {
                value
                    .as_str()
                    .filter(|item| !item.is_empty())
                    .map(str::to_owned)
                    .ok_or_else(|| {
                        SdJwtFormatError::new(SdJwtFormatErrorReason::MissingHolderBindingClaim)
                    })
            })
            .collect(),
        Some(_) | None => Err(SdJwtFormatError::new(
            SdJwtFormatErrorReason::MissingHolderBindingClaim,
        )),
    }
}

fn required_string<'a>(payload: &'a JsonValue, name: &str) -> Result<&'a str, SdJwtFormatError> {
    payload
        .get(name)
        .and_then(JsonValue::as_str)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| SdJwtFormatError::new(SdJwtFormatErrorReason::MissingHolderBindingClaim))
}
