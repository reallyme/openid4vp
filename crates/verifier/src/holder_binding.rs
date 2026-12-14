// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use core::fmt;

use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use reallyme_openid4vp_dcql::QueryId;
use reallyme_openid4vp_proto::generated::proto::reallyme::openid4vp::v1 as pb;
use reallyme_openid4vp_types::TransactionDataHashAlgorithm;

use crate::compare_secret::constant_time_bytes_eq;
use crate::validate_transaction_data_binding::validate_transaction_data_binding;
use crate::{RequestBinding, VerifierError, VerifierErrorReason};

const SHA256_DIGEST_BYTES: usize = 32;

/// Decoded holder-binding JWT claims relevant to OpenID4VP binding.
///
/// Signature verification and format-specific JWT parsing live in
/// `reallyme/ssi` envelope crates and thin format adapters. The pure validator
/// compares authenticated proof claims with the active verifier session.
#[derive(Clone, PartialEq, Eq)]
pub struct HolderBindingClaims {
    /// Audience values from the holder-binding proof.
    pub audience: Vec<String>,
    /// Nonce from the holder-binding proof.
    pub nonce: String,
    /// Optional expiration time in Unix seconds.
    ///
    /// Standard SD-JWT KB-JWT holder binding requires `nonce` and `aud`.
    /// Formats that also supply `exp` get full temporal enforcement; absent
    /// `exp` is represented as `0` to keep the FFI/proto shape stable.
    pub expiration_unix: u64,
    /// Optional issued-at time in Unix seconds.
    pub issued_at_unix: u64,
    /// Optional SD-JWT KB-JWT `sd_hash` claim.
    pub sd_hash: Option<String>,
    /// Normalized transaction-data digests extracted after holder-proof verification.
    /// Mdoc adapters obtain these through document-type-specific authenticated
    /// DeviceNameSpaces processing; this does not define mdoc JWT wire claims.
    pub transaction_data_hashes: Vec<[u8; SHA256_DIGEST_BYTES]>,
    /// Explicit digest algorithm when the holder proof supplied it.
    pub transaction_data_hashes_alg: Option<TransactionDataHashAlgorithm>,
}

impl fmt::Debug for HolderBindingClaims {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("HolderBindingClaims")
            .field("audience_count", &self.audience.len())
            .field("expiration_unix", &self.expiration_unix)
            .field("issued_at_unix", &self.issued_at_unix)
            .field("has_sd_hash", &self.sd_hash.is_some())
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

impl Zeroize for HolderBindingClaims {
    fn zeroize(&mut self) {
        self.audience.zeroize();
        self.nonce.zeroize();
        self.expiration_unix.zeroize();
        self.issued_at_unix.zeroize();
        self.sd_hash.zeroize();
        self.transaction_data_hashes.zeroize();
        self.transaction_data_hashes_alg = None;
    }
}

impl Drop for HolderBindingClaims {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for HolderBindingClaims {}

/// Validate decoded holder-binding claims against a verifier request binding.
pub fn validate_holder_binding_claims(
    binding: &RequestBinding,
    claims: &HolderBindingClaims,
    now_unix: u64,
) -> Result<(), VerifierError> {
    if !binding.transaction_data_bindings.is_empty() {
        return Err(VerifierError::new(VerifierErrorReason::InvalidBinding));
    }
    validate_holder_binding_claims_for_query(binding, None, claims, now_unix)
}

pub(crate) fn validate_holder_binding_claims_for_query(
    binding: &RequestBinding,
    query_id: Option<&QueryId>,
    claims: &HolderBindingClaims,
    now_unix: u64,
) -> Result<(), VerifierError> {
    validate_holder_binding_session_claims(
        binding.dc_api_origin.as_deref(),
        || Zeroizing::new(binding.client_id.to_wire_value()),
        binding.nonce.as_bytes(),
        claims.audience.iter().map(|value| value.as_bytes()),
        claims.nonce.as_bytes(),
    )?;

    if claims.expiration_unix != 0
        && (claims.expiration_unix <= now_unix || claims.expiration_unix > binding.expiry_unix)
    {
        return Err(VerifierError::new(
            VerifierErrorReason::HolderBindingExpired,
        ));
    }

    match query_id {
        Some(query_id) => validate_transaction_data_binding(binding, query_id, claims)?,
        None if claims.transaction_data_hashes.is_empty()
            && claims.transaction_data_hashes_alg.is_none() => {}
        None => return Err(VerifierError::new(VerifierErrorReason::InvalidBinding)),
    }

    Ok(())
}

fn validate_holder_binding_session_claims<'a, C: AsRef<str>>(
    dc_api_origin: Option<&str>,
    client_identifier: impl FnOnce() -> C,
    retained_nonce: &[u8],
    audiences: impl ExactSizeIterator<Item = &'a [u8]>,
    proof_nonce: &[u8],
) -> Result<(), VerifierError> {
    if audiences.len() == 0 || proof_nonce.is_empty() {
        return Err(VerifierError::new(
            VerifierErrorReason::MissingHolderBindingClaim,
        ));
    }

    // The browser origin determines the audience even for signed DC API.
    let client_identifier = dc_api_origin.is_none().then(client_identifier);
    let mut audience_matches = false;
    for audience in audiences {
        let matches = match dc_api_origin {
            Some(origin) => {
                audience.strip_prefix(ORIGIN_AUDIENCE_PREFIX.as_bytes()) == Some(origin.as_bytes())
            }
            None => client_identifier
                .as_ref()
                .is_some_and(|identifier| audience == identifier.as_ref().as_bytes()),
        };
        if matches {
            audience_matches = true;
            break;
        }
    }
    if !audience_matches {
        return Err(VerifierError::new(
            VerifierErrorReason::HolderBindingAudienceMismatch,
        ));
    }
    if !constant_time_bytes_eq(proof_nonce, retained_nonce) {
        return Err(VerifierError::new(
            VerifierErrorReason::HolderBindingNonceMismatch,
        ));
    }
    Ok(())
}

const ORIGIN_AUDIENCE_PREFIX: &str = "origin:";

/// Resolve the one audience value used by both format-level JWT verification
/// and protocol-level holder-binding validation.
///
/// Digital Credentials API holder proofs are bound to the invoking browser
/// origin, including when the Authorization Request itself was signed. Keeping
/// the transport identity on the session prevents a signed request from
/// accidentally falling back to its Client Identifier as the proof audience.
pub(crate) fn expected_holder_binding_audience(binding: &RequestBinding) -> String {
    binding.dc_api_origin.as_ref().map_or_else(
        || binding.client_id.to_wire_value(),
        |origin| [ORIGIN_AUDIENCE_PREFIX, origin.as_str()].concat(),
    )
}

impl From<&HolderBindingClaims> for pb::HolderBindingClaims {
    fn from(claims: &HolderBindingClaims) -> Self {
        Self {
            audience: claims
                .audience
                .iter()
                .map(|value| value.as_str().into())
                .collect(),
            nonce: claims.nonce.as_str().into(),
            expiration_unix: claims.expiration_unix,
            issued_at_unix: claims.issued_at_unix,
            sd_hash: claims.sd_hash.as_deref().map(Into::into),
            transaction_data_hashes: claims
                .transaction_data_hashes
                .iter()
                .map(|hash| hash.as_slice().to_vec().into())
                .collect(),
            transaction_data_hashes_alg: claims.transaction_data_hashes_alg.map(|algorithm| {
                match algorithm {
                    TransactionDataHashAlgorithm::Sha256 => "sha-256".into(),
                }
            }),
        }
    }
}

impl TryFrom<&pb::HolderBindingClaims> for HolderBindingClaims {
    type Error = VerifierError;

    fn try_from(claims: &pb::HolderBindingClaims) -> Result<Self, Self::Error> {
        let invalid = || VerifierError::new(VerifierErrorReason::InvalidBinding);
        let transaction_data_hashes_alg = match claims.transaction_data_hashes_alg.as_deref() {
            None => None,
            Some("sha-256") if !claims.transaction_data_hashes.is_empty() => {
                Some(TransactionDataHashAlgorithm::Sha256)
            }
            Some(_) => return Err(invalid()),
        };
        let mut digests = Zeroizing::new(Vec::with_capacity(claims.transaction_data_hashes.len()));
        for hash in &claims.transaction_data_hashes {
            digests.push(
                <[u8; SHA256_DIGEST_BYTES]>::try_from(hash.as_slice()).map_err(|_| invalid())?,
            );
        }
        Ok(Self {
            audience: claims
                .audience
                .iter()
                .map(|value| value.as_ref().to_owned())
                .collect(),
            nonce: claims.nonce.as_ref().to_owned(),
            expiration_unix: claims.expiration_unix,
            issued_at_unix: claims.issued_at_unix,
            sd_hash: claims.sd_hash.as_deref().map(str::to_owned),
            transaction_data_hashes: core::mem::take(&mut *digests),
            transaction_data_hashes_alg,
        })
    }
}

impl Serialize for HolderBindingClaims {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        pb::HolderBindingClaims::from(self).serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for HolderBindingClaims {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let claims = pb::HolderBindingClaims::deserialize(deserializer)?;
        Self::try_from(&claims).map_err(serde::de::Error::custom)
    }
}

#[cfg(kani)]
#[path = "holder_binding_proof_tests.rs"]
mod proofs;

#[cfg(test)]
#[path = "holder_binding_tests.rs"]
mod tests;
