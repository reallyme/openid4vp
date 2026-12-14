// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{
    HolderBindingVerificationContext, VerifierError, VerifierErrorReason,
    MAX_TRANSACTION_DATA_BINDINGS,
};
use reallyme_openid4vp_types::TransactionDataHashAlgorithm;
use zeroize::{ZeroizeOnDrop, Zeroizing};

/// Trusted format source available only after issuer/device authentication and
/// MSO KeyAuthorizations checks. Issuer-signed elements cannot substitute here.
/// Implementations must bind both methods to the same verified credential.
pub trait AuthenticatedMdocDeviceElements {
    /// Actual authenticated document type selecting transaction processing rules.
    fn document_type(&self) -> &str;
    /// Borrow an exact authenticated and issuer-authorized DeviceNameSpaces value.
    fn device_element(
        &self,
        namespace: &str,
        identifier: &str,
    ) -> Result<Option<&[u8]>, VerifierError>;
}

/// Host-selected document-type transaction rules for OpenID4VP 1.0 B.2.1.
/// No universal mdoc transaction payload is assumed. The implementation must
/// check the selected type's processed data using actual device elements and
/// return digests derived from that evidence, never copy expected request hashes.
pub trait MdocTransactionDataVerifier: Send + Sync {
    /// Check every transaction assigned to the active credential query. Reject
    /// unsupported document/transaction types, missing elements and bad values.
    fn verify_transaction_data(
        &self,
        context: HolderBindingVerificationContext<'_>,
        device: &dyn AuthenticatedMdocDeviceElements,
    ) -> Result<MdocTransactionDataProof, VerifierError>;
}

/// Protected normalized evidence returned by the trusted transaction profile.
/// This is a provider result, not an mdoc wire schema or standalone trust receipt.
/// The shared verifier independently compares its exact ordered digests with the
/// retained host transaction before any holder-binding result can be returned.
pub struct MdocTransactionDataProof {
    hashes: Zeroizing<Vec<[u8; 32]>>,
    algorithm: TransactionDataHashAlgorithm,
}
impl ZeroizeOnDrop for MdocTransactionDataProof {}
impl MdocTransactionDataProof {
    /// Adopt actual device-derived digest evidence from a selected profile.
    /// # Errors
    /// Reject an empty or oversized proof before it enters session comparison.
    pub fn from_device_hashes(
        hashes: Zeroizing<Vec<[u8; 32]>>,
        algorithm: TransactionDataHashAlgorithm,
    ) -> Result<Self, VerifierError> {
        if hashes.is_empty() || hashes.len() > MAX_TRANSACTION_DATA_BINDINGS {
            return Err(VerifierError::new(VerifierErrorReason::InvalidBinding));
        }
        Ok(Self { hashes, algorithm })
    }
    /// Borrow ordered actual digests, including intentional duplicates.
    #[must_use]
    pub fn hashes(&self) -> &[[u8; 32]] {
        &self.hashes
    }
    /// Return the actual profile's digest algorithm.
    #[must_use]
    pub const fn algorithm(&self) -> TransactionDataHashAlgorithm {
        self.algorithm
    }
    /// Transfer into the protocol's protected normalized holder-binding owner.
    #[must_use]
    pub fn into_hashes(mut self) -> Zeroizing<Vec<[u8; 32]>> {
        core::mem::take(&mut self.hashes)
    }
}

/// Enforce a selected mdoc transaction profile against the retained ordered host
/// bindings. No profile is invoked when this query has no transaction data;
/// transactions assigned only to another credential do not affect this query.
/// # Errors
/// Return typed unsupported-profile, profile-verification or digest-binding errors.
pub fn verify_mdoc_transaction_data(
    profile: Option<&dyn MdocTransactionDataVerifier>,
    context: HolderBindingVerificationContext<'_>,
    device: &dyn AuthenticatedMdocDeviceElements,
) -> Result<Option<MdocTransactionDataProof>, VerifierError> {
    let query = context.credential_query();
    if query.format.as_str() != reallyme_openid4vp_dcql::CredentialFormat::MSO_MDOC {
        return Err(VerifierError::new(VerifierErrorReason::UnsupportedFormat));
    }
    if !context
        .session()
        .binding
        .transaction_data_bindings
        .iter()
        .any(|binding| binding.query_id == query.id)
    {
        return Ok(None);
    }
    let profile = profile.ok_or(VerifierError::new(VerifierErrorReason::UnsupportedFormat))?;
    let proof = profile.verify_transaction_data(context, device)?;
    crate::validate_transaction_data_binding::validate_ordered_transaction_digests(
        context
            .session()
            .binding
            .transaction_data_bindings
            .iter()
            .map(|binding| {
                (
                    binding.query_id.as_str(),
                    binding.algorithm,
                    &binding.digest,
                )
            }),
        query.id.as_str(),
        proof.hashes(),
        Some(proof.algorithm()),
    )?;
    Ok(Some(proof))
}
