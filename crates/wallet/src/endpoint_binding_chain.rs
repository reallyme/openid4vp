// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{WalletError, WalletErrorReason};

pub(super) fn validate_signed_x509_chain<'a>(
    signed_chain: impl ExactSizeIterator<Item = &'a [u8]>,
    trusted_chain: impl ExactSizeIterator<Item = &'a [u8]>,
) -> Result<(), WalletError> {
    // The trust decision applies to the leaf and every subsequent certificate
    // in the signed header. Compare the original DER in order to bind the
    // receipt to the exact chain.
    if signed_chain.len() != trusted_chain.len() || !signed_chain.eq(trusted_chain) {
        return Err(WalletError::new(WalletErrorReason::X509LeafKeyMismatch));
    }
    Ok(())
}

#[cfg(all(kani, feature = "jose"))]
#[path = "endpoint_binding_chain_proof_tests.rs"]
mod proofs;
