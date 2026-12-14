// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Certificate digests and timing-safe signing-key comparison.

use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::{WalletError, WalletErrorReason};

pub(super) fn sha256_array(value: &[u8]) -> [u8; 32] {
    let digest = Sha256::digest(value);
    let mut output = [0_u8; 32];
    output.copy_from_slice(&digest);
    output
}

pub(super) fn constant_time_bytes_eq(left: &[u8], right: &[u8]) -> bool {
    bool::from(left.ct_eq(right))
}

pub(super) fn validate_leaf_signing_key(
    trusted_leaf_key: &[u8],
    verification_key: &[u8],
) -> Result<(), WalletError> {
    // An accepted certificate chain grants signing authority to its own leaf
    // key. An empty verification key cannot represent that signer.
    if verification_key.is_empty() || !constant_time_bytes_eq(trusted_leaf_key, verification_key) {
        return Err(WalletError::new(WalletErrorReason::X509LeafKeyMismatch));
    }
    Ok(())
}

#[cfg(all(kani, feature = "jose"))]
#[path = "endpoint_binding_digest_proof_tests.rs"]
mod proofs;
