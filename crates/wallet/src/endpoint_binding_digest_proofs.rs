// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::validate_leaf_signing_key;
use crate::WalletErrorReason;

// Bound the byte comparison through uncompressed SEC1 P-256 key length.
const MAX_MODELED_KEY_BYTES: usize = 65;

#[kani::proof]
#[kani::unwind(66)]
fn jose_x509_requires_matching_leaf_signing_key() {
    let leaf_key: [u8; MAX_MODELED_KEY_BYTES] = kani::any();
    let verification_key = if kani::any() { leaf_key } else { kani::any() };
    let leaf_len: usize = kani::any();
    let verification_len: usize = kani::any();
    kani::assume(leaf_len <= MAX_MODELED_KEY_BYTES);
    kani::assume(verification_len <= MAX_MODELED_KEY_BYTES);
    let leaf_key = &leaf_key[..leaf_len];
    let verification_key = &verification_key[..verification_len];

    let actual = validate_leaf_signing_key(leaf_key, verification_key);
    let keys_match = leaf_key == verification_key;
    if keys_match && !verification_key.is_empty() {
        assert!(actual.is_ok());
    } else {
        assert_eq!(
            actual.err().map(crate::WalletError::reason),
            Some(WalletErrorReason::X509LeafKeyMismatch),
        );
    }
    kani::cover!(actual.is_ok());
    kani::cover!(verification_key.is_empty() && actual.is_err());
    kani::cover!(leaf_len == verification_len && !keys_match && actual.is_err());
    kani::cover!(leaf_len != verification_len && actual.is_err());
}
