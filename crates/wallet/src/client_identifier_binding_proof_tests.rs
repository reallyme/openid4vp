// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::validate_client_id_and_key_digest;
use crate::{WalletError, WalletErrorReason};

#[kani::proof]
#[kani::unwind(33)]
fn jose_trust_receipt_requires_matching_client_id_and_signing_key() {
    let client_id_matches: bool = kani::any();
    let trusted_key_sha256: [u8; 32] = kani::any();
    // Include identical digests explicitly so the success case does not
    // depend on the solver finding equality between independent arrays.
    let verification_key_sha256 = if kani::any() {
        trusted_key_sha256
    } else {
        kani::any()
    };

    let actual = validate_client_id_and_key_digest(
        client_id_matches,
        &trusted_key_sha256,
        &verification_key_sha256,
    );
    let digest_matches = trusted_key_sha256 == verification_key_sha256;
    let expected = if client_id_matches && digest_matches {
        Ok(())
    } else {
        Err(WalletError::new(
            WalletErrorReason::InvalidClientIdentifierTrustBinding,
        ))
    };

    assert_eq!(actual, expected);
    kani::cover!(client_id_matches && digest_matches && actual.is_ok());
    kani::cover!(client_id_matches && !digest_matches && actual.is_err());
    kani::cover!(!client_id_matches && digest_matches && actual.is_err());
}
