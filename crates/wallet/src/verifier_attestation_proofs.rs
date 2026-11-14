// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::matches_fresh_confirmation_key;

// Bound the byte comparison through uncompressed SEC1 P-256 key length.
const MAX_MODELED_KEY_BYTES: usize = 65;

#[kani::proof]
#[kani::unwind(66)]
fn jose_attestation_requires_fresh_matching_confirmation_key() {
    let confirmation_key: [u8; MAX_MODELED_KEY_BYTES] = kani::any();
    let verification_key = if kani::any() {
        confirmation_key
    } else {
        kani::any()
    };
    let confirmation_len: usize = kani::any();
    let verification_len: usize = kani::any();
    // The real attestation receipt constructor rejects an empty cnf key.
    kani::assume((1..=MAX_MODELED_KEY_BYTES).contains(&confirmation_len));
    kani::assume(verification_len <= MAX_MODELED_KEY_BYTES);
    let confirmation_key = &confirmation_key[..confirmation_len];
    let verification_key = &verification_key[..verification_len];
    let now_unix: u64 = kani::any();
    let expiration_unix: u64 = kani::any();
    kani::assume(expiration_unix != 0);

    let actual = matches_fresh_confirmation_key(
        confirmation_key,
        verification_key,
        expiration_unix,
        now_unix,
    );
    let key_matches = confirmation_key == verification_key;
    let fresh = (1..expiration_unix).contains(&now_unix);
    assert_eq!(actual, fresh && key_matches);
    kani::cover!(actual);
    kani::cover!(fresh && !key_matches && !actual);
    kani::cover!(key_matches && now_unix == expiration_unix && !actual);
    kani::cover!(key_matches && now_unix == 0 && !actual);
}
