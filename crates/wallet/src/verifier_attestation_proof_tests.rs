// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{matches_fresh_confirmation_key, validate_verifier_attestation_claims};
use crate::{WalletError, WalletErrorReason};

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

#[kani::proof]
#[kani::unwind(5)]
fn attestation_claims_match_signed_client_identifier_and_redirect() {
    // These fields are compared as opaque bytes. Vary both length and contents
    // so a shared prefix or a match at only part of a URI cannot satisfy the check.
    const MAX_MODELED_CLAIM_BYTES: usize = 4;
    const MAX_MODELED_REDIRECTS: usize = 3;

    let subject: [u8; MAX_MODELED_CLAIM_BYTES] = kani::any();
    let identifier: [u8; MAX_MODELED_CLAIM_BYTES] = kani::any();
    let requested: [u8; MAX_MODELED_CLAIM_BYTES] = kani::any();
    let allowed: [[u8; MAX_MODELED_CLAIM_BYTES]; MAX_MODELED_REDIRECTS] = kani::any();
    let subject_len: usize = kani::any();
    let identifier_len: usize = kani::any();
    let requested_len: usize = kani::any();
    let allowed_lengths: [usize; MAX_MODELED_REDIRECTS] = kani::any();
    let allowed_count: usize = kani::any();
    kani::assume((1..=MAX_MODELED_CLAIM_BYTES).contains(&subject_len));
    kani::assume((1..=MAX_MODELED_CLAIM_BYTES).contains(&identifier_len));
    kani::assume(requested_len <= MAX_MODELED_CLAIM_BYTES);
    kani::assume((1..=MAX_MODELED_REDIRECTS).contains(&allowed_count));

    let mut allowed_redirects = [&[][..]; MAX_MODELED_REDIRECTS];
    for index in 0..MAX_MODELED_REDIRECTS {
        let length = allowed_lengths[index];
        // The attestation constructor enforces a nonempty list and entries.
        kani::assume((1..=MAX_MODELED_CLAIM_BYTES).contains(&length));
        allowed_redirects[index] = &allowed[index][..length];
    }
    let has_client_id: bool = kani::any();
    let has_request_redirect: bool = kani::any();
    let has_redirect_claim: bool = kani::any();
    let result = validate_verifier_attestation_claims(
        has_client_id.then_some(&identifier[..identifier_len]),
        &subject[..subject_len],
        has_request_redirect.then_some(&requested[..requested_len]),
        has_redirect_claim.then_some(allowed_redirects[..allowed_count].iter().copied()),
    );

    let subject_matches = modeled_claims_equal(&identifier, identifier_len, &subject, subject_len);
    let mut first_match = None;
    for index in 0..allowed_count {
        if modeled_claims_equal(
            &requested,
            requested_len,
            &allowed[index],
            allowed_lengths[index],
        ) && first_match.is_none()
        {
            first_match = Some(index);
        }
    }
    let redirect_matches = has_request_redirect && first_match.is_some();
    let expected_error = match (
        has_client_id,
        subject_matches,
        has_redirect_claim,
        redirect_matches,
    ) {
        (false, _, _, _) => Some(WalletErrorReason::InvalidClientIdentifierPrefix),
        (true, true, false, _) | (true, true, true, true) => None,
        _ => Some(WalletErrorReason::InvalidVerifierAttestation),
    };
    assert_eq!(result.err().map(WalletError::reason), expected_error);

    kani::cover!(!has_client_id && result.is_err());
    kani::cover!(!subject_matches && redirect_matches && has_redirect_claim && result.is_err());
    kani::cover!(!has_redirect_claim && !has_request_redirect && result.is_ok());
    kani::cover!(has_redirect_claim && !has_request_redirect && subject_matches && result.is_err());
    kani::cover!(
        has_redirect_claim
            && has_request_redirect
            && subject_matches
            && first_match.is_none()
            && result.is_err()
    );
    kani::cover!(
        has_redirect_claim
            && allowed_count == MAX_MODELED_REDIRECTS
            && first_match == Some(MAX_MODELED_REDIRECTS - 1)
            && result.is_ok()
    );
}

fn modeled_claims_equal<const N: usize>(
    left: &[u8; N],
    left_len: usize,
    right: &[u8; N],
    right_len: usize,
) -> bool {
    // Check each fixed storage position in the active prefix independently
    // of the production slice equality used for the claim comparisons.
    let mut equal = left_len == right_len;
    for index in 0..N {
        equal &= index >= left_len || left[index] == right[index];
    }
    equal
}
