// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::validate_signed_x509_chain;
use crate::{WalletErrorReason, MAX_X509_CHAIN_CERTIFICATES};

// Model opaque DER with symbolic bytes and lengths. The full chain count is
// tractable with short certificates and still exercises comparison at every position.
const MAX_MODELED_DER_BYTES: usize = 8;

#[kani::proof]
#[kani::unwind(9)]
fn jose_x509_requires_exact_signed_certificate_chain() {
    let signed_count: usize = kani::any();
    let trusted_count: usize = kani::any();
    kani::assume((1..=MAX_X509_CHAIN_CERTIFICATES).contains(&signed_count));
    kani::assume((1..=MAX_X509_CHAIN_CERTIFICATES).contains(&trusted_count));

    let signed_der: [[u8; MAX_MODELED_DER_BYTES]; MAX_X509_CHAIN_CERTIFICATES] = kani::any();
    let other_der: [[u8; MAX_MODELED_DER_BYTES]; MAX_X509_CHAIN_CERTIFICATES] = kani::any();
    let mut signed_chain = [&[][..]; MAX_X509_CHAIN_CERTIFICATES];
    let mut trusted_chain = [&[][..]; MAX_X509_CHAIN_CERTIFICATES];
    for index in 0..MAX_X509_CHAIN_CERTIFICATES {
        let signed_len: usize = kani::any();
        let trusted_len: usize = kani::any();
        kani::assume((1..=MAX_MODELED_DER_BYTES).contains(&signed_len));
        kani::assume((1..=MAX_MODELED_DER_BYTES).contains(&trusted_len));
        signed_chain[index] = &signed_der[index][..signed_len];
        // Give the solver a direct path to a matching pair while keeping every
        // independent pair in the model.
        let trusted_der = if kani::any() {
            &signed_der[index]
        } else {
            &other_der[index]
        };
        trusted_chain[index] = &trusted_der[..trusted_len];
    }
    let signed_chain = &signed_chain[..signed_count];
    let trusted_chain = &trusted_chain[..trusted_count];
    let result =
        validate_signed_x509_chain(signed_chain.iter().copied(), trusted_chain.iter().copied());

    // State equality independently by checking the count, length of each
    // certificate, and byte at each signed position.
    let mut exact_match = signed_count == trusted_count;
    for index in 0..signed_count.min(trusted_count) {
        let signed = signed_chain[index];
        let trusted = trusted_chain[index];
        exact_match &= signed.len() == trusted.len();
        for offset in 0..signed.len().min(trusted.len()) {
            exact_match &= signed[offset] == trusted[offset];
        }
    }
    assert_eq!(
        result.err().map(crate::WalletError::reason),
        if exact_match {
            None
        } else {
            Some(WalletErrorReason::X509LeafKeyMismatch)
        }
    );

    kani::cover!(signed_count == MAX_X509_CHAIN_CERTIFICATES && result.is_ok());
    kani::cover!(signed_count != trusted_count && result.is_err());
    kani::cover!(
        signed_count == 2
            && trusted_count == 2
            && signed_chain[0] == trusted_chain[0]
            && signed_chain[1].len() == trusted_chain[1].len()
            && signed_chain[1] != trusted_chain[1]
            && result.is_err()
    );
    kani::cover!(
        signed_count == 2
            && trusted_count == 2
            && signed_chain[0] != signed_chain[1]
            && signed_chain[0] == trusted_chain[1]
            && signed_chain[1] == trusted_chain[0]
            && result.is_err()
    );
    kani::cover!(
        signed_count == 1
            && trusted_count == 1
            && signed_chain[0].len() != trusted_chain[0].len()
            && result.is_err()
    );
}
