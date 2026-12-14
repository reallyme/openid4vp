// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{validate_transport_client_id_wire, validate_transport_wallet_nonce_bytes};
use crate::{WalletError, WalletErrorReason};

#[kani::proof]
#[kani::unwind(34)]
fn retrieved_request_requires_an_exact_full_wire_client_identifier() {
    let identifiers = ["x509_san_dns:verifier.example", "x509_san_dns:other.example", "verifier.example"];
    let expected_index = usize::from(kani::any::<u8>());
    let signed_index = usize::from(kani::any::<u8>());
    kani::assume(expected_index < identifiers.len() && signed_index < identifiers.len());
    let has_expected: bool = kani::any();
    let has_signed: bool = kani::any();
    let actual = validate_transport_client_id_wire(
        has_expected.then_some(identifiers[expected_index]),
        has_signed.then_some(identifiers[signed_index]),
    );
    let identity_matches = has_expected && has_signed && expected_index == signed_index;
    assert_eq!(
        actual.err().map(WalletError::reason),
        (!identity_matches).then_some(WalletErrorReason::TransportClientIdentifierMismatch)
    );
    kani::cover!(identity_matches && actual.is_ok());
    kani::cover!(!has_expected && !has_signed && actual.is_err());
    kani::cover!(has_expected && has_signed && expected_index == 0 && signed_index == 2 && actual.is_err());
}

#[kani::proof]
#[kani::unwind(18)]
fn retrieved_request_requires_exact_wallet_nonce_value_and_presence() {
    const MAX_BYTES: usize = 17;
    let expected_bytes: [u8; MAX_BYTES] = kani::any();
    let signed_bytes = if kani::any() { expected_bytes } else { kani::any() };
    let expected_len = usize::from(kani::any::<u8>());
    let signed_len = usize::from(kani::any::<u8>());
    kani::assume(expected_len <= MAX_BYTES && signed_len <= MAX_BYTES);
    let expected = kani::any::<bool>().then_some(&expected_bytes[..expected_len]);
    let signed = kani::any::<bool>().then_some(&signed_bytes[..signed_len]);
    let actual = validate_transport_wallet_nonce_bytes(expected, signed);
    let expected_error = if expected == signed {
        None
    } else if expected.is_none() {
        Some(WalletErrorReason::UnexpectedWalletNonce)
    } else {
        Some(WalletErrorReason::TransportWalletNonceMismatch)
    };
    assert_eq!(actual.err().map(WalletError::reason), expected_error);
    kani::cover!(expected.is_none() && signed.is_none() && actual.is_ok());
    kani::cover!(expected.is_some() && expected_len == MAX_BYTES && actual.is_ok());
    kani::cover!(expected.is_none() && signed.is_some() && actual.is_err());
    kani::cover!(expected.is_some() && signed.is_none() && actual.is_err());
    kani::cover!(expected.is_some() && signed.is_some() && expected_len == signed_len && actual.is_err());
}
