// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::parse_transaction_data_algorithm;
use crate::sd_jwt::{SdJwtFormatError, SdJwtFormatErrorReason};
use reallyme_openid4vp_types::TransactionDataHashAlgorithm::Sha256;

#[kani::proof]
#[kani::unwind(10)]
fn transaction_data_algorithm_requires_exact_sha256_wire_name() {
    const SHA256_WIRE_NAME: &[u8; 7] = b"sha-256";
    // Include a one-byte extension so a prefix match would fail this proof.
    let name: [u8; SHA256_WIRE_NAME.len() + 1] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= name.len());
    let actual = parse_transaction_data_algorithm(&name[..len]).map_err(SdJwtFormatError::reason);

    let exact =
        len == SHA256_WIRE_NAME.len() && &name[..SHA256_WIRE_NAME.len()] == SHA256_WIRE_NAME;
    let expected = if exact {
        Ok(Sha256)
    } else {
        Err(SdJwtFormatErrorReason::InvalidHolderBinding)
    };
    assert_eq!(actual, expected);
    kani::cover!(actual == Ok(Sha256));
    kani::cover!(&name[..len] == b"sha-512" && actual.is_err());
    kani::cover!(&name[..len] == b"SHA-256" && actual.is_err());
    kani::cover!(&name[..len] == b"sha-256 " && actual.is_err());
}
