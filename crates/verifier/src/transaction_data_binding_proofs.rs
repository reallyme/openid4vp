// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_openid4vp_types::TransactionDataHashAlgorithm::Sha256;

use super::validate_ordered_transaction_data;
use crate::VerifierErrorReason;

#[kani::proof]
#[kani::unwind(33)]
fn transaction_data_matches_selected_query_in_order() {
    const ROWS: usize = 3;
    const DIGEST_BYTES: usize = 32;
    // Use distinct 32-byte values that differ only at the final byte. The
    // sequence model can then detect a prefix-only comparison as well.
    let shared_digest = [0x11; DIGEST_BYTES];
    let mut other_digest = shared_digest;
    other_digest[DIGEST_BYTES - 1] = 0x22;
    let third_digest = if kani::any() {
        shared_digest
    } else {
        other_digest
    };
    let retained_digests = [shared_digest, other_digest, third_digest];
    let selected: [bool; ROWS] = kani::any();
    let claimed_count: usize = kani::any();
    kani::assume(claimed_count <= ROWS);
    let algorithm = kani::any::<bool>().then_some(Sha256);

    // Each position may carry any retained digest or a distinct unrelated
    // digest. This includes duplicates and digests from other queries.
    let mut unrelated = shared_digest;
    unrelated[DIGEST_BYTES - 1] = 0x33;
    let choices: [u8; ROWS] = kani::any();
    let mut claimed = [[0; DIGEST_BYTES]; ROWS];
    for index in 0..ROWS {
        claimed[index] = match choices[index] {
            0 => shared_digest,
            1 => other_digest,
            2 => third_digest,
            _ => unrelated,
        };
    }
    let claimed = &claimed[..claimed_count];
    let retained: [_; ROWS] = std::array::from_fn(|index| {
        let query_id = if selected[index] { "pid" } else { "other" };
        (query_id, Sha256, &retained_digests[index])
    });
    let actual = validate_ordered_transaction_data(retained, "pid", claimed, algorithm);

    // Build the expected sequence from the symbolic assignments, independently
    // of the validator's query ID comparison and streaming consumption.
    let mut expected = [[0; DIGEST_BYTES]; ROWS];
    let mut expected_count = 0;
    for index in 0..ROWS {
        if selected[index] {
            expected[expected_count] = retained_digests[index];
            expected_count += 1;
        }
    }
    let expected = &expected[..expected_count];
    assert_eq!(
        actual.err().map(crate::VerifierError::reason),
        if claimed == expected && (!expected.is_empty() || algorithm.is_none()) {
            None
        } else {
            Some(VerifierErrorReason::InvalidBinding)
        }
    );

    kani::cover!(expected_count == ROWS && algorithm.is_none() && actual.is_ok());
    kani::cover!(expected_count == ROWS && algorithm.is_some() && actual.is_ok());
    kani::cover!(expected_count > claimed_count && actual.is_err());
    kani::cover!(expected_count > 0 && expected_count < claimed_count && actual.is_err());
    kani::cover!(
        expected_count == 0 && claimed_count == 0 && algorithm.is_none() && actual.is_ok()
    );
    kani::cover!(
        expected_count == 0 && claimed_count == 0 && algorithm.is_some() && actual.is_err()
    );
    kani::cover!(
        selected == [true, false, true]
            && other_digest != third_digest
            && claimed == [shared_digest, other_digest]
            && actual.is_err()
    );
    kani::cover!(
        selected == [true, false, true]
            && other_digest != shared_digest
            && shared_digest == third_digest
            && claimed == [shared_digest, shared_digest]
            && actual.is_ok()
    );
    kani::cover!(
        selected == [true, true, false]
            && other_digest != shared_digest
            && claimed == [other_digest, shared_digest]
            && actual.is_err()
    );
}

#[kani::proof]
#[kani::unwind(33)]
fn transaction_data_compares_every_digest_byte() {
    const DIGEST_BYTES: usize = 32;
    let retained: [u8; DIGEST_BYTES] = kani::any();
    let claimed = if kani::any() { retained } else { kani::any() };
    let actual =
        validate_ordered_transaction_data([("pid", Sha256, &retained)], "pid", &[claimed], None);
    assert_eq!(
        actual.err().map(crate::VerifierError::reason),
        (retained != claimed).then_some(VerifierErrorReason::InvalidBinding),
    );
    kani::cover!(retained == claimed && actual.is_ok());
    kani::cover!(retained != claimed && actual.is_err());
}
