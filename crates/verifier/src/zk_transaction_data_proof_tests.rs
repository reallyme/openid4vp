// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::zk_transaction_data_hash;
use crate::{VerifierError, VerifierErrorReason};

#[kani::proof]
#[kani::unwind(6)]
fn zk_transaction_data_projects_exactly_one_digest_for_the_selected_query() {
    let digests: [[u8; 32]; 3] = kani::any();
    let duplicate: bool = kani::any();
    let third = if duplicate { digests[0] } else { digests[2] };
    let membership: u8 = kani::any();
    kani::assume(membership < 8);
    let query = |bit| if membership & bit != 0 { "pid" } else { "pid2" };
    let rows = [
        (query(1), &digests[0]),
        (query(2), &digests[1]),
        (query(4), &third),
    ];
    let actual = zk_transaction_data_hash(rows, "pid");

    // A one-hot membership mask identifies the only representable digest.
    // Even duplicate bytes at two matching positions count as two bindings.
    let expected = match membership {
        0 => Ok(None),
        1 => Ok(Some(&digests[0])),
        2 => Ok(Some(&digests[1])),
        4 => Ok(Some(&third)),
        _ => Err(VerifierErrorReason::InvalidBinding),
    };
    // Checking the borrowed row proves that every digest byte comes from
    // the selected input without having to compare unrelated stack arrays.
    let address = |digest: &[u8; 32]| core::ptr::from_ref(digest);
    assert_eq!(
        actual
            .map(|digest| digest.map(address))
            .map_err(VerifierError::reason),
        expected.map(|digest| digest.map(address))
    );
    kani::cover!(membership == 0 && actual.is_ok_and(|digest| digest.is_none()));
    kani::cover!(membership == 2 && actual.is_ok_and(|digest| digest.is_some()));
    kani::cover!(membership == 5 && duplicate && actual.is_err());
}
