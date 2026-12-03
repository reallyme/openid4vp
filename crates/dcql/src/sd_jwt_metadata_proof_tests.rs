// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::matches_vct;

#[kani::proof]
#[kani::unwind(5)]
fn sd_jwt_credential_type_requires_exact_allowlist_membership() {
    let possible_types = ["a", "ab", "A"];
    let index: usize = kani::any();
    kani::assume(index < possible_types.len());
    let include: [bool; 3] = kani::any();
    let allowed = [
        include[0].then_some(possible_types[0]),
        include[1].then_some(possible_types[1]),
        include[2].then_some(possible_types[2]),
    ];
    let mut work = possible_types.len();
    let actual = matches_vct(possible_types[index], allowed, &mut work);
    assert_eq!(actual, Ok(include[index]));
    kani::cover!(index == 1 && include == [true, false, false] && actual == Ok(false));
    kani::cover!(index == 2 && include == [false, false, true] && actual == Ok(true));
}
