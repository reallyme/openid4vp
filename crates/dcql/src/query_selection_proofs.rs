// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::validate_selection_coverage;
use crate::{DcqlError, DcqlErrorReason};

const KNOWN_BITS: u8 = 0b0111;
const UNKNOWN_BIT: u8 = 0b1000;
const KNOWN_COUNT: usize = 3;

#[derive(Clone, Copy)]
struct ModeledSet {
    required: bool,
    alternatives: [u8; 2],
}

#[kani::proof]
#[kani::unwind(6)]
fn shared_dcql_selection_agrees_with_union_reference() {
    let option_bits: [[u8; 2]; 2] = kani::any();
    let required: [bool; 2] = kani::any();
    let selected: u8 = kani::any();
    kani::assume(selected <= (KNOWN_BITS | UNKNOWN_BIT));
    for pair in option_bits {
        kani::assume(pair[0] > 0 && pair[0] <= KNOWN_BITS);
        kani::assume(pair[1] > 0 && pair[1] <= KNOWN_BITS);
    }
    let sets = [
        ModeledSet {
            required: required[0],
            alternatives: option_bits[0],
        },
        ModeledSet {
            required: required[1],
            alternatives: option_bits[1],
        },
    ];
    let has_sets: bool = kani::any();
    let actual = validate_selection_coverage(
        KNOWN_COUNT,
        ModeledIds(selected),
        |id| id & KNOWN_BITS != 0,
        |id| selected & id != 0,
        has_sets.then_some([
            (sets[0].required, sets[0].alternatives.map(ModeledIds)),
            (sets[1].required, sets[1].alternatives.map(ModeledIds)),
        ]),
    )
    .err()
    .map(DcqlError::reason);

    // Enumerate the unions formed by picking one whole alternative from each
    // required set. A known selection is valid if it contains such a union.
    let first = required_choices(sets[0]);
    let second = required_choices(sets[1]);
    let known = selected & KNOWN_BITS;
    let covers_required = if has_sets {
        let unions = [
            first[0] | second[0],
            first[0] | second[1],
            first[1] | second[0],
            first[1] | second[1],
        ];
        unions.iter().any(|union| known & union == *union)
    } else {
        known == KNOWN_BITS
    };
    let expected = if selected & UNKNOWN_BIT != 0 {
        Some(DcqlErrorReason::UnknownReference)
    } else if !covers_required {
        Some(DcqlErrorReason::UnsatisfiedRequiredCredential)
    } else {
        None
    };
    assert_eq!(actual, expected);

    kani::cover!(
        has_sets
            && required == [true, false]
            && option_bits[0] == [0b011, 0b100]
            && option_bits[1] == [0b001, 0b010]
            && selected == 0b100
            && actual.is_none()
    );
    kani::cover!(
        has_sets
            && required == [true, false]
            && option_bits[0] == [0b011, 0b110]
            && selected == 0b101
            && actual == Some(DcqlErrorReason::UnsatisfiedRequiredCredential)
    );
    kani::cover!(
        has_sets
            && required == [true, true]
            && option_bits[0] == [0b001, 0b010]
            && option_bits[1] == [0b100, 0b110]
            && selected == 0b001
            && actual == Some(DcqlErrorReason::UnsatisfiedRequiredCredential)
    );
    kani::cover!(has_sets && required == [false, false] && selected == 0 && actual.is_none());
    kani::cover!(
        covers_required
            && selected & UNKNOWN_BIT != 0
            && actual == Some(DcqlErrorReason::UnknownReference)
    );
    kani::cover!(!has_sets && selected == KNOWN_BITS && actual.is_none());
    kani::cover!(
        !has_sets
            && selected == 0b011
            && actual == Some(DcqlErrorReason::UnsatisfiedRequiredCredential)
    );
}

fn required_choices(set: ModeledSet) -> [u8; 2] {
    if set.required {
        set.alternatives
    } else {
        [0; 2]
    }
}

// An iterator over distinct IDs encoded as the set bits of a mask. This
// keeps query identity symbolic without constructing heap-backed strings.
struct ModeledIds(u8);

impl Iterator for ModeledIds {
    type Item = u8;

    fn next(&mut self) -> Option<Self::Item> {
        if self.0 == 0 {
            return None;
        }
        let id = 1 << self.0.trailing_zeros();
        self.0 ^= id;
        Some(id)
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        let count = self.len();
        (count, Some(count))
    }
}

impl ExactSizeIterator for ModeledIds {
    fn len(&self) -> usize {
        // A byte contains at most eight set bits, all in the low byte.
        usize::from(self.0.count_ones().to_le_bytes()[0])
    }
}
