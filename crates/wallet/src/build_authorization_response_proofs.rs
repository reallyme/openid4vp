// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::collect_validated_presentations;
use crate::{WalletError, WalletErrorReason};

const ROWS: usize = 3;

#[derive(Default)]
struct ModeledVpToken {
    values: [[Option<u8>; ROWS]; 2],
    counts: [usize; 2],
}

impl ModeledVpToken {
    fn append(&mut self, query: bool, presentation: u8) {
        let query = usize::from(query);
        let count = self.counts[query];
        assert!(count < ROWS);
        self.values[query][count] = Some(presentation);
        self.counts[query] += 1;
    }
}

#[kani::proof]
#[kani::unwind(6)]
fn response_preserves_validated_query_presentation_pairs() {
    let queries: [bool; ROWS] = kani::any();
    let presentations: [u8; ROWS] = kani::any();
    let rejected: [bool; ROWS] = kani::any();
    let count = usize::from(kani::any::<u8>());
    kani::assume(count <= ROWS);
    let coverage_valid: bool = kani::any();
    let mut checked = 0;
    let mut coverage_checked = false;

    let selected = [0, 1, 2]
        .into_iter()
        .take(count)
        .map(|index| (queries[index], presentations[index]));
    let actual = collect_validated_presentations(
        selected,
        |query, presentation| {
            assert!(checked < count);
            assert_eq!(
                (*query, *presentation),
                (queries[checked], presentations[checked])
            );
            let reject = rejected[checked];
            checked += 1;
            if reject {
                Err(WalletError::new(
                    WalletErrorReason::InvalidTransactionDataResponse,
                ))
            } else {
                Ok(())
            }
        },
        ModeledVpToken::append,
        |grouped| {
            coverage_checked = true;
            // Every key evaluated by the coverage gate has a selected row.
            assert_eq!(grouped.counts[0] > 0, queries[..count].contains(&false));
            assert_eq!(grouped.counts[1] > 0, queries[..count].contains(&true));
            if coverage_valid {
                Ok(())
            } else {
                Err(WalletError::new(
                    WalletErrorReason::UnsatisfiedRequiredCredentialQuery,
                ))
            }
        },
    );

    let first_rejection = rejected[..count].iter().position(|reject| *reject);
    assert_eq!(checked, first_rejection.map_or(count, |index| index + 1));
    assert_eq!(coverage_checked, count > 0 && first_rejection.is_none());
    let expected_error = if count == 0 {
        Some(WalletErrorReason::MissingSelectedPresentation)
    } else if first_rejection.is_some() {
        Some(WalletErrorReason::InvalidTransactionDataResponse)
    } else if !coverage_valid {
        Some(WalletErrorReason::UnsatisfiedRequiredCredentialQuery)
    } else {
        None
    };
    assert_eq!(
        actual.as_ref().err().map(|error| error.reason()),
        expected_error
    );

    if let Ok(grouped) = &actual {
        // Project each original query independently by scanning input positions.
        // A per-key length check also rules out duplicates added during grouping.
        for query in [false, true] {
            let query_index = usize::from(query);
            let actual_values = &grouped.values[query_index];
            let mut offset = 0;
            for index in 0..count {
                if queries[index] == query {
                    assert_eq!(actual_values[offset], Some(presentations[index]));
                    offset += 1;
                }
            }
            assert_eq!(grouped.counts[query_index], offset);
            assert!(actual_values[offset..].iter().all(Option::is_none));
        }
    }

    kani::cover!(count == 0 && actual.is_err());
    kani::cover!(count == ROWS && first_rejection == Some(2) && actual.is_err());
    kani::cover!(coverage_checked && !coverage_valid && actual.is_err());
    kani::cover!(
        count == ROWS
            && queries == [true, false, true]
            && presentations[0] != presentations[2]
            && actual.is_ok()
    );
    kani::cover!(
        count == ROWS
            && queries == [true, false, true]
            && presentations[0] == presentations[2]
            && actual.is_ok()
    );
}
