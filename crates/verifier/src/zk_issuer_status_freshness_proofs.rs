// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_credential_status::{CredentialStatusError, CredentialStatusInvalidReason};

use super::validate_issuer_status_freshness;

#[kani::proof]
fn zk_issuer_status_requires_two_unexpired_deadlines_without_overflow() {
    let issued_at: u64 = kani::any();
    let next_update: u64 = kani::any();
    let max_age_secs: u64 = kani::any();
    let now: u64 = kani::any();
    let actual = validate_issuer_status_freshness(issued_at, next_update, max_age_secs, now);

    // Widen the reference sum so overflow in the deployment deadline can
    // be distinguished from a representable deadline that has passed.
    let deadline = u128::from(issued_at) + u128::from(max_age_secs);
    let invalid_window =
        CredentialStatusError::InvalidInput(CredentialStatusInvalidReason::InvalidTimeWindow);
    let expected = if max_age_secs == 0 {
        Err(invalid_window)
    } else if now < issued_at {
        Err(CredentialStatusError::NotYetValid)
    } else if deadline > u128::from(u64::MAX) {
        Err(invalid_window)
    } else if now < next_update && u128::from(now) < deadline {
        Ok(())
    } else {
        Err(CredentialStatusError::Expired)
    };
    assert_eq!(actual, expected);

    kani::cover!(now == issued_at && actual.is_ok());
    kani::cover!(
        now == next_update
            && u128::from(now) < deadline
            && actual == Err(CredentialStatusError::Expired)
    );
    kani::cover!(
        now < next_update
            && u128::from(now) == deadline
            && actual == Err(CredentialStatusError::Expired)
    );
    kani::cover!(
        deadline > u128::from(u64::MAX) && max_age_secs != 0 && actual == Err(invalid_window)
    );
}
