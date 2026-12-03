// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::validate_error_state;
use crate::{RuntimeError, RuntimeErrorReason};

#[kani::proof]
#[kani::unwind(18)]
fn plaintext_authorization_errors_require_exact_retained_state_and_presence() {
    const MAX_BYTES: usize = 17;
    let retained: [u8; MAX_BYTES] = kani::any();
    let returned = if kani::any() { retained } else { kani::any() };
    let retained_len = usize::from(kani::any::<u8>());
    let returned_len = usize::from(kani::any::<u8>());
    kani::assume(retained_len <= MAX_BYTES && returned_len <= MAX_BYTES);
    let retained = kani::any::<bool>().then_some(&retained[..retained_len]);
    let returned = kani::any::<bool>().then_some(&returned[..returned_len]);
    let actual = validate_error_state(retained, returned);
    assert_eq!(
        actual.err().map(RuntimeError::reason),
        (retained != returned).then_some(RuntimeErrorReason::ResponseValidationFailed)
    );

    kani::cover!(retained.is_none() && returned.is_none() && actual.is_ok());
    kani::cover!(retained.is_some() && returned.is_none() && actual.is_err());
    kani::cover!(retained.is_none() && returned.is_some() && actual.is_err());
    kani::cover!(retained.is_some() && retained_len == MAX_BYTES && actual.is_ok());
    kani::cover!(
        retained.is_some() && returned.is_some() && retained_len == returned_len && actual.is_err()
    );
    kani::cover!(
        retained.is_some() && returned.is_some() && retained_len < returned_len && actual.is_err()
    );
}
