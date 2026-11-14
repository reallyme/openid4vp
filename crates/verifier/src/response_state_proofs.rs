// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::validate_response_state_binding;
use crate::{VerifierError, VerifierErrorReason, MIN_SESSION_BINDING_BYTES};

// Include the minimum accepted length and its immediate neighbors.
const MAX_STATE_BYTES: usize = MIN_SESSION_BINDING_BYTES + 1;

#[kani::proof]
#[kani::unwind(18)]
fn response_state_requires_exact_retained_value_and_presence() {
    let retained: [u8; MAX_STATE_BYTES] = kani::any();
    let returned = if kani::any() { retained } else { kani::any() };
    let retained_len: usize = kani::any();
    let returned_len: usize = kani::any();
    kani::assume(retained_len <= MAX_STATE_BYTES);
    kani::assume(returned_len <= MAX_STATE_BYTES);
    let retained = &retained[..retained_len];
    let returned = &returned[..returned_len];
    let has_retained: bool = kani::any();
    let has_returned: bool = kani::any();
    let actual = validate_response_state_binding(
        has_retained.then_some(retained),
        has_returned.then_some(returned),
    );

    let exact_match = retained == returned;
    let expected = match (has_retained, has_returned) {
        (false, false) => None,
        (true, true) if retained_len >= MIN_SESSION_BINDING_BYTES && exact_match => None,
        _ => Some(VerifierErrorReason::SessionMismatch),
    };
    assert_eq!(actual.err().map(VerifierError::reason), expected);

    kani::cover!(!has_retained && !has_returned && actual.is_ok());
    kani::cover!(
        has_retained && has_returned && retained_len == MIN_SESSION_BINDING_BYTES && actual.is_ok()
    );
    kani::cover!(
        has_retained
            && !has_returned
            && retained_len >= MIN_SESSION_BINDING_BYTES
            && actual.is_err()
    );
    kani::cover!(!has_retained && has_returned && returned_len == 0 && actual.is_err());
    kani::cover!(
        !has_retained
            && has_returned
            && returned_len == MIN_SESSION_BINDING_BYTES
            && actual.is_err()
    );
    kani::cover!(
        has_retained
            && has_returned
            && retained_len == returned_len
            && retained_len >= MIN_SESSION_BINDING_BYTES
            && !exact_match
            && actual.is_err()
    );
    kani::cover!(
        has_retained
            && has_returned
            && exact_match
            && retained_len == MIN_SESSION_BINDING_BYTES - 1
            && actual.is_err()
    );
    kani::cover!(
        has_retained
            && has_returned
            && returned_len < retained_len
            && retained_len >= MIN_SESSION_BINDING_BYTES
            && actual.is_err()
    );
    kani::cover!(
        has_retained
            && has_returned
            && retained_len >= MIN_SESSION_BINDING_BYTES
            && returned_len > retained_len
            && returned.starts_with(retained)
            && actual.is_err()
    );
}
