// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{require_verification_clock, validate_request_expiry, validate_request_issued_at};
use crate::{VerifierError, VerifierErrorReason};

#[kani::proof]
fn request_binding_requires_nonzero_clock_and_exclusive_expiry() {
    let now_unix: u64 = kani::any();
    let request_time_unix: u64 = kani::any();
    let expiry_unix: u64 = kani::any();

    // Full binding tests exercise these three checks with the endpoint
    // validators in place. Here the times vary independently over u64.
    let clock = require_verification_clock(now_unix);
    assert_eq!(
        clock.map(|time| time.get()).ok(),
        (now_unix != 0).then_some(now_unix)
    );
    let actual = clock.and_then(|now| {
        validate_request_issued_at(request_time_unix, expiry_unix, now)?;
        validate_request_expiry(expiry_unix, now)
    });
    let issued = (1..expiry_unix).contains(&request_time_unix);
    let expected = if now_unix == 0 {
        Err(VerifierErrorReason::ClockUnavailable)
    } else if !issued || now_unix < request_time_unix {
        Err(VerifierErrorReason::InvalidBinding)
    } else if now_unix < expiry_unix {
        Ok(())
    } else {
        Err(VerifierErrorReason::BindingExpired)
    };
    assert_eq!(actual.map_err(VerifierError::reason), expected);

    kani::cover!(actual.is_ok() && request_time_unix == now_unix);
    kani::cover!(now_unix == 0);
    kani::cover!(request_time_unix > now_unix && now_unix != 0);
    kani::cover!(
        now_unix == expiry_unix
            && actual.is_err_and(|error| error.reason() == VerifierErrorReason::BindingExpired)
    );
}
