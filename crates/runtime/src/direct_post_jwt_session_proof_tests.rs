// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::reserve_with_decryption_context;
use crate::{RuntimeError, RuntimeErrorReason};

#[kani::proof]
#[kani::unwind(6)]
fn direct_post_jwt_uses_the_same_hosted_key_for_reservation_and_decryption() {
    let key = if kani::any() { "a" } else { "ab" };
    let retained_key = kani::any::<bool>().then_some(key);
    let store_rejects: bool = kani::any();
    let receipt: u8 = kani::any();
    let mut reserved_key = None;
    let rejection = RuntimeError::new(RuntimeErrorReason::SessionReservationConflict);
    let result = reserve_with_decryption_context(retained_key, |key| {
        reserved_key = Some(key);
        if store_rejects {
            Err(rejection)
        } else {
            Ok(receipt)
        }
    });
    assert_eq!(reserved_key, retained_key);
    let actual =
        result.map(|(reservation, context)| (reservation, context.direct_post_session_key()));
    let expected = match retained_key {
        None => Err(RuntimeError::new(
            RuntimeErrorReason::MissingVerifiedResponseStore,
        )),
        Some(_) if store_rejects => Err(rejection),
        Some(key) => Ok((receipt, Some(key))),
    };
    assert_eq!(actual, expected);
    kani::cover!(retained_key.is_none() && actual.is_err());
    kani::cover!(retained_key.is_some() && actual == Err(rejection));
    kani::cover!(retained_key == Some("a") && actual.is_ok());
    kani::cover!(retained_key == Some("ab") && actual.is_ok());
}
