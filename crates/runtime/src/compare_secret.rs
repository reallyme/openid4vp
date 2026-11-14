// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use subtle::ConstantTimeEq;

pub(crate) fn constant_time_str_eq(left: &str, right: &str) -> bool {
    bool::from(left.as_bytes().ct_eq(right.as_bytes()))
}

pub(crate) fn optional_secret_bytes_eq(left: Option<&[u8]>, right: Option<&[u8]>) -> bool {
    match (left, right) {
        (Some(left), Some(right)) => bool::from(left.ct_eq(right)),
        (None, None) => true,
        (Some(_), None) | (None, Some(_)) => false,
    }
}
