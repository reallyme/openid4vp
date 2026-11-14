// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use subtle::ConstantTimeEq;

pub(crate) fn constant_time_str_eq(left: &str, right: &str) -> bool {
    constant_time_bytes_eq(left.as_bytes(), right.as_bytes())
}

pub(crate) fn constant_time_bytes_eq(left: &[u8], right: &[u8]) -> bool {
    bool::from(left.ct_eq(right))
}
