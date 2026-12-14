// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use subtle::ConstantTimeEq;

pub(crate) fn constant_time_bytes_eq(left: &[u8], right: &[u8]) -> bool {
    bool::from(left.ct_eq(right))
}
