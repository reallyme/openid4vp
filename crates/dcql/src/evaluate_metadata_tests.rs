// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#![allow(clippy::expect_used)]

use serde_json::json;

use super::json_values_equal;
use crate::DcqlErrorReason;

#[test]
fn rejects_json_fan_out_before_reserving_beyond_the_work_budget() {
    let expected = json!([null, null]);
    let actual = expected.clone();
    let mut remaining_work = 1;

    let error = json_values_equal(&expected, &actual, &mut remaining_work)
        .expect_err("fan-out larger than the remaining budget must fail before allocation");

    assert_eq!(error.reason(), DcqlErrorReason::QueryTooLarge);
}

#[test]
fn explicit_alias_matching_charges_for_each_comparison() {
    let expected = json!({"vct_values":["urn:a","urn:b"]});
    let actual = json!({"vct":"urn:x","aka_vcts":["urn:y","urn:b"]});
    let check = |work: &mut usize| {
        super::vct_values_match(
            expected.as_object().expect("query"),
            actual.as_object().expect("issuer"),
            work,
        )
    };
    let mut work = 100;
    assert!(check(&mut work).expect("last alias matches"));
    let mut insufficient = 99 - work;
    assert_eq!(
        check(&mut insufficient)
            .expect_err("insufficient work")
            .reason(),
        DcqlErrorReason::QueryTooLarge
    );
}
