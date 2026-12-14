// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#![allow(clippy::expect_used)]
use super::super::tests::{test_source, MDL_NAMESPACE};
use super::AuthenticatedMdlQuerySource;
use reallyme_openid4vp_dcql::{evaluate_credential_source, QueryEvaluationBudget};
use serde_json::json;

fn source() -> AuthenticatedMdlQuerySource<'static> {
    test_source(&[
        (MDL_NAMESPACE, "age_over_21", &[0xf5]),
        (MDL_NAMESPACE, "family_name", b"\x67Example"),
        (MDL_NAMESPACE, "issue_year", &[0x19, 0x07, 0xe8]),
        (MDL_NAMESPACE, "resident", &[0xf4]),
    ])
}
#[test]
fn age_substitution_composes_with_string_integer_and_non_age_boolean_filters() {
    let mut query = serde_json::from_value(json!({
        "id":"mdl", "format":"mso_mdoc", "meta":{"doctype_value":"org.iso.18013.5.1.mDL"},
        "claims":[
            {"path":[MDL_NAMESPACE,"age_over_18"],"values":[true]},
            {"path":[MDL_NAMESPACE,"family_name"],"values":["Example"]},
            {"path":[MDL_NAMESPACE,"issue_year"],"values":[2024]},
            {"path":[MDL_NAMESPACE,"resident"],"values":[false]}
        ]
    }))
    .expect("query");
    assert!(
        evaluate_credential_source(&query, &mut source(), &mut QueryEvaluationBudget::new())
            .expect("evaluate")
            .is_some()
    );
    for wrong in [json!("Other"), json!(2024), json!(true)] {
        query.claims.as_mut().expect("claims")[1].values =
            Some(vec![serde_json::from_value(wrong).expect("value")]);
        assert!(evaluate_credential_source(
            &query,
            &mut source(),
            &mut QueryEvaluationBudget::new()
        )
        .expect("evaluate")
        .is_none());
    }
}
#[test]
fn optional_claim_sets_use_the_selected_values_without_changing_signed_identifiers() {
    let query = serde_json::from_value(json!({
        "id":"mdl", "format":"mso_mdoc", "meta":{"doctype_value":"org.iso.18013.5.1.mDL"},
        "claims":[
            {"id":"wrong","path":[MDL_NAMESPACE,"family_name"],"values":["Other"]},
            {"id":"age","path":[MDL_NAMESPACE,"age_over_18"],"values":[true]},
            {"id":"name","path":[MDL_NAMESPACE,"family_name"],"values":["Example"]}
        ], "claim_sets":[["wrong"],["age","name"]]
    }))
    .expect("query");
    let mut source = source();
    let selection =
        evaluate_credential_source(&query, &mut source, &mut QueryEvaluationBudget::new())
            .expect("evaluate")
            .expect("match");
    let identifiers: Vec<&str> = selection
        .claims()
        .map(|claim| {
            source
                .resolve(claim)
                .expect("resolve")
                .expect("selected")
                .1
                .identifier
                .as_str()
        })
        .collect();
    assert_eq!(identifiers, ["age_over_21", "family_name"]);
}

#[test]
fn primitive_filters_keep_cbor_types_and_signed_integer_boundaries() {
    use reallyme_openid4vp_dcql::ClaimValue;
    let cases = [
        (vec![0x20], ClaimValue::Integer(-1), true),
        (
            vec![0x1b, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
            ClaimValue::Integer(i64::MAX),
            true,
        ),
        (
            vec![0x3b, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
            ClaimValue::Integer(i64::MIN),
            true,
        ),
        (
            vec![0x1b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
            ClaimValue::Integer(-1),
            false,
        ),
        (vec![0xf4], ClaimValue::Integer(0), false),
        (vec![0xf9, 0x3c, 0], ClaimValue::Integer(1), false),
        (
            b"\x47Example".to_vec(),
            ClaimValue::String("Example".to_owned()),
            false,
        ),
        (
            b"\x47Example".to_vec(),
            ClaimValue::String("RXhhbXBsZQ".to_owned()),
            true,
        ),
        (
            b"\x42\xfb\xff".to_vec(),
            ClaimValue::String("-_8".to_owned()),
            true,
        ),
        (
            b"\x42\xfb\xff".to_vec(),
            ClaimValue::String("+/8=".to_owned()),
            false,
        ),
        (vec![0xc0, 1], ClaimValue::Integer(1), false),
        (vec![1, 2], ClaimValue::Integer(1), false),
        (
            vec![0x61, 0xff],
            ClaimValue::String("Example".to_owned()),
            false,
        ),
    ];
    for (bytes, value, matches) in cases {
        let mut source = source();
        let stored = source.values.get_mut(1).expect("family name value");
        zeroize::Zeroize::zeroize(stored);
        *stored = bytes;
        let query = serde_json::from_value(json!({
            "id":"mdl", "format":"mso_mdoc", "meta":{"doctype_value":"org.iso.18013.5.1.mDL"},
            "claims":[{"path":[MDL_NAMESPACE,"family_name"],"values":[value]}]
        }))
        .expect("query");
        assert_eq!(
            evaluate_credential_source(&query, &mut source, &mut QueryEvaluationBudget::new())
                .expect("evaluate")
                .is_some(),
            matches
        );
    }
}
