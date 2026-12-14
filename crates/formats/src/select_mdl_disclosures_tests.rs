// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#![allow(clippy::expect_used)]

use reallyme_openid4vp_dcql::{evaluate_credential_source, ClaimQuery, QueryEvaluationBudget};
use serde_json::json;
use zeroize::Zeroizing;

use super::{
    AuthenticatedMdlQuerySource, DisclosedElement, MdlAgeEvidence, MdlQuerySource, MDL_DOCTYPE,
};

pub(super) const MDL_NAMESPACE: &str = "org.iso.18013.5.1";
const CBOR_FALSE: u8 = 0xf4;
const CBOR_TRUE: u8 = 0xf5;

pub(super) fn test_source<'a>(
    entries: &[(&'a str, &str, &[u8])],
) -> AuthenticatedMdlQuerySource<'a> {
    let mut age = MdlAgeEvidence::default();
    let mut elements = Vec::new();
    let mut values = Zeroizing::new(Vec::new());
    for (namespace, identifier, value) in entries {
        age.record(namespace, identifier, value, elements.len())
            .expect("valid fixture element");
        elements.push(DisclosedElement {
            namespace,
            identifier: (*identifier).to_owned(),
        });
        values.push(value.to_vec());
    }
    AuthenticatedMdlQuerySource {
        selection: MdlQuerySource { elements, age },
        values,
    }
}

fn age_query(namespace: &str, identifier: &str) -> ClaimQuery {
    serde_json::from_value(json!({"path": [namespace, identifier]})).expect("valid fixture path")
}

#[test]
fn chooses_nearest_eligible_statement_in_each_direction() {
    let query = age_query(MDL_NAMESPACE, "age_over_21");
    let over = test_source(&[
        (MDL_NAMESPACE, "age_over_18", &[CBOR_TRUE]),
        (MDL_NAMESPACE, "age_over_30", &[CBOR_TRUE]),
        (MDL_NAMESPACE, "age_over_25", &[CBOR_TRUE]),
    ]);
    assert_eq!(
        over.resolve(&query)
            .expect("resolve")
            .map(|(_, entry)| entry.identifier.as_str()),
        Some("age_over_25")
    );

    let under = test_source(&[
        (MDL_NAMESPACE, "age_over_25", &[CBOR_FALSE]),
        (MDL_NAMESPACE, "age_over_16", &[CBOR_FALSE]),
        (MDL_NAMESPACE, "age_over_18", &[CBOR_FALSE]),
    ]);
    assert_eq!(
        under
            .resolve(&query)
            .expect("resolve")
            .map(|(_, entry)| entry.identifier.as_str()),
        Some("age_over_18")
    );
}

#[test]
fn exact_age_element_wins_even_when_its_value_fails_the_filter() {
    let mut source = test_source(&[
        (MDL_NAMESPACE, "age_over_18", &[CBOR_FALSE]),
        (MDL_NAMESPACE, "age_over_21", &[CBOR_FALSE]),
    ]);
    let mut query = serde_json::from_value(json!({
        "id": "mdl",
        "format": "mso_mdoc",
        "meta": {"doctype_value": MDL_DOCTYPE},
        "claims": [{"path": [MDL_NAMESPACE, "age_over_21"], "values": [true]}]
    }))
    .expect("valid fixture query");
    assert_eq!(
        source
            .resolve(&age_query(MDL_NAMESPACE, "age_over_21"))
            .expect("resolve")
            .map(|(_, entry)| entry.identifier.as_str()),
        Some("age_over_21")
    );
    assert!(
        evaluate_credential_source(&query, &mut source, &mut QueryEvaluationBudget::new())
            .expect("source evaluation succeeds")
            .is_none()
    );

    query.claims.as_mut().expect("fixture claims exist")[0].values =
        Some(vec![reallyme_openid4vp_dcql::ClaimValue::Boolean(false)]);
    assert!(
        evaluate_credential_source(&query, &mut source, &mut QueryEvaluationBudget::new())
            .expect("source evaluation succeeds")
            .is_some()
    );
}

#[test]
fn rejects_wrong_direction_and_never_substitutes_across_namespaces() {
    let source = test_source(&[
        (MDL_NAMESPACE, "age_over_18", &[CBOR_TRUE]),
        (MDL_NAMESPACE, "age_over_25", &[CBOR_FALSE]),
        ("example.other", "age_over_22", &[CBOR_TRUE]),
    ]);
    assert!(source
        .resolve(&age_query(MDL_NAMESPACE, "age_over_21"))
        .expect("resolve")
        .is_none());
    assert!(source
        .resolve(&age_query("example.other", "age_over_21"))
        .expect("resolve")
        .is_none());
}

#[test]
fn invalid_or_duplicate_assertions_poison_the_evidence() {
    for (identifier, value) in [
        ("age_over_18", 0x01),
        ("age_over_018", CBOR_TRUE),
        ("age_over_+1", CBOR_TRUE),
        ("age_over_1", CBOR_TRUE),
    ] {
        let mut evidence = MdlAgeEvidence::default();
        assert!(evidence
            .record(MDL_NAMESPACE, identifier, &[value], 0)
            .is_err());
        assert!(evidence.resolve("age_over_18").is_err());
    }

    let mut evidence = MdlAgeEvidence::default();
    evidence
        .record(MDL_NAMESPACE, "age_over_18", &[CBOR_TRUE], 0)
        .expect("first assertion");
    assert!(evidence
        .record(MDL_NAMESPACE, "age_over_18", &[CBOR_TRUE], 1)
        .is_err());
    assert!(evidence.resolve("age_over_18").is_err());
}

#[test]
fn detects_contradictory_signed_age_statements() {
    let mut evidence = MdlAgeEvidence::default();
    evidence
        .record(MDL_NAMESPACE, "age_over_21", &[CBOR_TRUE], 0)
        .expect("valid statement");
    assert_eq!(evidence.resolve("age_over_18").expect("resolve"), Some(0));
    assert!(evidence
        .record(MDL_NAMESPACE, "age_over_18", &[CBOR_FALSE], 1)
        .is_err());
    assert!(evidence.resolve("age_over_18").is_err());
}
