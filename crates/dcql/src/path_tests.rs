// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use serde_json::json;

use super::process_json_claims_path;
use crate::{ClaimsPath, ClaimsPathComponent, DcqlError, DcqlErrorReason};

#[test]
fn preserves_matches_when_other_entries_lack_the_member_or_index() -> Result<(), DcqlError> {
    let expected = json!("retained");
    let credentials = json!({"accounts": [
        {"history": []},
        {"history": [expected.clone()]},
        {}
    ]});
    let path = ClaimsPath(vec![
        ClaimsPathComponent::Name("accounts".to_owned()),
        ClaimsPathComponent::All,
        ClaimsPathComponent::Name("history".to_owned()),
        ClaimsPathComponent::Index(0),
    ]);

    let selected = process_json_claims_path(&credentials, &path)?;

    assert_eq!(selected.values(), &[&expected]);
    Ok(())
}

#[test]
fn rejects_empty_selection_and_type_mismatch_in_any_selected_entry() {
    let prefix = vec![
        ClaimsPathComponent::Name("accounts".to_owned()),
        ClaimsPathComponent::All,
        ClaimsPathComponent::Name("history".to_owned()),
    ];
    for selector in [ClaimsPathComponent::Index(0), ClaimsPathComponent::All] {
        let mut components = prefix.clone();
        components.push(selector);
        let path = ClaimsPath(components);
        for credential in [
            json!({"accounts": [{"history": []}, {}]}),
            json!({"accounts": [{"history": ["retained"]}, {"history": "wrong type"}]}),
        ] {
            assert_eq!(
                process_json_claims_path(&credential, &path)
                    .map_err(DcqlError::reason)
                    .err(),
                Some(DcqlErrorReason::ClaimsPathMismatch),
            );
        }
    }
}

#[test]
fn mdoc_claim_selects_the_data_element_in_its_namespace() -> Result<(), DcqlError> {
    let available = json!({"org.iso.18013.5.1": {"age_over_18": true}});
    let expected = json!(true);
    let path = mdl_claim_path();
    assert_eq!(
        process_json_claims_path(&available, &path)?.values(),
        &[&expected]
    );
    Ok(())
}

#[test]
fn rejects_missing_mdoc_namespace_or_data_element() {
    let path = mdl_claim_path();
    for credential in [
        json!({}),
        json!({"org.iso.18013.5.1": {"age_over_21": true}}),
    ] {
        assert_eq!(
            process_json_claims_path(&credential, &path)
                .map_err(DcqlError::reason)
                .err(),
            Some(DcqlErrorReason::ClaimsPathMismatch),
        );
    }
}

fn mdl_claim_path() -> ClaimsPath {
    ClaimsPath(vec![
        ClaimsPathComponent::Name("org.iso.18013.5.1".to_owned()),
        ClaimsPathComponent::Name("age_over_18".to_owned()),
    ])
}
