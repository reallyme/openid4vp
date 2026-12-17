// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#![allow(clippy::expect_used)]

use super::{candidate, credential_satisfies_query, evaluate_query, DcqlErrorReason, DcqlQuery};
use serde_json::json;

#[test]
fn signed_types_require_exact_membership_and_unambiguous_metadata() {
    let query = DcqlQuery::from_json_slice(br#"{"credentials":[{"id":"pid","format":"dc+sd-jwt","meta":{"vct_values":["urn:other","urn:pid"]}}]}"#).expect("query");
    for (meta, expected) in [
        (json!({"vct":"urn:pid"}), true),
        (
            json!({"vct":"urn:new","aka_vcts":["urn:legacy","urn:pid"]}),
            true,
        ),
        (
            json!({"vct":"urn:new","aka_vcts":["urn:PID","urn:pid:2"]}),
            false,
        ),
        (json!({"vct":"urn:pid","aka_vcts":["urn:pid"]}), false),
        (json!({"vct":"urn:pid","aka_vcts":["urn:ok",null]}), false),
        (json!({"vct":"urn:pid","aka_vcts":[]}), false),
        (json!({"vct":"urn:pid","aka_vcts":null}), false),
        (
            json!({"vct":"urn:pid","aka_vcts":[{"...":"digest"}]}),
            false,
        ),
        (json!({"vct":"urn:pid","aka_vcts":vec!["urn:x"; 65]}), false),
        (json!({"aka_vcts":["urn:pid"]}), false),
        (json!({"vct":"urn:new","vct_values":["urn:pid"]}), false),
        (json!({"vct":false,"vct_values":["urn:pid"]}), false),
        (json!({"vct":"urn:new"}), false),
    ] {
        let mut item = candidate();
        item.meta = meta.as_object().expect("fixture").clone();
        item.claims = json!({"aka_vcts":["urn:pid"]});
        assert_eq!(
            credential_satisfies_query(&query.credentials[0], &item).expect("match"),
            expected
        );
        assert_eq!(
            evaluate_query(&query, core::slice::from_ref(&item)).is_ok(),
            expected
        );
        item.cryptographic_holder_binding = false;
        assert!(!credential_satisfies_query(&query.credentials[0], &item)
            .expect("holder binding required"));
    }
}

#[test]
fn typed_inventory_agrees_with_verifier_and_rejects_conflicting_sources() {
    use crate::{evaluate_query_with_types, sd_jwt_satisfies_query};
    use reallyme_ssi_proto::generated::proto::identity::credential::disclosure::v1::SdJwtVcTypeClaims;
    let query = DcqlQuery::from_json_slice(
        br#"{"credentials":[{"id":"pid","format":"dc+sd-jwt","meta":{"vct_values":["urn:pid"]}}]}"#,
    )
    .expect("query");
    let mut item = candidate();
    let mut types = SdJwtVcTypeClaims::default().with_vct("urn:new");
    types.aka_vcts.push("urn:pid".into());
    assert_eq!(
        evaluate_query_with_types(&query, &[(&item, Some(&types))])
            .expect_err("ambiguous metadata")
            .reason(),
        DcqlErrorReason::InvalidCredentialMetadata
    );
    item.meta.clear();
    for (primary, aliases, expected) in [
        ("urn:pid", vec![], true),
        ("urn:new", vec!["urn:pid"], true),
        ("urn:new", vec!["urn:PID"], false),
        ("urn:pid", vec!["urn:pid"], false),
        ("urn:pid", vec!["urn:ok", ""], false),
        ("urn:pid", vec!["urn:ok"; 65], false),
        ("", vec!["urn:pid"], false),
    ] {
        let mut types = SdJwtVcTypeClaims::default().with_vct(primary);
        for alias in aliases {
            types.aka_vcts.push(alias.into());
        }
        assert_eq!(
            evaluate_query_with_types(&query, &[(&item, Some(&types))]).is_ok(),
            expected
        );
        assert_eq!(
            sd_jwt_satisfies_query(&query.credentials[0], &item, &types).expect("decision"),
            expected
        );
    }
}

#[test]
fn malformed_candidate_metadata_fails_closed_before_matching() {
    let query = DcqlQuery::from_json_slice(
        br#"{
          "credentials": [{
            "id": "pid",
            "format": "dc+sd-jwt",
            "meta": {"vct_values": ["urn:example:allowed"]}
          }]
        }"#,
    )
    .expect("test query is valid");
    let mut malformed = candidate();
    malformed
        .meta
        .insert("vct_values".to_owned(), json!(["urn:example:allowed", 7]));

    let error = evaluate_query(&query, &[malformed])
        .expect_err("a later malformed metadata item must invalidate the whole candidate array");

    assert_eq!(
        error.reason(),
        DcqlErrorReason::UnsatisfiedRequiredCredential
    );
}
