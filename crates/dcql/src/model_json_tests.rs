// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#![allow(clippy::expect_used)]

use super::{DcqlQuery, MAX_DCQL_JSON_BYTES};
use crate::{ClaimValue, DcqlErrorReason};
use serde_json::json;
use zeroize::Zeroize;

const VALID_QUERY: &[u8] = br#"{"credentials":[{"id":"pid","format":"dc+sd-jwt","meta":{"vct_values":["https://credentials.example/pid"]}}]}"#;

#[test]
fn parses_valid_bounded_dcql_json() {
    let mut query = DcqlQuery::from_json_slice(VALID_QUERY).expect("valid DCQL parses");
    assert_eq!(query.credentials.len(), 1);

    let debug = format!("{query:?}");
    assert!(!debug.contains("credentials.example"));
    assert!(debug.contains("<redacted>"));

    query.zeroize();
    assert!(query.credentials.is_empty());
    assert!(query.credential_sets.is_none());
}

#[test]
fn rejects_oversized_dcql_json_before_parse() {
    let input = vec![b' '; MAX_DCQL_JSON_BYTES + 1];
    let error = DcqlQuery::from_json_slice(&input).expect_err("oversized DCQL is rejected");
    assert_eq!(error.reason(), DcqlErrorReason::QueryTooLarge);
}

#[test]
fn rejects_duplicate_dcql_json_members() {
    let input = br#"{"credentials":[],"credentials":[]}"#;
    let error = DcqlQuery::from_json_slice(input).expect_err("duplicate keys are rejected");
    assert_eq!(error.reason(), DcqlErrorReason::DuplicateJsonKey);
}

#[test]
fn rejects_trailing_dcql_json_data() {
    let mut input = VALID_QUERY.to_vec();
    input.extend_from_slice(b"{}");
    let error = DcqlQuery::from_json_slice(&input).expect_err("trailing JSON is rejected");
    assert_eq!(error.reason(), DcqlErrorReason::InvalidJson);
}

#[test]
fn ignores_unknown_properties_at_every_dcql_object_level() {
    let input = br#"{
      "future_top_level": {"bounded": true},
      "credentials": [{
        "id": "pid",
        "format": "dc+sd-jwt",
        "future_credential_member": 1,
        "meta": {
          "vct_values": ["https://credentials.example/pid"],
          "future_format_member": "ignored"
        },
        "trusted_authorities": [{
          "type": "aki",
          "values": ["AQ"],
          "future_authority_member": false
        }],
        "claims": [{
          "id": "name",
          "path": ["name"],
          "future_claim_member": []
        }],
        "claim_sets": [["name"]]
      }],
      "credential_sets": [{
        "options": [["pid"]],
        "future_set_member": null
      }]
    }"#;

    let query = DcqlQuery::from_json_slice(input)
        .expect("bounded unknown properties are ignored by final DCQL processing");
    assert_eq!(query.credentials.len(), 1);
    assert_eq!(query.credential_sets.as_ref().map(Vec::len), Some(1));
}

fn parse(value: &serde_json::Value) -> DcqlQuery {
    DcqlQuery::from_json_slice(value.to_string().as_bytes()).expect("valid DCQL fixture")
}

fn rejects(value: &serde_json::Value, reason: DcqlErrorReason, field: &str) {
    let error = DcqlQuery::from_json_slice(value.to_string().as_bytes())
        .expect_err("malformed DCQL fixture must be rejected");
    assert_eq!(error.reason(), reason, "DCQL field: {field}");
}

#[test]
fn reads_credential_objects_and_preserves_optional_set_presence() {
    let mut input = json!({"credentials": [credential()]});
    let query = parse(&input);
    assert_eq!(query.credentials[0].id.as_str(), "pid_1-a");
    assert_eq!(query.credentials[0].format.as_str(), "jwt_vc_json");
    assert!(query.credentials[0].meta.is_empty());
    assert!(query.credential_sets.is_none());

    input["credential_sets"] = json!([{"options": [["pid_1-a"]]}]);
    let query = parse(&input);
    let set = &query.credential_sets.as_ref().expect("credential sets")[0];
    assert_eq!(set.options[0][0].as_str(), "pid_1-a");
    assert!(set.required);

    input["credential_sets"][0]["required"] = json!(false);
    let query = parse(&input);
    assert!(!query.credential_sets.as_ref().expect("credential sets")[0].required);
}

#[test]
fn rejects_missing_empty_and_positional_credential_objects() {
    use DcqlErrorReason::{EmptyValue, InvalidJson};

    for (input, reason) in [
        (json!({}), InvalidJson),
        (json!([[credential()]]), InvalidJson),
        (json!({"credentials": null}), InvalidJson),
        (json!({"credentials": {}}), InvalidJson),
        (json!({"credentials": []}), EmptyValue),
        (json!({"credentials": [false]}), InvalidJson),
        (
            json!({"credentials": [["pid", "jwt_vc_json", false, {}, null, true]]}),
            InvalidJson,
        ),
    ] {
        rejects(&input, reason, "credentials");
    }
}

#[test]
fn rejects_invalid_required_credential_members() {
    use DcqlErrorReason::{EmptyValue, InvalidJson};

    for (field, invalid_values) in [
        (
            "id",
            vec![(json!(3), InvalidJson), (json!("bad.id"), InvalidJson)],
        ),
        (
            "format",
            vec![(json!({}), InvalidJson), (json!(""), EmptyValue)],
        ),
        (
            "meta",
            vec![(json!([]), InvalidJson), (json!(""), InvalidJson)],
        ),
    ] {
        let mut entry = credential();
        entry.as_object_mut().expect("credential").remove(field);
        rejects(&json!({"credentials": [entry]}), InvalidJson, field);
        for (value, reason) in invalid_values {
            entry[field] = value;
            rejects(&json!({"credentials": [entry]}), reason, field);
        }
        entry[field] = serde_json::Value::Null;
        rejects(&json!({"credentials": [entry]}), InvalidJson, field);
    }
}

#[test]
fn reads_credential_boolean_defaults_and_explicit_overrides() {
    let mut input = json!({"credentials": [credential()]});
    let query = parse(&input);
    assert!(!query.credentials[0].multiple);
    assert!(query.credentials[0].require_cryptographic_holder_binding);

    input["credentials"][0]["multiple"] = json!(true);
    input["credentials"][0]["require_cryptographic_holder_binding"] = json!(false);
    let query = parse(&input);
    assert!(query.credentials[0].multiple);
    assert!(!query.credentials[0].require_cryptographic_holder_binding);
}

#[test]
fn rejects_coerced_credential_and_credential_set_booleans() {
    let mut input = json!({
        "credentials": [credential()],
        "credential_sets": [{"options": [["pid_1-a"]]}]
    });
    for wrong in [json!(0), json!("false"), json!(null), json!([])] {
        for field in ["multiple", "require_cryptographic_holder_binding"] {
            let mut invalid = input.clone();
            invalid["credentials"][0][field] = wrong.clone();
            rejects(&invalid, DcqlErrorReason::InvalidJson, field);
        }
        input["credential_sets"][0]["required"] = wrong;
        rejects(&input, DcqlErrorReason::InvalidJson, "required");
    }
}

#[test]
fn rejects_empty_malformed_and_dangling_credential_set_options() {
    use DcqlErrorReason::{EmptyValue, InvalidJson, UnknownReference};

    let mut input = json!({"credentials": [credential()]});
    for (sets, reason) in [
        (json!(null), InvalidJson),
        (json!({}), InvalidJson),
        (json!([]), EmptyValue),
        (json!([{"required": true}]), InvalidJson),
        (json!([[[["pid_1-a"]], true]]), InvalidJson),
        (json!([{"options": null}]), InvalidJson),
        (json!([{"options": []}]), EmptyValue),
        (json!([{"options": ["pid_1-a"]}]), InvalidJson),
        (json!([{"options": [[]]}]), EmptyValue),
        (json!([{"options": [[1]]}]), InvalidJson),
        (json!([{"options": [["missing"]]}]), UnknownReference),
    ] {
        input["credential_sets"] = sets;
        rejects(&input, reason, "credential_sets.options");
    }
}

#[test]
fn reads_claim_paths_values_and_ordered_alternatives() {
    let mut input = json!({"credentials": [credential()]});
    let query = parse(&input);
    assert!(query.credentials[0].claims.is_none());
    assert!(query.credentials[0].claim_sets.is_none());

    input["credentials"][0]["claims"] = json!([
        {"id": "claim_1-a", "path": ["addresses", null, "lines", 0], "values": ["X", -2, false]},
        {"id": "other", "path": ["other"]}
    ]);
    input["credentials"][0]["claim_sets"] = json!([["other"], ["claim_1-a"]]);
    let query = parse(&input);
    let entry = &query.credentials[0];
    let claims = entry.claims.as_ref().expect("claims");
    let sets = entry.claim_sets.as_ref().expect("claim sets");
    assert_eq!(sets[0].0[0].as_str(), "other");
    assert_eq!(sets[1].0[0].as_str(), "claim_1-a");
    assert_eq!(
        claims[0].id.as_ref().expect("claim id").as_str(),
        "claim_1-a"
    );
    assert_eq!(
        serde_json::to_value(&claims[0].path).expect("claims path"),
        json!(["addresses", null, "lines", 0])
    );
    assert_eq!(
        claims[0].values.as_deref(),
        Some(
            [
                ClaimValue::String("X".into()),
                ClaimValue::Integer(-2),
                ClaimValue::Boolean(false)
            ]
            .as_slice()
        )
    );
    assert!(claims[1].values.is_none());
}

#[test]
fn rejects_empty_or_non_object_claim_members() {
    use DcqlErrorReason::{EmptyValue, InvalidJson};

    let mut input = json!({"credentials": [credential()]});
    for (claims, reason) in [
        (json!(null), InvalidJson),
        (json!({}), InvalidJson),
        (json!([]), EmptyValue),
        (json!([false]), InvalidJson),
        (json!([["id", ["name"], null, null]]), InvalidJson),
    ] {
        input["credentials"][0]["claims"] = claims;
        rejects(&input, reason, "claims");
    }
}

#[test]
fn rejects_missing_or_malformed_claim_paths() {
    use DcqlErrorReason::{InvalidClaimsPath, InvalidJson};

    let mut input = json!({"credentials": [credential()]});
    for (claim, reason) in [
        (json!({}), InvalidJson),
        (json!({"path": null}), InvalidJson),
        (json!({"path": "name"}), InvalidJson),
        (json!({"path": []}), InvalidClaimsPath),
        (json!({"path": ["name", -1]}), InvalidJson),
        (json!({"path": ["name", false]}), InvalidJson),
        (json!({"path": ["name", 1.5]}), InvalidJson),
        (json!({"path": ["name", {}]}), InvalidJson),
        (json!({"path": ["name", []]}), InvalidJson),
        (json!({"path": [0, "name"]}), InvalidClaimsPath),
        (json!({"path": [null, "name"]}), InvalidClaimsPath),
    ] {
        input["credentials"][0]["claims"] = json!([claim]);
        rejects(&input, reason, "claims.path");
    }
}

#[test]
fn rejects_malformed_claim_identifiers_and_values() {
    use DcqlErrorReason::{EmptyValue, InvalidJson};

    for id in [json!(null), json!(1), json!(""), json!("bad/id")] {
        let mut entry = credential();
        entry["claims"] = json!([{"path": ["name"], "id": id}]);
        rejects(&json!({"credentials": [entry]}), InvalidJson, "claims.id");
    }

    for (values, reason) in [
        (json!(null), InvalidJson),
        (json!("X"), InvalidJson),
        (json!([]), EmptyValue),
        (json!(["X", null]), InvalidJson),
        (json!(["X", []]), InvalidJson),
        (json!([{}]), InvalidJson),
        (json!([1.5]), InvalidJson),
    ] {
        let mut entry = credential();
        entry["claims"] = json!([{"path": ["name"], "values": values}]);
        rejects(&json!({"credentials": [entry]}), reason, "claims.values");
    }
}

#[test]
fn rejects_empty_malformed_and_dangling_claim_set_references() {
    use DcqlErrorReason::{EmptyValue, InvalidJson, UnknownReference};

    let mut entry = credential();
    entry["claims"] = json!([{"id": "name", "path": ["name"]}]);
    for (sets, reason) in [
        (json!(null), InvalidJson),
        (json!({}), InvalidJson),
        (json!([]), EmptyValue),
        (json!([[]]), EmptyValue),
        (json!(["name"]), InvalidJson),
        (json!([[1]]), InvalidJson),
        (json!([["missing"]]), UnknownReference),
    ] {
        entry["claim_sets"] = sets;
        rejects(&json!({"credentials": [entry]}), reason, "claim_sets");
    }
}

#[test]
fn scopes_claim_identifiers_to_each_credential_query() {
    let mut first = credential();
    first["claims"] = json!([{"id": "shared", "path": ["name"]}]);
    first["claim_sets"] = json!([["shared"]]);
    let mut second = first.clone();
    second["id"] = json!("second");
    let mut input = json!({"credentials": [first, second]});
    let query = parse(&input);
    assert_eq!(query.credentials[0].claims, query.credentials[1].claims);

    input["credentials"][1]["claims"] = json!([
        {"id": "shared", "path": ["name"]},
        {"id": "shared", "path": ["other"]}
    ]);
    rejects(&input, DcqlErrorReason::DuplicateIdentifier, "claims.id");
}

#[test]
fn reads_optional_mdoc_retention_intent_as_a_boolean() {
    let input = json!({
        "credentials": [{
            "id": "mdl", "format": "mso_mdoc", "meta": {"doctype_value": "org.iso.18013.5.1.mDL"},
            "claims": [
                {"path": ["org.iso.18013.5.1", "first"]},
                {"path": ["org.iso.18013.5.1", "second"], "intent_to_retain": false},
                {"path": ["org.iso.18013.5.1", "third"], "intent_to_retain": true}
            ]
        }]
    });
    let query = parse(&input);
    let claims = query.credentials[0].claims.as_ref().expect("claims");
    assert_eq!(
        [
            claims[0].intent_to_retain,
            claims[1].intent_to_retain,
            claims[2].intent_to_retain
        ],
        [None, Some(false), Some(true)]
    );
}

#[test]
fn rejects_non_boolean_mdoc_retention_intent() {
    let mut input = json!({
        "credentials": [{
            "id": "mdl", "format": "mso_mdoc", "meta": {"doctype_value": "org.iso.18013.5.1.mDL"},
            "claims": [{"path": ["org.iso.18013.5.1", "age_over_18"]}]
        }]
    });
    assert!(parse(&input).credentials[0].claims.is_some());
    for wrong in [json!(null), json!("false"), json!(1), json!({})] {
        input["credentials"][0]["claims"][0]["intent_to_retain"] = wrong;
        rejects(&input, DcqlErrorReason::InvalidJson, "intent_to_retain");
    }
}

#[test]
fn reads_optional_trusted_authority_objects() {
    let mut input = json!({"credentials": [credential()]});
    assert!(parse(&input).credentials[0].trusted_authorities.is_none());
    input["credentials"][0]["trusted_authorities"] = json!([
        {"type": "aki", "values": ["AQ", "Ag"]},
        {"type": "openid_federation", "values": ["https://federation.example"]}
    ]);
    let query = parse(&input);
    let authorities = query.credentials[0]
        .trusted_authorities
        .as_ref()
        .expect("authorities");
    assert_eq!(authorities[0].authority_type, "aki");
    assert_eq!(authorities[0].values, ["AQ", "Ag"]);
    assert_eq!(authorities[1].values, ["https://federation.example"]);
}

#[test]
fn rejects_invalid_trusted_authority_lists_and_objects() {
    use DcqlErrorReason::{EmptyValue, InvalidJson};

    let mut entry = credential();
    for (authorities, reason) in [
        (json!(null), InvalidJson),
        (json!({}), InvalidJson),
        (json!([]), EmptyValue),
        (json!([["aki", ["AQ"]]]), InvalidJson),
        (json!([{"values": ["AQ"]}]), InvalidJson),
        (json!([{"type": true, "values": ["AQ"]}]), InvalidJson),
        (json!([{"type": "aki"}]), InvalidJson),
        (json!([{"type": "aki", "values": "AQ"}]), InvalidJson),
        (json!([{"type": "aki", "values": []}]), EmptyValue),
        (json!([{"type": "aki", "values": ["AQ", 1]}]), InvalidJson),
        (json!([{"type": "aki", "values": [""]}]), EmptyValue),
    ] {
        entry["trusted_authorities"] = authorities;
        rejects(
            &json!({"credentials": [entry]}),
            reason,
            "trusted_authorities",
        );
    }
}

#[test]
fn unknown_members_cannot_override_known_constraints() {
    let mut input = json!({"credentials": [credential()]});
    input["future"] = json!({"credentials": []});
    input["credentials"][0]["future"] = json!({"require_cryptographic_holder_binding": false});
    assert!(parse(&input).credentials[0].require_cryptographic_holder_binding);

    input["credentials"][0]["require_cryptographic_holder_binding"] = json!("false");
    rejects(
        &input,
        DcqlErrorReason::InvalidJson,
        "require_cryptographic_holder_binding",
    );
}

fn credential() -> serde_json::Value {
    json!({"id": "pid_1-a", "format": "jwt_vc_json", "meta": {}})
}
