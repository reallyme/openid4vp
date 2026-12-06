// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Exercises final-spec DCQL behavior represented in the pinned EUDI corpus.

#![allow(clippy::expect_used)]

use reallyme_openid4vp_dcql::{
    evaluate_query, CredentialCandidate, CredentialFormat, CredentialMatch, CredentialSelection,
    DcqlErrorReason, DcqlQuery, EvaluationCredential, QueryId, SelectedClaims,
};
use serde_json::{json, Map, Value};

const PID: &str = "eu.europa.ec.eudi.pid.1";
const MDL: &str = "org.iso.18013.5.1.mDL";
const MDL_NAMESPACE: &str = "org.iso.18013.5.1";
const PID_ELEMENTS: &[&str] = &[
    "family_name",
    "given_name",
    "birth_date",
    "age_over_18",
    "age_in_years",
    "age_birth_year",
    "family_name_birth",
    "given_name_birth",
    "birth_place",
    "resident_address",
    "resident_country",
    "resident_state",
    "resident_city",
    "resident_postal_code",
    "resident_street",
    "resident_house_number",
    "sex",
    "nationality",
    "issuance_date",
    "expiry_date",
    "issuing_authority",
    "document_number",
    "personal_administrative_number",
    "issuing_country",
    "issuing_jurisdiction",
    "portrait",
    "email_address",
    "mobile_phone_number",
    "trust_anchor",
];
const MDL_ELEMENTS: &[&str] = &["family_name", "portrait", "driving_privileges"];

fn candidate(
    id: &str,
    format: &str,
    meta: Map<String, Value>,
    claims: Value,
) -> CredentialCandidate {
    CredentialCandidate {
        id: EvaluationCredential::new(id.to_owned()).expect("synthetic candidate id"),
        format: CredentialFormat::new(format.to_owned()).expect("registered credential format"),
        meta,
        claims,
        cryptographic_holder_binding: true,
    }
}

fn sd_jwt_candidates(vct: &str) -> [CredentialCandidate; 3] {
    let complete_claims = json!({
        "first_name": "synthetic", "last_name": "synthetic",
        "address": {"street_address": "synthetic"}
    });
    let sd_jwt = |id, vct: &str, claims| {
        candidate(
            id,
            CredentialFormat::DC_SD_JWT,
            Map::from_iter([("vct".to_owned(), json!(vct))]),
            claims,
        )
    };
    [
        sd_jwt(
            "wrong-type",
            "urn:example:other-type",
            complete_claims.clone(),
        ),
        sd_jwt(
            "missing-street",
            vct,
            json!({
                "first_name": "synthetic", "last_name": "synthetic",
                "address": {"postal_code": "synthetic"}
            }),
        ),
        sd_jwt("matching-sd-jwt", vct, complete_claims),
    ]
}

fn mdoc_candidates(doctype: &str, namespace: &str, elements: &[&str]) -> [CredentialCandidate; 3] {
    let complete_namespace = Map::from_iter(
        elements
            .iter()
            .map(|element| ((*element).to_owned(), json!("synthetic"))),
    );
    let mut missing_element = complete_namespace.clone();
    assert!(missing_element.remove("portrait").is_some());
    let mdoc = |id, declared_doctype: &str, claims| {
        candidate(
            id,
            CredentialFormat::MSO_MDOC,
            Map::from_iter([("doctype_value".to_owned(), json!(declared_doctype))]),
            Value::Object(Map::from_iter([(
                namespace.to_owned(),
                Value::Object(claims),
            )])),
        )
    };
    [
        mdoc(
            "wrong-doctype",
            "org.example.other",
            complete_namespace.clone(),
        ),
        mdoc("missing-portrait", doctype, missing_element),
        mdoc("matching-mdoc", doctype, complete_namespace),
    ]
}

fn assert_selects_complete_credential(
    query: &DcqlQuery,
    query_id: &str,
    decoys: [CredentialCandidate; 2],
    matching: CredentialCandidate,
) {
    assert_eq!(
        evaluate_query(query, &decoys)
            .expect_err("neither decoy satisfies the query")
            .reason(),
        DcqlErrorReason::UnsatisfiedRequiredCredential,
    );
    let expected_id = matching.id.clone();
    let [wrong_metadata, missing_claim] = decoys;
    let result = evaluate_query(query, &[wrong_metadata, missing_claim, matching])
        .expect("the complete credential satisfies the query");
    assert_eq!(
        result.matches,
        [CredentialMatch {
            query_id: QueryId::parse(query_id).expect("synthetic query id"),
            credentials: vec![CredentialSelection {
                credential_id: expected_id,
                claims: SelectedClaims::AllRequired,
            }],
        }]
    );
}

#[test]
fn eudi_dcql_corpus_selects_sd_jwt_pid_and_mdl() {
    let basic = DcqlQuery::from_json_slice(
        br#"{
        "credentials": [{
            "id": "basic", "format": "dc+sd-jwt",
            "meta": {"vct_values": ["urn:example:identity"]},
            "claims": [
                {"path": ["first_name"]}, {"path": ["last_name"]},
                {"path": ["address", "street_address"]}
            ]
        }]
    }"#,
    )
    .expect("basic SD-JWT query has the final wire shape");
    let [wrong_vct, missing_street, valid] = sd_jwt_candidates("urn:example:identity");
    assert_selects_complete_credential(&basic, "basic", [wrong_vct, missing_street], valid);

    for (doctype, namespace, elements) in
        [(PID, PID, PID_ELEMENTS), (MDL, MDL_NAMESPACE, MDL_ELEMENTS)]
    {
        // mDL uses a namespace distinct from its docType. The selector must
        // enforce both independently without substituting the metadata value.
        let claims: Vec<_> = elements
            .iter()
            .map(|element| json!({"path": [namespace, element], "intent_to_retain": false}))
            .collect();
        let wire = json!({"credentials": [{
            "id": "document", "format": "mso_mdoc", "meta": {"doctype_value": doctype}, "claims": claims
        }]});
        let query = DcqlQuery::from_json_slice(wire.to_string().as_bytes())
            .expect("namespaced mdoc query has the final wire shape");
        let [wrong_type, missing_portrait, valid] = mdoc_candidates(doctype, namespace, elements);
        assert_selects_complete_credential(
            &query,
            "document",
            [wrong_type, missing_portrait],
            valid,
        );
    }
}

#[test]
fn eudi_dcql_rejects_vct_metadata_on_mdoc_query() {
    // The upstream mixed example uses SD-JWT type metadata on its mdoc
    // query. The valid SD-JWT branch must not make the invalid request usable.
    let rejected = DcqlQuery::from_json_slice(br#"{
        "credentials": [
            {"id": "identity", "format": "dc+sd-jwt", "meta": {"vct_values": ["urn:example:identity"]}},
            {"id": "licence", "format": "mso_mdoc", "meta": {"vct_values": ["urn:example:licence"]}}
        ]
    }"#).expect_err("mdoc requires doctype_value");
    assert_eq!(
        rejected.reason(),
        DcqlErrorReason::InvalidCredentialMetadata
    );
}
