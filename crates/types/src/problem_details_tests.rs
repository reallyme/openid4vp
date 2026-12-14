// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#![allow(clippy::expect_used)]

use crate::problem_details::{ProblemDetails, ProblemInstance, ProblemKind};
use reallyme_openid4vp_proto::generated::proto::reallyme::openid4vp::v1 as pb;

#[test]
fn serializes_rfc9457_shape_without_detail_text() {
    let problem = ProblemDetails::from_kind(ProblemKind::InvalidRequestObject);
    let json = serde_json::to_value(&problem).expect("problem details serialize");
    let canonical = serde_json::to_value(pb::ProblemDetails::from(&problem))
        .expect("generated problem details serialize");

    assert_eq!(
        json["type"],
        "https://really.me/problems/invalid-request-object"
    );
    assert_eq!(json["title"], "Invalid request object");
    assert_eq!(json["status"], 400);
    assert_eq!(json["kind"], "PROBLEM_KIND_INVALID_REQUEST_OBJECT");
    assert_eq!(json, canonical);
    assert!(json.get("detail").is_none());
}

#[test]
fn the_public_problem_kind_uses_the_generated_enum_codec() {
    let kind = ProblemKind::InvalidRequest;
    let encoded = serde_json::to_string(&kind).expect("serialize the public error kind");
    assert_eq!(encoded, "\"PROBLEM_KIND_INVALID_REQUEST\"");
    assert_eq!(
        serde_json::from_str::<ProblemKind>(&encoded).ok(),
        Some(kind)
    );
    assert!(serde_json::from_str::<ProblemKind>("\"InvalidRequest\"").is_err());
    assert!(serde_json::from_str::<ProblemKind>("\"PROBLEM_KIND_UNSPECIFIED\"").is_err());
}
#[test]
fn debug_redacts_problem_instance() {
    let problem = ProblemDetails::from_kind(ProblemKind::InvalidRequest)
        .with_instance(ProblemInstance::new("urn:trace:sensitive".to_owned()));

    let debug = format!("{problem:?}");

    assert!(debug.contains("has_instance: true"));
    assert!(!debug.contains("sensitive"));
}
