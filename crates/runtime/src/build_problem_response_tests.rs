// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_openid4vp_proto_codec::openid4vp_proto_from_json;

use super::{
    pb, problem_details_to_proto, problem_proto_http_response, ProblemDetails, ProblemKind,
    MAX_PROBLEM_JSON_BYTES, PROBLEM_JSON_MEDIA_TYPE,
};

#[test]
fn oversized_problem_falls_back_to_generated_internal_problem() {
    let mut problem =
        problem_details_to_proto(&ProblemDetails::from_kind(ProblemKind::InvalidRequest));
    problem.instance = Some("a".repeat(MAX_PROBLEM_JSON_BYTES).into());
    let fallback = problem_proto_http_response(&problem);
    assert_eq!(fallback.status, 500);
    assert_eq!(fallback.content_type, Some(PROBLEM_JSON_MEDIA_TYPE));
    let body = core::str::from_utf8(&fallback.body).ok();
    let decoded = body.and_then(|json| openid4vp_proto_from_json::<pb::ProblemDetails>(json).ok());
    assert_eq!(
        decoded,
        Some(problem_details_to_proto(&ProblemDetails::from_kind(
            ProblemKind::Internal
        )))
    );
}
