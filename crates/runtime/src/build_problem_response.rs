// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_openid4vp_proto::generated::proto::reallyme::openid4vp::v1 as pb;
use reallyme_openid4vp_proto_codec::{openid4vp_proto_to_json, problem_details_to_proto};
use reallyme_openid4vp_types::{ProblemDetails, ProblemKind, PROBLEM_JSON_MEDIA_TYPE};

use crate::RuntimeHttpResponse;

const MAX_PROBLEM_JSON_BYTES: usize = 16 * 1024;

pub(crate) fn problem_proto_http_response(problem: &pb::ProblemDetails) -> RuntimeHttpResponse {
    encode_problem(problem)
        .or_else(|| {
            encode_problem(&problem_details_to_proto(&ProblemDetails::from_kind(
                ProblemKind::Internal,
            )))
        })
        .unwrap_or_else(|| RuntimeHttpResponse::empty(500))
}

fn encode_problem(problem: &pb::ProblemDetails) -> Option<RuntimeHttpResponse> {
    let status = u16::try_from(problem.status)
        .ok()
        .filter(|status| (100..=599).contains(status))?;
    let mut body = openid4vp_proto_to_json(problem).ok()?;
    if body.len() > MAX_PROBLEM_JSON_BYTES {
        return None;
    }
    Some(RuntimeHttpResponse::with_body(
        status,
        PROBLEM_JSON_MEDIA_TYPE,
        core::mem::take(&mut *body).into_bytes(),
    ))
}

pub(crate) fn problem_http_response(problem: ProblemDetails) -> RuntimeHttpResponse {
    problem_proto_http_response(&problem_details_to_proto(&problem))
}

#[cfg(test)]
#[path = "build_problem_response_tests.rs"]
mod tests;
