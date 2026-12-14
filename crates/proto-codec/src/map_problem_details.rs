// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_openid4vp_proto::generated::proto::reallyme::openid4vp::v1 as pb;
use reallyme_openid4vp_types::{ProblemDetails, ProblemInstance, ProblemKind};

use crate::report_proto_error::OpenId4VpProtoError;

/// Map RFC 9457 problem details into generated protobuf.
pub fn problem_details_to_proto(problem: &ProblemDetails) -> pb::ProblemDetails {
    problem.into()
}

/// Map generated protobuf problem details into the Rust RFC 9457 model.
pub fn proto_to_problem_details(
    problem: &pb::ProblemDetails,
) -> Result<ProblemDetails, OpenId4VpProtoError> {
    let kind = problem
        .kind
        .as_known()
        .ok_or(OpenId4VpProtoError::InvalidEnumValue)?;
    let kind = ProblemKind::try_from(kind).map_err(|_| OpenId4VpProtoError::InvalidEnumValue)?;
    let out = ProblemDetails::from_kind(kind);
    Ok(match problem.instance.as_ref() {
        Some(instance) => out.with_instance(ProblemInstance::new(instance.as_ref().to_owned())),
        None => out,
    })
}
