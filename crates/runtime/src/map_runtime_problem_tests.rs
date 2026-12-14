// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_openid4vp_proto::generated::proto::reallyme::openid4vp::v1 as pb;
use reallyme_openid4vp_proto_codec::{
    openid4vp_proto_from_json, openid4vp_proto_to_json, proto_to_problem_details,
    OpenId4VpProtoError,
};

use reallyme_openid4vp_types::{ProblemDetails, ProblemKind};

use super::runtime_error_to_problem_proto;
use crate::{RuntimeError, RuntimeErrorReason};

#[test]
fn runtime_problem_normalization_round_trips_canonical_fields() -> Result<(), OpenId4VpProtoError> {
    for (reason, expected) in [
        (
            RuntimeErrorReason::SessionNotFound,
            ProblemKind::SessionNotFound,
        ),
        (
            RuntimeErrorReason::MissingSigner,
            ProblemKind::UnsupportedFeature,
        ),
        (
            RuntimeErrorReason::ResponseValidationFailed,
            ProblemKind::InvalidRequest,
        ),
        (
            RuntimeErrorReason::SessionCommitFailed,
            ProblemKind::Internal,
        ),
    ] {
        let normalized = runtime_error_to_problem_proto(RuntimeError::new(reason));
        let encoded = openid4vp_proto_to_json(&normalized)?;
        let decoded = openid4vp_proto_from_json::<pb::ProblemDetails>(&encoded)?;
        let problem = proto_to_problem_details(&decoded)?;
        assert_eq!(problem, ProblemDetails::from_kind(expected));
    }
    Ok(())
}
