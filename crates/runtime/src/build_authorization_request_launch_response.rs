// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_openid4vp_proto::generated::proto::reallyme::openid4vp::v1 as pb;
use reallyme_openid4vp_proto_codec::openid4vp_proto_to_json;
use reallyme_openid4vp_types::JSON_MEDIA_TYPE;
use zeroize::Zeroizing;

use crate::{AuthorizationRequestLaunch, RuntimeError, RuntimeErrorReason, RuntimeHttpResponse};

const MAX_LAUNCH_RESPONSE_JSON_BYTES: usize = 64 * 1024;

/// Build the JSON response body consumed by the OIDF verifier flow driver.
pub fn authorization_request_launch_response(
    launch: &AuthorizationRequestLaunch,
) -> Result<RuntimeHttpResponse, RuntimeError> {
    let parameters = launch
        .parameters
        .iter()
        .map(|parameter| pb::VerifierLaunchParameter {
            name: parameter.name.as_str().into(),
            value: parameter.value.as_str().into(),
        })
        .collect();
    let body = pb::VerifierLaunchResponse {
        authorization_endpoint: launch.authorization_endpoint.as_str().into(),
        parameters,
        method: None,
    };
    let mut encoded = openid4vp_proto_to_json(&body)
        .map_err(|_| RuntimeError::new(RuntimeErrorReason::LaunchEncodingFailed))?;
    if encoded.len() > MAX_LAUNCH_RESPONSE_JSON_BYTES {
        return Err(RuntimeError::new(RuntimeErrorReason::LaunchEncodingFailed));
    }
    let mut encoded = Zeroizing::new(core::mem::take(&mut *encoded).into_bytes());
    Ok(
        RuntimeHttpResponse::with_body(200, JSON_MEDIA_TYPE, core::mem::take(&mut *encoded))
            .with_cache_control("no-store"),
    )
}
