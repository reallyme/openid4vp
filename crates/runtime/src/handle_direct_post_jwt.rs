// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::build_problem_response::problem_http_response;
use crate::define_http_message::{RuntimeHttpMethod, RuntimeHttpRequest, RuntimeHttpResponse};
use crate::handle_authorization_error_response::{
    handle_authorization_error_response, has_authorization_error,
};
use crate::handle_direct_post::DirectPostValidationContext;
use crate::parse_form_urlencoded::{optional_unique_field, parse_form_urlencoded_with_large_value};
use crate::serve_request_object::form_urlencoded_media_type;
use crate::serve_request_object::validate_content_type;
use crate::validate_authorization_response::validate_authorization_response_for_session;
use crate::{runtime_error_to_problem, RuntimeError, RuntimeErrorReason, VerifierRuntimeService};
use reallyme_codec::base64url::base64url_to_bytes;

const RESPONSE_FIELD: &str = "response";
const VP_TOKEN_FIELD: &str = "vp_token";

/// Handle an OpenID4VP `direct_post.jwt` HTTP response.
///
/// OpenID4VP 1.0 defines this as `direct_post` plus a form field named
/// `response` containing an unsigned encrypted JWT/JWE. If a Wallet cannot
/// encrypt it can send a normal `direct_post` error response. Every success
/// must use the encrypted `response` field.
pub(crate) fn handle_direct_post_jwt_http(
    service: &VerifierRuntimeService,
    request: &RuntimeHttpRequest,
    context: DirectPostValidationContext<'_>,
) -> RuntimeHttpResponse {
    match try_handle_direct_post_jwt_http(service, request, context) {
        Ok(response) => response,
        Err(error) => problem_http_response(runtime_error_to_problem(error)),
    }
}

fn try_handle_direct_post_jwt_http(
    service: &VerifierRuntimeService,
    request: &RuntimeHttpRequest,
    context: DirectPostValidationContext<'_>,
) -> Result<RuntimeHttpResponse, RuntimeError> {
    if request.method != RuntimeHttpMethod::Post {
        return Err(RuntimeError::new(RuntimeErrorReason::InvalidHttpMethod));
    }
    validate_content_type(
        request.content_type.as_deref(),
        form_urlencoded_media_type(),
    )?;
    if request.body.len() > context.accepted_body_limit() {
        return Err(RuntimeError::new(RuntimeErrorReason::BodyTooLarge));
    }

    let pairs = parse_form_urlencoded_with_large_value(
        &request.body,
        Some(RESPONSE_FIELD),
        context.large_form_value_limit(),
    )?;
    let body = select_response_body(
        has_authorization_error(&pairs),
        optional_unique_field(&pairs, VP_TOKEN_FIELD)?.is_some(),
        optional_unique_field(&pairs, RESPONSE_FIELD)?,
    )?;
    match body {
        DirectPostJwtBody::ProtocolError => handle_authorization_error_response(&pairs, &context),
        DirectPostJwtBody::Encrypted(jwt) => {
            handle_encrypted_response(service, jwt, &request.body, context)
        }
    }
}

#[cfg_attr(kani, derive(Debug, PartialEq, Eq))]
enum DirectPostJwtBody<'a> {
    ProtocolError,
    Encrypted(&'a str),
}

fn select_response_body(
    has_error: bool,
    has_plaintext_presentation: bool,
    encrypted_response: Option<&str>,
) -> Result<DirectPostJwtBody<'_>, RuntimeError> {
    match (has_error, has_plaintext_presentation, encrypted_response) {
        (false, false, Some(jwt)) => Ok(DirectPostJwtBody::Encrypted(jwt)),
        (true, false, None) => Ok(DirectPostJwtBody::ProtocolError),
        (false, _, None) => Err(RuntimeError::new(RuntimeErrorReason::InvalidResponseJwt)),
        _ => Err(RuntimeError::new(RuntimeErrorReason::InvalidFormBody)),
    }
}

fn handle_encrypted_response(
    service: &VerifierRuntimeService,
    jwt: &str,
    raw_inbound_body: &[u8],
    context: DirectPostValidationContext<'_>,
) -> Result<RuntimeHttpResponse, RuntimeError> {
    validate_compact_jwe(jwt)?;
    let Some(decryptor) = service.response_jwt_decryptor() else {
        return Err(RuntimeError::new(
            RuntimeErrorReason::MissingResponseJwtDecryptor,
        ));
    };
    let (reservation, decryption_context) = context.reserve_encrypted_session()?;
    let response = match decryptor.decrypt_authorization_response_jwt(jwt, decryption_context) {
        Ok(response) => response,
        Err(error) => {
            context.release_session(&reservation)?;
            return Err(error);
        }
    };
    let verified = match validate_authorization_response_for_session(
        service,
        &response,
        context.session,
        context.now_unix,
    ) {
        Ok(verified) => verified,
        Err(error) => {
            context.release_session(&reservation)?;
            return Err(error);
        }
    };
    let response_code =
        match context.commit_verified_response(&reservation, raw_inbound_body, verified) {
            Ok(response_code) => response_code,
            Err(error) => {
                context.release_session(&reservation)?;
                return Err(error);
            }
        };
    crate::build_direct_post_success_response::direct_post_success_response(
        context.session.post_response_redirect_uri.as_ref(),
        Some(&response_code),
    )
    .map(RuntimeHttpResponse::accepted)
}

fn validate_compact_jwe(jwt: &str) -> Result<(), RuntimeError> {
    if jwt.is_empty() || jwt.bytes().any(|byte| byte.is_ascii_whitespace()) {
        return Err(RuntimeError::new(RuntimeErrorReason::InvalidResponseJwt));
    }

    let mut segment_count = 0usize;
    for (index, segment) in jwt.split('.').enumerate() {
        if index > 4 {
            return Err(RuntimeError::new(RuntimeErrorReason::InvalidResponseJwt));
        }
        if segment.is_empty() && index != 1 {
            return Err(RuntimeError::new(RuntimeErrorReason::InvalidResponseJwt));
        }
        validate_base64url_segment(segment)?;
        segment_count = segment_count
            .checked_add(1)
            .ok_or(RuntimeError::new(RuntimeErrorReason::InvalidResponseJwt))?;
    }

    if segment_count != 5 {
        return Err(RuntimeError::new(RuntimeErrorReason::InvalidResponseJwt));
    }

    Ok(())
}

fn validate_base64url_segment(segment: &str) -> Result<(), RuntimeError> {
    base64url_to_bytes(segment)
        .map_err(|_| RuntimeError::new(RuntimeErrorReason::InvalidResponseJwt))?;
    Ok(())
}

#[cfg(kani)]
#[path = "direct_post_jwt_body_proofs.rs"]
mod proofs;
