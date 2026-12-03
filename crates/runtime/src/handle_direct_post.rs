// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_openid4vp_proto_codec::{decode_vp_token_json, MAX_PRESENTATION_JSON_BYTES};
use reallyme_openid4vp_types::AuthorizationResponse;
use reallyme_openid4vp_verifier::{NonAuthorizingResponseDiagnostics, SessionRecord};

use crate::build_direct_post_success_response::direct_post_success_response;
use crate::build_problem_response::problem_http_response;
use crate::define_http_message::{RuntimeHttpMethod, RuntimeHttpRequest, RuntimeHttpResponse};
use crate::handle_authorization_error_response::{
    handle_authorization_error_response, has_authorization_error,
};
use crate::parse_form_urlencoded::{
    optional_unique_field, parse_form_urlencoded_with_large_value, required_unique_field,
    DEFAULT_MAX_FORM_VALUE_BYTES,
};
use crate::serve_request_object::form_urlencoded_media_type;
use crate::serve_request_object::validate_content_type;
use crate::validate_authorization_response::validate_authorization_response_for_session;
use crate::{
    runtime_error_to_problem, AuthorizationResponseDecryptionContext, ResponseCode, RuntimeError,
    RuntimeErrorReason, SessionReservation, VerifiedAuthorizationResponse,
    VerifiedAuthorizationResult, VerifierRuntimeService, VerifierSessionStore,
};

const DEFAULT_MAX_DIRECT_POST_BODY_BYTES: usize = 128 * 1024;
// Percent encoding can triple the size of a bounded JSON value. This ceiling
// also limits aggregate fields when a host configures a larger endpoint body.
pub(crate) const MAX_DIRECT_POST_FORM_BODY_BYTES: usize =
    3 * MAX_PRESENTATION_JSON_BYTES + 16 * 1024;
const VP_TOKEN_FIELD: &str = "vp_token";
const STATE_FIELD: &str = "state";

/// Validation context for a `direct_post` Authorization Response.
pub(crate) struct DirectPostValidationContext<'a> {
    /// Session state loaded by the HTTP adapter.
    pub session: &'a SessionRecord,
    /// Current Unix timestamp.
    pub now_unix: u64,
    /// Maximum accepted form body size.
    pub max_body_bytes: usize,
    session_store: Option<&'a dyn VerifierSessionStore>,
    session_key: Option<&'a str>,
}

impl<'a> DirectPostValidationContext<'a> {
    /// Build a validation context with default body-size policy.
    pub(crate) const fn new(session: &'a SessionRecord, now_unix: u64) -> Self {
        Self {
            session,
            now_unix,
            max_body_bytes: DEFAULT_MAX_DIRECT_POST_BODY_BYTES,
            session_store: None,
            session_key: None,
        }
    }

    /// Override maximum accepted form body size.
    #[must_use]
    pub(crate) const fn with_max_body_bytes(mut self, max_body_bytes: usize) -> Self {
        self.max_body_bytes = max_body_bytes;
        self
    }

    pub(crate) const fn accepted_body_limit(&self) -> usize {
        if self.max_body_bytes < MAX_DIRECT_POST_FORM_BODY_BYTES {
            self.max_body_bytes
        } else {
            MAX_DIRECT_POST_FORM_BODY_BYTES
        }
    }

    pub(crate) const fn large_form_value_limit(&self) -> usize {
        if self.max_body_bytes > DEFAULT_MAX_DIRECT_POST_BODY_BYTES {
            self.accepted_body_limit()
        } else {
            DEFAULT_MAX_FORM_VALUE_BYTES
        }
    }

    /// Attach the durable reservation/commit store for this session route.
    #[must_use]
    pub(crate) const fn with_session_store(
        mut self,
        store: &'a dyn VerifierSessionStore,
        key: &'a str,
    ) -> Self {
        self.session_store = Some(store);
        self.session_key = Some(key);
        self
    }

    pub(crate) fn reserve_session(&self) -> Result<SessionReservation, RuntimeError> {
        let key = self.session_key.ok_or_else(missing_session_store)?;
        self.reserve_session_for_key(key)
    }

    pub(crate) fn reserve_encrypted_session(
        &self,
    ) -> Result<
        (
            SessionReservation,
            AuthorizationResponseDecryptionContext<'a>,
        ),
        RuntimeError,
    > {
        reserve_with_decryption_context(self.session_key, |key| self.reserve_session_for_key(key))
    }

    fn reserve_session_for_key(&self, key: &str) -> Result<SessionReservation, RuntimeError> {
        let store = self.session_store.ok_or_else(missing_session_store)?;
        let reservation = store.reserve_session(key)?;
        let matches_session = reservation.session() == self.session;
        require_matching_reservation(reservation, matches_session, |reservation| {
            store.release_session(key, reservation)
        })
    }

    pub(crate) fn complete_reserved_response(
        &self,
        reservation: SessionReservation,
        raw_inbound_body: &[u8],
        validate: impl FnOnce(&SessionRecord) -> Result<NonAuthorizingResponseDiagnostics, RuntimeError>,
    ) -> Result<RuntimeHttpResponse, RuntimeError> {
        complete_reserved_response(
            &reservation,
            |reservation| validate(reservation.session()),
            |reservation, verified| {
                self.commit_verified_response(reservation, raw_inbound_body, verified)
            },
            |reservation| self.release_session(reservation),
        )
    }

    fn release_session(&self, reservation: &SessionReservation) -> Result<(), RuntimeError> {
        let (Some(store), Some(key)) = (self.session_store, self.session_key) else {
            return Err(RuntimeError::new(
                RuntimeErrorReason::MissingVerifiedResponseStore,
            ));
        };
        store.release_session(key, reservation)
    }

    fn commit_verified_response(
        &self,
        reservation: &SessionReservation,
        raw_inbound_body: &[u8],
        verified: NonAuthorizingResponseDiagnostics,
    ) -> Result<RuntimeHttpResponse, RuntimeError> {
        let (Some(store), Some(key)) = (self.session_store, self.session_key) else {
            return Err(RuntimeError::new(
                RuntimeErrorReason::MissingVerifiedResponseStore,
            ));
        };
        let response_code = ResponseCode::generate()?;
        let session = reservation.session();
        // Prepare the whole HTTP body before consuming the lease so an
        // encoding or allocation error leaves the session retryable.
        let response = direct_post_success_response(
            session.post_response_redirect_uri.as_ref(),
            Some(&response_code),
        )?;
        store.commit_verified_authorization_response(
            key,
            reservation,
            &response_code,
            VerifiedAuthorizationResponse::new(
                session,
                VerifiedAuthorizationResult::new(
                    raw_inbound_body,
                    verified.into_verified_presentations(),
                ),
            ),
        )?;
        Ok(response.accepted())
    }
}

fn require_matching_reservation<R>(
    reservation: R,
    matches_session: bool,
    release: impl FnOnce(&R) -> Result<(), RuntimeError>,
) -> Result<R, RuntimeError> {
    if !matches_session {
        // Release the lease the store actually issued, even when its
        // snapshot differs from the one loaded by the route.
        release(&reservation)
            .map_err(|_| RuntimeError::new(RuntimeErrorReason::SessionReleaseFailed))?;
        return Err(RuntimeError::new(RuntimeErrorReason::SessionConsumeFailed));
    }
    Ok(reservation)
}

fn complete_reserved_response<R, V, O>(
    reservation: &R,
    validate: impl FnOnce(&R) -> Result<V, RuntimeError>,
    commit: impl FnOnce(&R, V) -> Result<O, RuntimeError>,
    release: impl FnOnce(&R) -> Result<(), RuntimeError>,
) -> Result<O, RuntimeError> {
    // A commit error is nonpublishing by contract, so validation and commit
    // failures share the same release path. A successful commit owns the lease.
    match validate(reservation).and_then(|verified| commit(reservation, verified)) {
        Ok(output) => Ok(output),
        Err(error) => {
            release(reservation)?;
            Err(error)
        }
    }
}

const fn missing_session_store() -> RuntimeError {
    RuntimeError::new(RuntimeErrorReason::MissingVerifiedResponseStore)
}

fn reserve_with_decryption_context<'a, R>(
    hosted_session_key: Option<&'a str>,
    reserve: impl FnOnce(&'a str) -> Result<R, RuntimeError>,
) -> Result<(R, AuthorizationResponseDecryptionContext<'a>), RuntimeError> {
    // Both operations must use the route key that loaded the retained session.
    // A hosted response cannot take the unbound platform decryption path.
    let key = hosted_session_key.ok_or_else(missing_session_store)?;
    let reservation = reserve(key)?;
    Ok((
        reservation,
        AuthorizationResponseDecryptionContext::direct_post(key),
    ))
}

#[cfg(kani)]
#[path = "direct_post_jwt_session_proof_tests.rs"]
mod proofs;

#[cfg(kani)]
#[path = "response_session_transitions_proof_tests.rs"]
mod transition_proofs;

/// Handle an OpenID4VP `direct_post` HTTP response.
pub(crate) fn handle_direct_post_http(
    service: &VerifierRuntimeService,
    request: &RuntimeHttpRequest,
    context: DirectPostValidationContext<'_>,
) -> RuntimeHttpResponse {
    match try_handle_direct_post_http(service, request, context) {
        Ok(response) => response,
        Err(error) => problem_http_response(runtime_error_to_problem(error)),
    }
}

fn try_handle_direct_post_http(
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
        Some(VP_TOKEN_FIELD),
        context.large_form_value_limit(),
    )?;
    if has_authorization_error(&pairs) {
        return handle_authorization_error_response(&pairs, &context);
    }

    let response = parse_direct_post_response_pairs(&pairs)?;
    let reservation = context.reserve_session()?;
    context.complete_reserved_response(reservation, &request.body, |session| {
        validate_authorization_response_for_session(service, &response, session, context.now_unix)
    })
}

pub(crate) fn parse_direct_post_response_pairs(
    pairs: &[crate::parse_form_urlencoded::FormPair],
) -> Result<AuthorizationResponse, RuntimeError> {
    let vp_token = required_unique_field(pairs, VP_TOKEN_FIELD)?;
    let state = optional_unique_field(pairs, STATE_FIELD)?;
    let vp_token = decode_vp_token_json(vp_token.as_bytes())
        .map_err(|_| RuntimeError::new(RuntimeErrorReason::InvalidFormBody))?;
    Ok(AuthorizationResponse {
        vp_token,
        state: state.map(str::to_owned),
    })
}
