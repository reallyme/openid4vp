// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Signed OpenID4VP 1.0 Appendix A requests. The browser adapter supplies
//! the authenticated origin separately from the wallet's response data.

use reallyme_codec::base64url::bytes_to_base64url;
use reallyme_crypto::{
    core::RngOutputKind,
    csprng::{generate_bytes, OsSecureRandom},
};
use reallyme_openid4vp_dc_api::{DcApiProtocol, DcApiRequestKind, DigitalCredentialGetRequest};
use reallyme_openid4vp_proto::generated::proto::reallyme::openid4vp::v1::{
    self as pb, decode_dc_api_authorization_response_request::Response,
};
use reallyme_openid4vp_proto_codec::{
    decode_dc_api_envelope, proto_to_dc_api_authorization_response,
};
use reallyme_openid4vp_types::{AuthorizationRequestObject, ClientIdentifierPrefix, ResponseMode};
use reallyme_openid4vp_verifier::{validate_jar_claims_for_signing, JarPolicy, SessionRecord};
use url::Origin;
use zeroize::{Zeroize, Zeroizing};

use crate::{
    handle_direct_post::DirectPostValidationContext, handle_direct_post_jwt::validate_compact_jwe,
    handle_verifier_proto::request_binding_from_authorization_request,
    validate_authorization_response::validate_authorization_response_for_session,
    AuthorizationRequestLaunchStore, AuthorizationRequestLaunchStoreRecord, HostedRequestObject,
    RuntimeClock, RuntimeError, RuntimeErrorReason, VerifierRuntimeService, VerifierSessionStore,
};

const NONCE_BYTES: usize = 32;
const MAX_SESSION_KEY_BYTES: usize = 512;
const MAX_ENVELOPE_BYTES: usize = 128 * 1024;

/// Trusted adapter input. Never construct from wallet fields, an unverified
/// Origin header or a caller-supplied URL. Resolve the session key under the
/// authenticated principal and browser session on each call.
pub struct DigitalCredentialSession<'a> {
    /// Host-issued lookup key from the initiating browser session.
    pub session_key: &'a str,
    /// Origin authenticated by the browser security context.
    pub origin: &'a Origin,
    /// Host-controlled clock used for both operations.
    pub clock: &'a dyn RuntimeClock,
}

fn invalid() -> RuntimeError {
    RuntimeError::new(RuntimeErrorReason::ResponseValidationFailed)
}

impl DigitalCredentialSession<'_> {
    fn checked_origin(&self) -> Result<Zeroizing<String>, RuntimeError> {
        if self.session_key.is_empty()
            || self.session_key.len() > MAX_SESSION_KEY_BYTES
            || !matches!(self.origin, Origin::Tuple(scheme, _, _) if scheme == "https")
        {
            return Err(invalid());
        }
        Ok(Zeroizing::new(self.origin.ascii_serialization()))
    }
}

impl VerifierRuntimeService {
    /// Sign a browser-only request with a fresh challenge. A failed insert
    /// must never leave a signed launch available to the browser.
    /// The launch store and completion store must share the same durable
    /// session namespace. Reject collisions, including consumed keys, and bind
    /// any encryption key to the exact launch before returning success.
    pub fn launch_digital_credential(
        &self,
        host: &DigitalCredentialSession<'_>,
        store: &dyn AuthorizationRequestLaunchStore,
        mut request: AuthorizationRequestObject,
    ) -> Result<pb::DigitalCredentialGetRequest, RuntimeError> {
        let origin = host.checked_origin()?;
        let mode = match request.response_mode {
            Some(mode @ (ResponseMode::DcApi | ResponseMode::DcApiJwt)) => mode,
            _ => return Err(RuntimeError::new(RuntimeErrorReason::UnsupportedFeature)),
        };
        // The platform returns the response to the invoking origin. It does
        // not authenticate redirect parameters or promise to echo state.
        if request.response_uri.is_some()
            || request.redirect_uri.is_some()
            || request.state.is_some()
            || request.wallet_nonce.is_some()
            || request
                .client_id
                .as_ref()
                .is_none_or(|id| id.prefix() == ClientIdentifierPrefix::Origin)
            || !matches!(request.expected_origins.as_deref(), Some([one]) if one == origin.as_str())
            || request
                .dcql_query
                .credentials
                .iter()
                .any(|q| !q.require_cryptographic_holder_binding)
            || self.holder_binding_verifier().is_none()
        {
            return Err(RuntimeError::new(RuntimeErrorReason::InvalidProto));
        }
        if mode == ResponseMode::DcApiJwt && self.response_jwt_decryptor().is_none() {
            return Err(RuntimeError::new(
                RuntimeErrorReason::MissingResponseJwtDecryptor,
            ));
        }
        let signer = self
            .signer()
            .ok_or_else(|| RuntimeError::new(RuntimeErrorReason::MissingSigner))?;
        let nonce = generate_bytes::<NONCE_BYTES>(&mut OsSecureRandom, RngOutputKind::Generic)
            .map_err(|_| RuntimeError::new(RuntimeErrorReason::SigningFailed))?;
        request.nonce.zeroize();
        request.nonce = bytes_to_base64url(nonce.as_bytes());
        validate_jar_claims_for_signing(&request, host.clock.now_unix()?, JarPolicy::default())
            .map_err(|_| RuntimeError::new(RuntimeErrorReason::InvalidProto))?;
        let binding = request_binding_from_authorization_request(&request)?;
        let jwt = signer
            .sign_request_object(&request)
            .map_err(|_| RuntimeError::new(RuntimeErrorReason::SigningFailed))?;
        let launch = DigitalCredentialGetRequest::new_signed_request_object(
            DcApiProtocol::v1(DcApiRequestKind::Signed),
            jwt.as_str().to_owned(),
        )
        .map_err(|_| RuntimeError::new(RuntimeErrorReason::LaunchEncodingFailed))?;
        let launch =
            reallyme_openid4vp_proto_codec::digital_credential_get_request_to_proto(&launch)
                .map_err(|_| RuntimeError::new(RuntimeErrorReason::LaunchEncodingFailed))?;
        // Keep the signed request for the same atomic audit record as a
        // hosted launch. Its private lookup key is never sent to the browser.
        let lookup = generate_bytes::<NONCE_BYTES>(&mut OsSecureRandom, RngOutputKind::Generic)
            .map_err(|_| RuntimeError::new(RuntimeErrorReason::LaunchStoreFailed))?;
        let lookup = Zeroizing::new(bytes_to_base64url(lookup.as_bytes()));
        store.store_authorization_request_launch(AuthorizationRequestLaunchStoreRecord {
            session_key: host.session_key,
            request_object_key: lookup.as_str(),
            request_object: HostedRequestObject::signed(jwt),
            evidence_context: None,
            session: SessionRecord {
                binding,
                state: None,
                dcql_query: request.dcql_query.clone(),
                response_mode: mode,
                mdoc_session_transcript: None,
                post_response_redirect_uri: None,
                follow_back_requirement: None,
            },
        })?;
        Ok(launch)
    }

    /// Accept the canonical generated DecodeDcApiAuthorizationResponseRequest
    /// envelope only for the active session. Success means the verified result
    /// was committed. A host must still authorize any subsequent result read.
    pub fn complete_digital_credential(
        &self,
        host: &DigitalCredentialSession<'_>,
        store: &dyn VerifierSessionStore,
        bytes: &[u8],
    ) -> Result<(), RuntimeError> {
        if bytes.len() > MAX_ENVELOPE_BYTES {
            return Err(RuntimeError::new(RuntimeErrorReason::BodyTooLarge));
        }
        let origin = host.checked_origin()?;
        let session = store.load_session(host.session_key)?;
        let now = host.clock.now_unix()?;
        if session.binding.dc_api_origin.as_deref() != Some(origin.as_str())
            || session.binding.response_uri.is_some()
            || session.binding.redirect_uri.is_some()
            || session.state.is_some()
            || session.post_response_redirect_uri.is_some()
            || session.follow_back_requirement.is_some()
            || session
                .dcql_query
                .credentials
                .iter()
                .any(|q| !q.require_cryptographic_holder_binding)
            || now < session.binding.request_time_unix
            || now >= session.binding.expiry_unix
        {
            return Err(invalid());
        }
        let envelope = decode_dc_api_envelope(bytes)
            .map_err(|_| RuntimeError::new(RuntimeErrorReason::InvalidProto))?;
        // The shared completion code compares the reserved snapshot, binds
        // decryption to this lookup key, and commits or releases that lease.
        let context = DirectPostValidationContext::new(&session, now)
            .with_session_store(store, host.session_key);
        match (session.response_mode, envelope.response.as_ref()) {
            (ResponseMode::DcApi, Some(Response::Plaintext(input))) => {
                let response =
                    proto_to_dc_api_authorization_response(input).map_err(|_| invalid())?;
                let reservation = context.reserve_session()?;
                context.complete_reserved_response(reservation, bytes, |reserved| {
                    validate_authorization_response_for_session(
                        self,
                        &response.data,
                        reserved,
                        host.clock.now_unix()?,
                    )
                })?;
            }
            (ResponseMode::DcApiJwt, Some(Response::Encrypted(input))) => {
                let jwt = input.response.as_ref();
                validate_compact_jwe(jwt)?;
                let decryptor = self.response_jwt_decryptor().ok_or_else(|| {
                    RuntimeError::new(RuntimeErrorReason::MissingResponseJwtDecryptor)
                })?;
                let (reservation, key) = context.reserve_encrypted_session()?;
                context.complete_reserved_response(reservation, bytes, |reserved| {
                    let response = decryptor.decrypt_authorization_response_jwt(jwt, key)?;
                    validate_authorization_response_for_session(
                        self,
                        &response,
                        reserved,
                        host.clock.now_unix()?,
                    )
                })?;
            }
            _ => return Err(invalid()),
        }
        Ok(())
    }
}
