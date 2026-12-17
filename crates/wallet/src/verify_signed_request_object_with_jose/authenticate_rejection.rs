// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_openid4vp_types::{
    validate_oauth_binding_value, ClientIdentifier, ClientIdentifierPrefix, ResponseMode,
    ResponseType, ValidatedHttpsEndpoint,
};
use serde::Deserialize;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use super::{
    parse_request_object_header, unverified_request_hint, validate_compact_jws_envelope,
    validate_invocation_hint, JoseRequestObjectVerificationResolver,
    JoseSignedRequestObjectVerifier,
};
use crate::{RejectionBinding, RequestErrorCode, RequestRejection, WalletInvocationContext};

// Missing nonce must remain a decoding failure in the authorization path. A
// separate rejection-only projection cannot be converted to a signing receipt.
#[derive(Deserialize)]
struct ErrorClaims {
    client_id: Option<ClientIdentifier>,
    response_type: ResponseType,
    response_mode: ResponseMode,
    response_uri: Option<String>,
    redirect_uri: Option<String>,
    expected_origins: Option<Vec<String>>,
    wallet_nonce: Option<String>,
    nonce: Option<String>,
    state: Option<String>,
    transaction_data: Option<Vec<String>>,
}

impl Drop for ErrorClaims {
    fn drop(&mut self) {
        self.client_id.zeroize();
        self.response_uri.zeroize();
        self.redirect_uri.zeroize();
        self.expected_origins.zeroize();
        self.wallet_nonce.zeroize();
        self.nonce.zeroize();
        self.state.zeroize();
        self.transaction_data.zeroize();
    }
}

impl ZeroizeOnDrop for ErrorClaims {}

impl<R: JoseRequestObjectVerificationResolver> JoseSignedRequestObjectVerifier<R> {
    pub(super) fn verify_error_route(
        &self,
        jwt: &str,
        binding: RejectionBinding<'_>,
        now: u64,
    ) -> Option<RequestRejection> {
        validate_compact_jws_envelope(jwt).ok()?;
        let header = parse_request_object_header(jwt).ok()?;
        let chain = header.x509_chain.as_ref()?;
        if header.has_jwk {
            return None;
        }
        let (invocation, protected) = match binding {
            RejectionBinding::Direct(_) => (&WalletInvocationContext::ProtocolTransport, None),
            RejectionBinding::Browser(context, id) => (context, id),
        };
        let hint = unverified_request_hint(jwt)?;
        validate_invocation_hint(hint.response_mode, invocation).ok()?;
        let client = protected.or(hint.client_id.as_ref())?;
        if client.prefix() != ClientIdentifierPrefix::X509Hash {
            return None;
        }
        let verification = self
            .resolver
            .resolve_request_object_verification(jwt, Some(client), Some(chain), now)
            .ok()?;
        let policy = reallyme_jose::jwt::JwtClaimsValidationPolicy::new(
            self.temporal_policy,
            self.expected_audience.as_str(),
            None,
            None,
        );
        let claims: ErrorClaims =
            reallyme_jose::jwt::decode_verify_jwt_with_claims_validation_and_header_validation(
                jwt,
                &verification.jwk,
                verification.public_key.as_slice(),
                now,
                policy,
                &self.header_validation,
            )
            .ok()?;
        if claims.client_id.as_ref() != hint.client_id.as_ref()
            || (protected.is_some() && claims.client_id.is_some())
        {
            return None;
        }
        let evidence = verification
            .into_evidence(Some(chain), Some(client), now)
            .ok()?;
        if !evidence
            .x509_certificate_binding
            .as_ref()?
            .hash_matches(client.identifier())
        {
            return None;
        }
        claims.route(binding, client)
    }
}

impl ErrorClaims {
    fn route(
        mut self,
        binding: RejectionBinding<'_>,
        client: &ClientIdentifier,
    ) -> Option<RequestRejection> {
        // POST request_uri correlation needs additional transport evidence.
        // Restrict this rejection path to GET and browser-bound invocations.
        if self.wallet_nonce.is_some() || self.response_type != ResponseType::VpToken {
            return None;
        }
        let (direct_endpoint, state) = match binding {
            RejectionBinding::Direct(expected) => {
                if self.response_mode != ResponseMode::DirectPostJwt
                    || Zeroizing::new(client.to_wire_value()).as_str() != expected
                    || self
                        .state
                        .as_deref()
                        .is_some_and(|s| validate_oauth_binding_value(s).is_err())
                {
                    return None;
                }
                let endpoint = Zeroizing::new(self.response_uri.take()?);
                ValidatedHttpsEndpoint::parse(&endpoint).ok()?;
                (Some(endpoint), self.state.take().map(Zeroizing::new))
            }
            RejectionBinding::Browser(context, _) => {
                let origin = context.expected_origin()?;
                if self.response_mode != ResponseMode::DcApiJwt
                    || self.response_uri.is_some()
                    || self.redirect_uri.is_some()
                    || !self
                        .expected_origins
                        .as_ref()?
                        .iter()
                        .any(|item| item == origin)
                {
                    return None;
                }
                (None, None)
            }
        };
        let code = if self.nonce.is_none() || self.redirect_uri.is_some() {
            RequestErrorCode::InvalidRequest
        } else if self
            .transaction_data
            .as_ref()
            .is_some_and(|v| !v.is_empty())
        {
            RequestErrorCode::InvalidTransactionData
        } else {
            return None;
        };
        Some(RequestRejection {
            code,
            direct_endpoint,
            state,
        })
    }
}

#[cfg(test)]
#[path = "authenticate_rejection_tests.rs"]
mod tests;
