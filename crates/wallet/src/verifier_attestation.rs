// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use core::fmt;

use reallyme_openid4vp_types::AuthorizationRequestObject;
use secrecy::{ExposeSecret, SecretSlice};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::{WalletError, WalletErrorReason};

/// Wallet-trusted verifier attestation evidence extracted from the Request Object.
///
/// Signature verification, `typ=verifier-attestation+jwt`, `iss` trust,
/// temporal validation, and `cnf.jwk` proof-of-possession binding are owned by
/// the injected Request Object verifier. This value is the protocol-level
/// summary the wallet core needs after that trust decision.
#[derive(Clone)]
pub struct VerifiedVerifierAttestation {
    /// Attestation `sub` claim. This is the unprefixed verifier identifier.
    subject: String,
    /// Optional attestation `redirect_uris` claim.
    redirect_uris: Option<Vec<String>>,
    /// Canonical public key authenticated by the attestation `cnf.jwk` claim.
    confirmation_public_key: SecretSlice<u8>,
    /// Exclusive attestation expiration time.
    expiration_unix: u64,
}

impl PartialEq for VerifiedVerifierAttestation {
    fn eq(&self, other: &Self) -> bool {
        let left_key = self.confirmation_public_key.expose_secret();
        let right_key = other.confirmation_public_key.expose_secret();
        self.subject == other.subject
            && self.redirect_uris == other.redirect_uris
            && self.expiration_unix == other.expiration_unix
            && left_key.len() == right_key.len()
            && bool::from(left_key.ct_eq(right_key))
    }
}

impl Eq for VerifiedVerifierAttestation {}

impl fmt::Debug for VerifiedVerifierAttestation {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("VerifiedVerifierAttestation")
            .field(
                "redirect_uri_count",
                &self.redirect_uris.as_ref().map(Vec::len),
            )
            .field("claims", &"<redacted>")
            .finish()
    }
}

impl Zeroize for VerifiedVerifierAttestation {
    fn zeroize(&mut self) {
        self.subject.zeroize();
        self.redirect_uris.zeroize();
        self.expiration_unix.zeroize();
    }
}

impl Drop for VerifiedVerifierAttestation {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for VerifiedVerifierAttestation {}

impl VerifiedVerifierAttestation {
    /// Build verified attestation evidence after structural validation.
    ///
    /// `subject` is the attestation JWT's `sub` claim, which identifies the
    /// Verifier by its unprefixed client identifier.
    pub fn new(
        subject: String,
        redirect_uris: Option<Vec<String>>,
        mut confirmation_public_key: Vec<u8>,
        expiration_unix: u64,
    ) -> Result<Self, WalletError> {
        if subject.is_empty() || confirmation_public_key.is_empty() || expiration_unix == 0 {
            confirmation_public_key.zeroize();
            return Err(WalletError::new(
                WalletErrorReason::InvalidVerifierAttestation,
            ));
        }
        if let Some(values) = redirect_uris.as_ref() {
            if values.is_empty() || values.iter().any(String::is_empty) {
                return Err(WalletError::new(
                    WalletErrorReason::InvalidVerifierAttestation,
                ));
            }
        }
        Ok(Self {
            subject,
            redirect_uris,
            confirmation_public_key: confirmation_public_key.into(),
            expiration_unix,
        })
    }

    pub(crate) fn validates_signing_key(&self, public_key: &[u8], now_unix: u64) -> bool {
        matches_fresh_confirmation_key(
            self.confirmation_public_key.expose_secret(),
            public_key,
            self.expiration_unix,
            now_unix,
        )
    }
}

fn matches_fresh_confirmation_key(
    confirmation_key: &[u8],
    verification_key: &[u8],
    expiration_unix: u64,
    now_unix: u64,
) -> bool {
    // Proof of possession is only valid within the attestation's lifetime.
    now_unix != 0
        && now_unix < expiration_unix
        && bool::from(confirmation_key.ct_eq(verification_key))
}

/// Validate request claims against previously verified verifier attestation evidence.
pub fn validate_verifier_attestation_binding(
    request: &AuthorizationRequestObject,
    attestation: &VerifiedVerifierAttestation,
    request_signing_public_key: &[u8],
    now_unix: u64,
) -> Result<(), WalletError> {
    if !attestation.validates_signing_key(request_signing_public_key, now_unix) {
        return Err(WalletError::new(
            WalletErrorReason::InvalidVerifierAttestation,
        ));
    }
    validate_verifier_attestation_claim_binding(request, attestation)
}

pub(crate) fn validate_verifier_attestation_claim_binding(
    request: &AuthorizationRequestObject,
    attestation: &VerifiedVerifierAttestation,
) -> Result<(), WalletError> {
    validate_verifier_attestation_claims(
        request
            .client_id
            .as_ref()
            .map(|client_id| client_id.identifier().as_bytes()),
        attestation.subject.as_bytes(),
        request.redirect_uri.as_deref().map(str::as_bytes),
        attestation
            .redirect_uris
            .as_ref()
            .map(|uris| uris.iter().map(|uri| uri.as_bytes())),
    )
}

fn validate_verifier_attestation_claims<'a>(
    client_identifier: Option<&[u8]>,
    attested_subject: &[u8],
    request_redirect: Option<&[u8]>,
    attested_redirects: Option<impl Iterator<Item = &'a [u8]>>,
) -> Result<(), WalletError> {
    let Some(identifier) = client_identifier else {
        return Err(WalletError::new(
            WalletErrorReason::InvalidClientIdentifierPrefix,
        ));
    };
    if identifier != attested_subject {
        return Err(WalletError::new(
            WalletErrorReason::InvalidVerifierAttestation,
        ));
    }
    // OpenID4VP 1.0 Final Section 5.9.3 binds the original redirect_uri
    // string. URL normalization could treat an unlisted URI as authorized.
    if attested_redirects.is_some_and(|mut redirects| {
        !request_redirect.is_some_and(|requested| redirects.any(|allowed| allowed == requested))
    }) {
        return Err(WalletError::new(
            WalletErrorReason::InvalidVerifierAttestation,
        ));
    }
    Ok(())
}

#[cfg(all(kani, feature = "jose"))]
#[path = "verifier_attestation_proof_tests.rs"]
mod proofs;

#[cfg(test)]
#[path = "verifier_attestation_tests.rs"]
mod tests;
