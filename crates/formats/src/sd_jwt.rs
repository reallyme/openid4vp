// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! RFC 9901 SD-JWT VC verification for OpenID4VP presentations.

use core::{fmt, num::NonZeroU64};

use reallyme_openid4vp_dcql::{
    credential_satisfies_query, CredentialCandidate, CredentialFormat, CredentialQuery,
    EvaluationCredential,
};
use reallyme_sd_jwt::{
    parse_sd_jwt_issuer_x5c, verify_sd_jwt, KeyBindingVerificationOptions,
    SdJwtVerificationOptions, VerifiedSdJwt, MAX_SD_JWT_COMPACT_BYTES,
};
use serde_json::Map as JsonMap;
use serde_json::Value as JsonValue;
use sha2::{Digest, Sha256};
use thiserror::Error;
use zeroize::Zeroizing;

use crate::sd_jwt_error::map_sd_jwt_envelope_error;

const DEFAULT_MAX_FUTURE_IAT_SKEW_SECONDS: u64 = 60;
const DEFAULT_MAX_KB_JWT_AGE_SECONDS: u64 = 300;
const MAX_BINDING_VALUE_BYTES: usize = 8 * 1024;
const SD_JWT_VC_ISSUER_TYP_VALUES: &[&str] = &["dc+sd-jwt"];

#[path = "sd_jwt_binding.rs"]
mod binding;
pub use binding::{AuthenticatedSdJwtIssuer, VerifiedSdJwtHolderBinding};

#[path = "sd_jwt_disclosure_paths.rs"]
mod disclosure_paths;
pub use disclosure_paths::{SdJwtClaimOrigin, VerifiedSdJwtDisclosurePaths};

#[path = "sd_jwt_issuer_validation.rs"]
mod issuer_validation;
use issuer_validation::{validate_issuer_identity, validate_issuer_temporal_claims};

#[path = "sd_jwt_status_evidence.rs"]
mod status_evidence;
pub use status_evidence::{AuthenticatedSdJwtStatusPublication, SdJwtStatusVerification};

#[path = "sd_jwt_trust.rs"]
mod trust;
pub use trust::{SdJwtIssuerIdentity, SdJwtIssuerKeySource, SdJwtVerificationKeyMaterial};

#[cfg(any(feature = "native", feature = "wasm"))]
#[path = "sd_jwt_status_list.rs"]
mod status_list;
#[cfg(any(feature = "native", feature = "wasm"))]
pub use status_list::{SdJwtStatusListVerification, TokenStatusListFreshnessPolicy};

/// Deployment-owned trust and credential-status boundary.
pub trait SdJwtTrustProvider: Send + Sync {
    /// Resolve trusted issuer and holder public keys for a bounded compact value.
    ///
    /// Implementations may inspect unverified JWT headers only to locate
    /// candidate keys. They must apply allowlisted algorithms, bounded network
    /// I/O, authenticated issuer metadata, the query's trusted-authority
    /// constraints, and cache policy before returning.
    /// `now_unix` is the verifier runtime's already-selected evaluation time;
    /// implementations must use it for certificate validity instead of reading
    /// a second ambient clock.
    /// The identity envelope independently verifies that the returned holder
    /// key equals the issuer-signed `cnf.jwk`.
    /// When returning [`SdJwtIssuerKeySource::AuthenticatedX509Header`], the
    /// provider must validate the exact leaf-first `x5c` path from `compact`,
    /// exclude the trust anchor from that header path, reject a self-signed
    /// leaf, and return the authenticated leaf public key. For every source,
    /// the returned issuer identity must be the canonical identifier that the
    /// same trust decision authorizes for the returned key.
    fn resolve_verification_keys(
        &self,
        compact: &str,
        credential_query: &CredentialQuery,
        now_unix: u64,
    ) -> Result<SdJwtVerificationKeyMaterial, SdJwtFormatError>;

    /// Enforce credential status after issuer signature and disclosures verify.
    ///
    /// A credential without a status claim may be accepted unless deployment
    /// policy requires one. A present status claim must never be ignored.
    fn verify_credential_status(
        &self,
        issuer_payload: &JsonValue,
        resolved_payload: &JsonValue,
    ) -> Result<(), SdJwtFormatError>;

    /// Check credential status and return its authenticated exclusive deadline.
    ///
    /// Return a deadline only when the issuer-signed reference selects an
    /// authenticated status entry that is valid at `now_unix`. The deadline
    /// must account for expiry, caching, and local freshness policy. Providers
    /// that only check status still allow presentation verification.
    fn verify_credential_status_with_freshness(
        &self,
        issuer_payload: &JsonValue,
        resolved_payload: &JsonValue,
        _now_unix: u64,
    ) -> Result<Option<NonZeroU64>, SdJwtFormatError> {
        self.verify_credential_status(issuer_payload, resolved_payload)?;
        Ok(None)
    }

    /// Return an authenticated publication receipt when the check can retain one.
    /// A receipt must come from the issuer-authorized list and this evaluation's
    /// credential reference and time. Earlier providers retain their existing
    /// behavior and can supply freshness without a publication digest.
    fn verify_credential_status_with_evidence(
        &self,
        issuer_payload: &JsonValue,
        resolved_payload: &JsonValue,
        now_unix: u64,
    ) -> Result<SdJwtStatusVerification, SdJwtFormatError> {
        self.verify_credential_status_with_freshness(issuer_payload, resolved_payload, now_unix)
            .map(|deadline| {
                deadline.map_or(
                    SdJwtStatusVerification::NoReceipt,
                    SdJwtStatusVerification::FreshnessOnly,
                )
            })
    }
}

/// OpenID4VP inputs bound into RFC 9901 key-binding verification.
#[derive(Clone, Copy, PartialEq)]
pub struct SdJwtPresentationVerificationInput<'a> {
    /// Compact SD-JWT VC presentation, including the required KB-JWT.
    pub compact: &'a str,
    /// Full OpenID4VP client identifier expected in the KB-JWT audience.
    pub expected_audience: &'a str,
    /// Authorization-request nonce expected in the KB-JWT.
    pub expected_nonce: &'a str,
    /// Current Unix time supplied by the verifier runtime.
    pub now_unix: u64,
    /// Exact DCQL query associated with this `vp_token` entry.
    pub credential_query: &'a CredentialQuery,
}

impl fmt::Debug for SdJwtPresentationVerificationInput<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SdJwtPresentationVerificationInput")
            .field("compact_byte_len", &self.compact.len())
            .field("audience_byte_len", &self.expected_audience.len())
            .field("nonce_byte_len", &self.expected_nonce.len())
            .field("now_unix", &self.now_unix)
            .field("credential_format", &self.credential_query.format)
            .field("values", &"<redacted>")
            .finish()
    }
}

/// SD-JWT VC presentation verification error.
#[derive(Clone, Copy, Eq, Error)]
#[error("OpenID4VP SD-JWT format error: {reason:?}")]
pub struct SdJwtFormatError {
    reason: SdJwtFormatErrorReason,
    rejected_holder_expiry_unix: Option<u64>,
}

impl fmt::Debug for SdJwtFormatError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SdJwtFormatError")
            .field("reason", &self.reason)
            .finish_non_exhaustive()
    }
}

impl PartialEq for SdJwtFormatError {
    fn eq(&self, other: &Self) -> bool {
        self.reason == other.reason
    }
}

impl SdJwtFormatError {
    /// Build an error from a stable, non-sensitive reason.
    pub const fn new(reason: SdJwtFormatErrorReason) -> Self {
        Self {
            reason,
            rejected_holder_expiry_unix: None,
        }
    }

    /// Stable reason suitable for deterministic API and FFI mapping.
    pub const fn reason(self) -> SdJwtFormatErrorReason {
        self.reason
    }

    /// Whether the rejected presentation was authenticated and bound to
    /// the expected audience and nonce within the retained session lifetime.
    pub const fn is_presentation_rejection(self, now_unix: u64, session_expiry_unix: u64) -> bool {
        match self.rejected_holder_expiry_unix {
            Some(0) => now_unix < session_expiry_unix,
            Some(expiry) => expiry > now_unix && expiry <= session_expiry_unix,
            None => false,
        }
    }
}

/// Stable SD-JWT VC error taxonomy.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SdJwtFormatErrorReason {
    /// Compact serialization or disclosure processing is invalid.
    InvalidPresentation,
    /// Trusted public-key material could not be resolved.
    KeyResolutionFailed,
    /// Issuer signature or issuer-bound confirmation key is invalid.
    InvalidCredentialSignature,
    /// The signed issuer identifier does not match the identity authenticated
    /// by the issuer-key trust decision.
    IssuerIdentityMismatch,
    /// KB-JWT signature, binding, hash, or temporal claims are invalid.
    InvalidHolderBinding,
    /// Required holder-binding claims are missing or malformed.
    MissingHolderBindingClaim,
    /// Credential status is revoked.
    CredentialRevoked,
    /// Credential status is malformed, inconsistent, or untrusted.
    InvalidCredentialStatus,
    /// Deployment policy requires status information that is unavailable.
    CredentialStatusUnavailable,
    /// Credential validity claims are malformed or outside their accepted time window.
    InvalidCredentialValidity,
    /// The verified credential does not satisfy the associated DCQL query.
    CredentialQueryMismatch,
}

/// Verify issuer signature, disclosures, key binding, time, and status.
pub fn verify_sd_jwt_presentation(
    input: SdJwtPresentationVerificationInput<'_>,
    trust_provider: &(impl SdJwtTrustProvider + ?Sized),
) -> Result<VerifiedSdJwtHolderBinding, SdJwtFormatError> {
    verify_sd_jwt_presentation_with_issuer_evidence(input, trust_provider)
        .map(|(holder_binding, _)| holder_binding)
}

/// Verify a presentation and return its holder binding and active X.509 issuer evidence.
///
/// Evidence is available only for an authenticated X.509 issuer and a signed
/// credential expiry strictly after the trusted verification time.
pub fn verify_sd_jwt_presentation_with_issuer_evidence(
    input: SdJwtPresentationVerificationInput<'_>,
    trust_provider: &(impl SdJwtTrustProvider + ?Sized),
) -> Result<(VerifiedSdJwtHolderBinding, Option<AuthenticatedSdJwtIssuer>), SdJwtFormatError> {
    let verified = verify_sd_jwt_presentation_envelope(input, trust_provider)?;
    Ok((verified.holder_binding, verified.authenticated_issuer))
}

/// Verify a presentation and retain its authenticated disclosure coordinates.
/// The paths describe the SSI-verified digest matches in the resolved payload.
/// The caller applies the verifier's disclosure release policy separately.
pub fn verify_sd_jwt_presentation_with_disclosure_paths(
    input: SdJwtPresentationVerificationInput<'_>,
    trust_provider: &(impl SdJwtTrustProvider + ?Sized),
) -> Result<
    (
        VerifiedSdJwtHolderBinding,
        Option<AuthenticatedSdJwtIssuer>,
        VerifiedSdJwtDisclosurePaths,
    ),
    SdJwtFormatError,
> {
    let (holder_binding, evidence) =
        verify_sd_jwt_presentation_with_evidence(input, trust_provider)?;
    Ok((holder_binding, evidence.issuer, evidence.disclosure_paths))
}

/// Evidence retained by the OpenID4VP format verifier after a successful check.
pub struct VerifiedSdJwtPresentationEvidence {
    /// Active X.509 issuer receipt when one is available.
    pub issuer: Option<AuthenticatedSdJwtIssuer>,
    /// Exact processed paths of authenticated selective disclosures.
    pub disclosure_paths: VerifiedSdJwtDisclosurePaths,
    /// Exact signed status publication used, when the provider retained it.
    pub status_publication: Option<AuthenticatedSdJwtStatusPublication>,
}

/// Verify a presentation and retain its authenticated disclosure and status evidence.
pub fn verify_sd_jwt_presentation_with_evidence(
    input: SdJwtPresentationVerificationInput<'_>,
    trust_provider: &(impl SdJwtTrustProvider + ?Sized),
) -> Result<
    (
        VerifiedSdJwtHolderBinding,
        VerifiedSdJwtPresentationEvidence,
    ),
    SdJwtFormatError,
> {
    let verified = verify_sd_jwt_presentation_envelope(input, trust_provider)?;
    let evidence = VerifiedSdJwtPresentationEvidence {
        issuer: verified.authenticated_issuer,
        disclosure_paths: VerifiedSdJwtDisclosurePaths::from_verified(&verified.envelope)?,
        status_publication: verified.status_publication,
    };
    Ok((verified.holder_binding, evidence))
}

struct VerifiedSdJwtPresentationEnvelope {
    holder_binding: VerifiedSdJwtHolderBinding,
    authenticated_issuer: Option<AuthenticatedSdJwtIssuer>,
    status_publication: Option<AuthenticatedSdJwtStatusPublication>,
    envelope: VerifiedSdJwt,
}

fn verify_sd_jwt_presentation_envelope(
    input: SdJwtPresentationVerificationInput<'_>,
    trust_provider: &(impl SdJwtTrustProvider + ?Sized),
) -> Result<VerifiedSdJwtPresentationEnvelope, SdJwtFormatError> {
    validate_input(input)?;
    let keys = trust_provider
        .resolve_verification_keys(input.compact, input.credential_query, input.now_unix)
        .map_err(|error| SdJwtFormatError::new(error.reason()))?;
    let certificates = match keys.issuer_key_source {
        SdJwtIssuerKeySource::Resolved => None,
        SdJwtIssuerKeySource::AuthenticatedX509Header => Some(Zeroizing::new(
            parse_sd_jwt_issuer_x5c(input.compact).map_err(|_| {
                SdJwtFormatError::new(SdJwtFormatErrorReason::InvalidCredentialSignature)
            })?,
        )),
    };
    let verification_options = sd_jwt_verification_options(input, &keys, certificates.is_some());
    let verified = verify_sd_jwt(
        input.compact,
        &keys.issuer_jwk,
        keys.issuer_public_key.as_slice(),
        &verification_options,
    )
    .map_err(map_sd_jwt_envelope_error)?;

    validate_issuer_identity(verified_issuer_payload(&verified), &keys.issuer_identity)?;
    let issuer_expiry =
        validate_issuer_temporal_claims(verified_issuer_payload(&verified), input.now_unix)?;
    let issuer_payload = verified_issuer_payload(&verified);
    let resolved_payload = verified_resolved_payload(&verified);
    let holder_binding = binding::holder_binding_from_verified(&verified, keys.issuer_key_source)?;
    // Retain discard authority only after cryptographic holder verification.
    // A present but invalid expiry must never be treated as an omitted expiry.
    let expiry = holder_binding.expiration_unix;
    let no_signed_expiry = verified
        .key_binding_payload()
        .is_some_and(|payload| payload.get("exp").is_none());
    let rejected_holder_expiry_unix = (holder_binding.transaction_data_hashes.is_empty()
        && holder_binding.transaction_data_hashes_alg.is_none()
        && (expiry != 0 || no_signed_expiry))
        .then_some(expiry);
    let status = trust_provider
        .verify_credential_status_with_evidence(issuer_payload, resolved_payload, input.now_unix)
        .map_err(|error| SdJwtFormatError {
            reason: error.reason(),
            rejected_holder_expiry_unix: rejected_holder_expiry_unix
                .filter(|_| error.reason() == SdJwtFormatErrorReason::CredentialRevoked),
        })?;
    let (status_fresh_until_unix, status_publication) = match status {
        SdJwtStatusVerification::NoReceipt => (None, None),
        SdJwtStatusVerification::FreshnessOnly(deadline) => {
            let signed_status = issuer_payload.get("status");
            if signed_status.is_none() || signed_status != resolved_payload.get("status") {
                return Err(status_evidence::invalid_status());
            }
            if deadline.get() <= input.now_unix {
                return Err(status_evidence::status_unavailable());
            }
            (Some(deadline.get()), None)
        }
        SdJwtStatusVerification::AuthenticatedPublication(publication) => {
            publication.validate_for(issuer_payload, resolved_payload, input.now_unix)?;
            (Some(publication.fresh_until_unix()), Some(publication))
        }
    };
    if !credential_matches_query(&verified, input.credential_query)? {
        return Err(SdJwtFormatError {
            reason: SdJwtFormatErrorReason::CredentialQueryMismatch,
            rejected_holder_expiry_unix,
        });
    }
    // Clock skew can allow presentation validation just after expiry. Such a
    // credential cannot provide an active receipt to a downstream service.
    let authenticated_issuer = certificates
        .zip(issuer_expiry.filter(|expiry| *expiry > input.now_unix))
        .map(|(mut chain, expires_at_unix)| {
            AuthenticatedSdJwtIssuer::new(
                core::mem::take(&mut *chain),
                Sha256::digest(verified.issuer_signed_jwt().as_bytes()).into(),
                input.now_unix,
                expires_at_unix,
                status_fresh_until_unix,
            )
        });
    Ok(VerifiedSdJwtPresentationEnvelope {
        holder_binding,
        authenticated_issuer,
        status_publication,
        envelope: verified,
    })
}

fn sd_jwt_verification_options<'a>(
    input: SdJwtPresentationVerificationInput<'a>,
    keys: &'a SdJwtVerificationKeyMaterial,
    allow_authenticated_x509_header: bool,
) -> SdJwtVerificationOptions<'a> {
    let mut options = SdJwtVerificationOptions::new(input.now_unix);
    options.issuer_allow_missing_typ = false;
    // The generic verifier remains bound to the caller-supplied key.
    // Embedded material is accepted only after the provider proves that it
    // authenticated this exact x5c path and leaf key.
    options.issuer_allow_embedded_key_header = allow_authenticated_x509_header;
    options.issuer_accepted_typ_values = SD_JWT_VC_ISSUER_TYP_VALUES;
    options.require_key_binding = true;
    options.key_binding = Some(KeyBindingVerificationOptions {
        holder_jwk: &keys.holder_jwk,
        holder_public_key: keys.holder_public_key.as_slice(),
        expected_audience: input.expected_audience,
        expected_nonce: input.expected_nonce,
        now_unix: input.now_unix,
        max_future_iat_skew_seconds: DEFAULT_MAX_FUTURE_IAT_SKEW_SECONDS,
        max_iat_age_seconds: DEFAULT_MAX_KB_JWT_AGE_SECONDS,
    });
    options
}

fn validate_input(input: SdJwtPresentationVerificationInput<'_>) -> Result<(), SdJwtFormatError> {
    if input.compact.is_empty()
        || input.compact.len() > MAX_SD_JWT_COMPACT_BYTES
        || input.expected_audience.is_empty()
        || input.expected_audience.len() > MAX_BINDING_VALUE_BYTES
        || input.expected_nonce.is_empty()
        || input.expected_nonce.len() > MAX_BINDING_VALUE_BYTES
        || input.now_unix == 0
        || input.credential_query.format.as_str() != CredentialFormat::DC_SD_JWT
    {
        return Err(SdJwtFormatError::new(
            SdJwtFormatErrorReason::InvalidPresentation,
        ));
    }
    Ok(())
}

fn credential_matches_query(
    verified: &VerifiedSdJwt,
    credential_query: &CredentialQuery,
) -> Result<bool, SdJwtFormatError> {
    let has_issuer_confirmation_key = verified_issuer_payload(verified)
        .get("cnf")
        .and_then(JsonValue::as_object)
        .and_then(|confirmation| confirmation.get("jwk"))
        .is_some();
    if credential_query.require_cryptographic_holder_binding && !has_issuer_confirmation_key {
        return Err(SdJwtFormatError::new(
            SdJwtFormatErrorReason::CredentialQueryMismatch,
        ));
    }
    let mut meta = JsonMap::new();
    if let Some(vct) = verified_resolved_payload(verified)
        .get("vct")
        .and_then(JsonValue::as_str)
    {
        meta.insert("vct".to_owned(), JsonValue::String(vct.to_owned()));
    }
    let candidate = CredentialCandidate {
        id: EvaluationCredential::new("verified-presentation".to_owned())
            .map_err(|_| SdJwtFormatError::new(SdJwtFormatErrorReason::CredentialQueryMismatch))?,
        format: CredentialFormat::new(CredentialFormat::DC_SD_JWT.to_owned())
            .map_err(|_| SdJwtFormatError::new(SdJwtFormatErrorReason::CredentialQueryMismatch))?,
        meta,
        claims: verified_resolved_payload(verified).clone(),
        // A KB-JWT proves control of its signing key, but only issuer-signed
        // cnf.jwk binds that key to this credential.
        cryptographic_holder_binding: has_issuer_confirmation_key,
    };
    credential_satisfies_query(credential_query, &candidate)
        .map_err(|_| SdJwtFormatError::new(SdJwtFormatErrorReason::CredentialQueryMismatch))
}

fn verified_issuer_payload(verified: &VerifiedSdJwt) -> &JsonValue {
    verified.issuer_payload()
}

fn verified_resolved_payload(verified: &VerifiedSdJwt) -> &JsonValue {
    verified.resolved_payload()
}

#[cfg(test)]
#[path = "sd_jwt_tests.rs"]
mod tests;
