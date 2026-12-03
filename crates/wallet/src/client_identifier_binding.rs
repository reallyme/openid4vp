// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use core::fmt;

use reallyme_openid4vp_types::{ClientIdentifier, ClientIdentifierPrefix};
use sha2::{Digest, Sha256};
#[cfg(feature = "jose")]
use subtle::ConstantTimeEq;
#[cfg(feature = "jose")]
use zeroize::Zeroizing;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::{WalletError, WalletErrorReason};

/// Atomic trust-adapter receipt binding a DID or federation subject to the
/// exact Request Object verification key.
///
/// The host resolver is responsible for DID verification-method authorization
/// or federation trust-chain evaluation. The wallet rechecks both the subject
/// and key after signature verification, so an unverified `client_id` can be
/// used only as a lookup hint and cannot select trust for another subject.
#[derive(Clone, PartialEq, Eq)]
pub struct VerifiedClientIdentifierBinding {
    subject: ClientIdentifier,
    verification_key_sha256: [u8; 32],
}

impl VerifiedClientIdentifierBinding {
    /// Construct a receipt from a completed DID or federation trust decision.
    pub fn new(subject: ClientIdentifier, verification_key: &[u8]) -> Result<Self, WalletError> {
        if verification_key.is_empty()
            || !matches!(
                subject.prefix(),
                ClientIdentifierPrefix::DecentralizedIdentifier
                    | ClientIdentifierPrefix::OpenIdFederation
            )
        {
            return Err(WalletError::new(
                WalletErrorReason::InvalidClientIdentifierTrustBinding,
            ));
        }
        Ok(Self {
            subject,
            verification_key_sha256: Sha256::digest(verification_key).into(),
        })
    }

    pub(crate) const fn subject(&self) -> &ClientIdentifier {
        &self.subject
    }

    #[cfg(feature = "jose")]
    pub(crate) fn validate_verified_request(
        &self,
        verified_subject: Option<&ClientIdentifier>,
        verification_key: &[u8],
    ) -> Result<(), WalletError> {
        let verification_key_sha256 =
            Zeroizing::new(<[u8; 32]>::from(Sha256::digest(verification_key)));
        validate_subject_and_key_digest(
            verified_subject == Some(self.subject()),
            &self.verification_key_sha256,
            &verification_key_sha256,
        )
    }
}

#[cfg(feature = "jose")]
fn validate_subject_and_key_digest(
    subject_matches: bool,
    trusted_key_sha256: &[u8; 32],
    verification_key_sha256: &[u8; 32],
) -> Result<(), WalletError> {
    // A signature authenticates the claims under the supplied key. Accept the
    // resolver's trust receipt only for that same subject and key.
    if subject_matches && bool::from(trusted_key_sha256.ct_eq(verification_key_sha256)) {
        Ok(())
    } else {
        Err(WalletError::new(
            WalletErrorReason::InvalidClientIdentifierTrustBinding,
        ))
    }
}

impl fmt::Debug for VerifiedClientIdentifierBinding {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("VerifiedClientIdentifierBinding(<redacted>)")
    }
}

impl Zeroize for VerifiedClientIdentifierBinding {
    fn zeroize(&mut self) {
        self.subject.zeroize();
        self.verification_key_sha256.zeroize();
    }
}

impl Drop for VerifiedClientIdentifierBinding {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for VerifiedClientIdentifierBinding {}

/// DID signer authenticated for one verified OpenID4VP Request Object.
///
/// Wallet policy can bind its disclosure entitlement to this identity and
/// key. Wallet policy grants relying-party authorization separately.
#[derive(Clone, PartialEq, Eq)]
pub struct VerifiedDidRequestSigner(VerifiedClientIdentifierBinding);

impl VerifiedDidRequestSigner {
    pub(crate) fn from_verified_binding(
        binding: Option<&VerifiedClientIdentifierBinding>,
        client_id: Option<&ClientIdentifier>,
    ) -> Option<Self> {
        let binding = binding?;
        let subject = binding.subject();
        if client_id == Some(subject)
            && subject.prefix() == ClientIdentifierPrefix::DecentralizedIdentifier
        {
            Some(Self(binding.clone()))
        } else {
            None
        }
    }

    /// The authenticated DID client identifier from the signed request.
    #[must_use]
    pub const fn client_id(&self) -> &ClientIdentifier {
        self.0.subject()
    }

    /// SHA-256 digest of the exact key bytes used to verify the signature.
    ///
    /// Compare with a digest computed from the same key encoding supplied to
    /// the signature verifier.
    #[must_use]
    pub const fn verification_key_sha256(&self) -> &[u8; 32] {
        &self.0.verification_key_sha256
    }
}

impl fmt::Debug for VerifiedDidRequestSigner {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("VerifiedDidRequestSigner(<redacted>)")
    }
}

impl Zeroize for VerifiedDidRequestSigner {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

// The inner binding owns and zeroizes the DID and key digest on drop.
impl ZeroizeOnDrop for VerifiedDidRequestSigner {}

#[cfg(all(kani, feature = "jose"))]
#[path = "client_identifier_binding_proof_tests.rs"]
mod proofs;
