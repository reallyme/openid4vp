// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

/// Wallet-side Request Object verifier.
///
/// Implementations verify compact JWT syntax, JWS/JWE policy, signature,
/// `kid` to verifier key binding, and claim decoding using injected trust
/// material. Network fetching belongs outside this trait.
pub trait RequestObjectSignatureVerifier: Send + Sync {
    /// Authenticate a rejection destination independently of disclosure validation.
    /// Adapters without a dedicated error-only verifier must abort silently.
    fn authenticate_rejection(
        &self,
        _jwt: &str,
        _binding: RejectionBinding<'_>,
        _now_unix: u64,
    ) -> Option<RequestRejection> {
        None
    }

    /// Verify a compact Request Object JWT and return claims and evidence atomically.
    ///
    /// The result must describe the exact JWT supplied to this call. This is a
    /// required method so adapters cannot accidentally verify one value and
    /// resolve signer evidence through an uncorrelated second lookup.
    fn verify_request_object(
        &self,
        jwt: &str,
        invocation: &WalletInvocationContext,
        now_unix: u64,
    ) -> Result<VerifiedRequestObject, WalletError>;
}

/// Transport information supplied independently of the signed request.
pub enum RejectionBinding<'a> {
    /// Direct post with the exact client identifier supplied on launch.
    Direct(&'a str),
    /// Origin supplied by the browser, with a protected client ID for multi-signature JWS.
    Browser(&'a WalletInvocationContext, Option<&'a ClientIdentifier>),
}

/// A non-disclosing protocol error. This is never a presentation receipt.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum RequestErrorCode {
    /// Missing challenge or incompatible response parameters.
    InvalidRequest,
    /// Transaction semantics are not supported by the wallet.
    InvalidTransactionData,
    /// The wallet cannot satisfy a verified query.
    AccessDenied,
}

/// A verified route for a rejection, with no authority to send a credential.
pub struct RequestRejection {
    pub(crate) code: RequestErrorCode,
    pub(crate) direct_endpoint: Option<Zeroizing<String>>,
    pub(crate) state: Option<Zeroizing<String>>,
}

impl RequestRejection {
    /// Protocol error derived from authenticated request parameters.
    pub const fn code(&self) -> RequestErrorCode {
        self.code
    }

    /// Only a direct-post error has a signed destination and optional state.
    pub fn direct_target(&self) -> Option<(&str, Option<&str>)> {
        Some((
            self.direct_endpoint.as_ref()?.as_str(),
            self.state.as_ref().map(|s| s.as_str()),
        ))
    }
}
