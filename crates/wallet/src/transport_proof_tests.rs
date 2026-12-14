// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_openid4vp_types::ClientIdentifierPrefix;

use super::validate_inline_transport_policy;
use crate::{WalletError, WalletErrorReason};

#[kani::proof]
fn inline_transport_requires_explicit_permission_and_unsigned_profile() {
    use ClientIdentifierPrefix::{
        DecentralizedIdentifier, OpenIdFederation, Origin, RedirectUri, VerifierAttestation,
        X509Hash, X509SanDns,
    };

    // Model every parsed identifier class, as well as an absent or malformed ID.
    let malformed = Err(WalletError::new(
        WalletErrorReason::InvalidClientIdentifierPrefix,
    ));
    let cases = [
        (Ok(None), true),
        (Ok(Some(ClientIdentifierPrefix::None)), true),
        (Ok(Some(RedirectUri)), true),
        (Ok(Some(Origin)), false),
        (Ok(Some(OpenIdFederation)), false),
        (Ok(Some(DecentralizedIdentifier)), false),
        (Ok(Some(VerifierAttestation)), false),
        (Ok(Some(X509SanDns)), false),
        (Ok(Some(X509Hash)), false),
        (malformed, false),
    ];
    let index: usize = kani::any();
    kani::assume(index < cases.len());
    let (identifier, profile_allows_inline) = cases[index];
    let require_signed_request_object: bool = kani::any();
    let has_wallet_nonce: bool = kani::any();
    let has_metadata_reference: bool = kani::any();
    let invalid_transport = WalletErrorReason::InvalidAuthorizationRequestTransport;
    let expected_error = match (
        has_wallet_nonce,
        require_signed_request_object,
        identifier,
        profile_allows_inline && !has_metadata_reference,
    ) {
        (true, _, _, _) => Some(WalletErrorReason::UnexpectedWalletNonce),
        (false, true, _, _) | (false, false, Ok(_), false) => Some(invalid_transport),
        (false, false, Err(error), _) => Some(error.reason()),
        (false, false, Ok(_), true) => None,
    };

    let result = validate_inline_transport_policy(
        require_signed_request_object,
        has_wallet_nonce,
        || identifier,
        has_metadata_reference,
    );
    assert_eq!(result.err().map(WalletError::reason), expected_error);

    kani::cover!(identifier == Ok(Some(RedirectUri)) && result.is_ok());
    kani::cover!(
        identifier == Ok(Some(RedirectUri))
            && require_signed_request_object
            && !has_wallet_nonce
            && !has_metadata_reference
            && result.is_err()
    );
    kani::cover!(
        identifier == Ok(Some(VerifierAttestation))
            && !require_signed_request_object
            && !has_wallet_nonce
            && !has_metadata_reference
            && result.is_err()
    );
    kani::cover!(
        identifier == Ok(None)
            && !require_signed_request_object
            && !has_wallet_nonce
            && has_metadata_reference
            && result.is_err()
    );
    kani::cover!(
        identifier == Ok(Some(Origin))
            && !require_signed_request_object
            && !has_wallet_nonce
            && !has_metadata_reference
            && result.is_err()
    );
    kani::cover!(
        identifier == Ok(Some(RedirectUri))
            && has_wallet_nonce
            && !require_signed_request_object
            && !has_metadata_reference
            && result.is_err()
    );
}
