// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_openid4vp_types::ClientIdentifierPrefix;

use super::validate_client_identifier_trust_policy;
use crate::{WalletError, WalletErrorReason};

#[kani::proof]
fn signed_client_identifier_requires_matching_trust() {
    use ClientIdentifierPrefix::{
        DecentralizedIdentifier, OpenIdFederation, Origin, RedirectUri, VerifierAttestation,
        X509Hash, X509SanDns,
    };

    // Each row gives the decisions with and without an exact client ID match.
    // Other prefixes have their own trust checks in the signed request path.
    let missing_id = Err(WalletError::new(
        WalletErrorReason::InvalidClientIdentifierPrefix,
    ));
    let missing_binding = Err(WalletError::new(
        WalletErrorReason::InvalidClientIdentifierTrustBinding,
    ));
    let cases = [
        (None, missing_id, missing_id),
        (Some(ClientIdentifierPrefix::None), Ok(()), Ok(())),
        (Some(RedirectUri), Ok(()), Ok(())),
        (Some(OpenIdFederation), Ok(()), missing_binding),
        (Some(DecentralizedIdentifier), Ok(()), missing_binding),
        (Some(VerifierAttestation), Ok(()), Ok(())),
        (Some(X509SanDns), Ok(()), Ok(())),
        (Some(X509Hash), Ok(()), Ok(())),
        (Some(Origin), Ok(()), Ok(())),
    ];
    let index: usize = kani::any();
    kani::assume(index < cases.len());
    let (prefix, with_match, without_match) = cases[index];
    let has_matching_client_id: bool = kani::any();
    let expected = if has_matching_client_id {
        with_match
    } else {
        without_match
    };

    assert_eq!(
        validate_client_identifier_trust_policy(prefix, has_matching_client_id),
        expected,
    );
    kani::cover!(prefix == Some(DecentralizedIdentifier) && has_matching_client_id);
    kani::cover!(prefix == Some(OpenIdFederation) && !has_matching_client_id);
}
