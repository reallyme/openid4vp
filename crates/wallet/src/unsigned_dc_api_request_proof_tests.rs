// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_openid4vp_types::ResponseMode;

use super::{validate_unsigned_dc_api_metadata_reference, validate_unsigned_dc_api_profile};
use crate::{WalletError, WalletErrorReason};

#[kani::proof]
fn unsigned_dc_api_cannot_use_signed_request_parameters() {
    use ResponseMode::{DcApi, DcApiJwt, DirectPost, DirectPostJwt, FormPost, Fragment};

    let modes = [
        (None, false),
        (Some(Fragment), false),
        (Some(FormPost), false),
        (Some(DirectPost), false),
        (Some(DirectPostJwt), false),
        (Some(DcApi), true),
        (Some(DcApiJwt), true),
    ];
    let index: usize = kani::any();
    kani::assume(index < modes.len());
    let (mode, uses_browser_delivery) = modes[index];
    let has_response_uri: bool = kani::any();
    let has_redirect_uri: bool = kani::any();
    let has_wallet_nonce: bool = kani::any();
    let has_metadata_reference: bool = kani::any();

    // Nonce syntax, DCQL, and transaction policy are checked separately by the
    // wallet. Here they are held valid so every transport case is reachable.
    let result = validate_unsigned_dc_api_profile(
        mode,
        has_response_uri,
        has_redirect_uri,
        has_wallet_nonce,
    )
    .and_then(|()| validate_unsigned_dc_api_metadata_reference(has_metadata_reference));
    let expected_error = match (
        uses_browser_delivery,
        (has_response_uri, has_redirect_uri, has_wallet_nonce),
        has_metadata_reference,
    ) {
        (true, (false, false, false), false) => None,
        (true, (false, false, false), true) => Some(WalletErrorReason::InvalidMetadataReference),
        _ => Some(WalletErrorReason::InvalidAuthorizationRequestTransport),
    };
    assert_eq!(result.err().map(WalletError::reason), expected_error);

    kani::cover!(mode == Some(DcApi) && result.is_ok());
    kani::cover!(mode == Some(DcApiJwt) && result.is_ok());
    kani::cover!(
        mode == Some(DirectPostJwt)
            && !has_response_uri
            && !has_redirect_uri
            && !has_wallet_nonce
            && !has_metadata_reference
            && result.is_err()
    );
    kani::cover!(
        uses_browser_delivery
            && has_wallet_nonce
            && !has_response_uri
            && !has_redirect_uri
            && !has_metadata_reference
            && result.is_err()
    );
    kani::cover!(
        uses_browser_delivery
            && has_metadata_reference
            && result.err().map(WalletError::reason)
                == Some(WalletErrorReason::InvalidMetadataReference)
    );
}
