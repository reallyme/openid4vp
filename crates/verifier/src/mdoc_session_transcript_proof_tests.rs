// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_openid4vp_types::ResponseMode;

use super::{
    select_handover_inputs, validate_transcripts, HandoverInputs, RetainedHandoverFields,
    MDOC_RESPONSE_KEY_THUMBPRINT_BYTES,
};
use crate::{VerifierError, VerifierErrorReason};

#[kani::proof]
#[kani::unwind(34)]
fn mdoc_reconstruction_selects_the_exact_retained_handover_inputs() {
    let modes = [
        ResponseMode::Fragment,
        ResponseMode::FormPost,
        ResponseMode::DirectPost,
        ResponseMode::DirectPostJwt,
        ResponseMode::DcApi,
        ResponseMode::DcApiJwt,
    ];
    let mode_index = usize::from(kani::any::<u8>());
    kani::assume(mode_index < modes.len());
    let mode = modes[mode_index];
    let client_id: u8 = kani::any();
    let nonce = if kani::any() { "nonce-a" } else { "nonce-b" };
    let response_uri = if kani::any() { "uri-a" } else { "uri-b" };
    let origin = if kani::any() { "origin-a" } else { "origin-b" };
    let has_uri: bool = kani::any();
    let has_origin: bool = kani::any();
    let thumbprint: [u8; MDOC_RESPONSE_KEY_THUMBPRINT_BYTES] = kani::any();
    let has_thumbprint: bool = kani::any();
    let actual = select_handover_inputs(RetainedHandoverFields {
        mode,
        client_id: &client_id,
        nonce,
        response_uri: has_uri.then_some(response_uri),
        origin: has_origin.then_some(origin),
        thumbprint: has_thumbprint.then_some(&thumbprint),
    });

    // State the four allowed tuples directly. The other endpoint is
    // independent, so the model allows it to be absent or present.
    let expected = match (mode, has_thumbprint) {
        (ResponseMode::DirectPost, false) if has_uri => Ok(HandoverInputs::Redirect {
            client_id: &client_id,
            nonce,
            response_uri,
            thumbprint: None,
        }),
        (ResponseMode::DirectPostJwt, true) if has_uri => Ok(HandoverInputs::Redirect {
            client_id: &client_id,
            nonce,
            response_uri,
            thumbprint: Some(&thumbprint),
        }),
        (ResponseMode::DcApi, false) if has_origin => Ok(HandoverInputs::DcApi {
            origin,
            nonce,
            thumbprint: None,
        }),
        (ResponseMode::DcApiJwt, true) if has_origin => Ok(HandoverInputs::DcApi {
            origin,
            nonce,
            thumbprint: Some(&thumbprint),
        }),
        _ => Err(VerifierError::new(VerifierErrorReason::InvalidBinding)),
    };
    assert_eq!(actual, expected);

    kani::cover!(mode == ResponseMode::DirectPost && !has_origin && actual.is_ok());
    kani::cover!(mode == ResponseMode::DirectPostJwt && has_origin && actual.is_ok());
    kani::cover!(mode == ResponseMode::DcApi && has_uri && actual.is_ok());
    kani::cover!(mode == ResponseMode::DcApiJwt && !has_uri && actual.is_ok());
    kani::cover!(
        mode == ResponseMode::DirectPostJwt && has_uri && !has_thumbprint && actual.is_err()
    );
    kani::cover!(mode == ResponseMode::DcApi && has_origin && has_thumbprint && actual.is_err());
    kani::cover!(
        mode == ResponseMode::DirectPost
            && !has_uri
            && has_origin
            && !has_thumbprint
            && actual.is_err()
    );
    kani::cover!(
        mode == ResponseMode::DcApiJwt
            && has_uri
            && !has_origin
            && has_thumbprint
            && actual.is_err()
    );
    kani::cover!(mode == ResponseMode::Fragment && has_uri && has_origin && actual.is_err());
}

#[kani::proof]
#[kani::unwind(63)]
fn mdoc_requires_supplied_retained_and_rebuilt_transcripts_to_match_exactly() {
    const REDIRECT_BYTES: usize = 56;
    const DC_API_BYTES: usize = 61;
    let retained_bytes: [u8; DC_API_BYTES] = kani::any();
    let rebuilt_bytes = if kani::any() {
        retained_bytes
    } else {
        kani::any()
    };
    let supplied_bytes = if kani::any() {
        retained_bytes
    } else if kani::any() {
        rebuilt_bytes
    } else {
        kani::any()
    };
    let retained_len = if kani::any() {
        REDIRECT_BYTES
    } else {
        DC_API_BYTES
    };
    let rebuilt_len = if kani::any() {
        REDIRECT_BYTES
    } else {
        DC_API_BYTES
    };
    let supplied_len = usize::from(kani::any::<u8>());
    kani::assume(supplied_len <= DC_API_BYTES);
    let retained = &retained_bytes[..retained_len];
    let rebuilt = &rebuilt_bytes[..rebuilt_len];
    let supplied = &supplied_bytes[..supplied_len];
    let actual = validate_transcripts(retained, supplied, rebuilt);

    assert_eq!(
        actual.err().map(VerifierError::reason),
        (supplied != retained || rebuilt != retained)
            .then_some(VerifierErrorReason::InvalidBinding)
    );
    kani::cover!(retained_len == REDIRECT_BYTES && actual.is_ok());
    kani::cover!(retained_len == DC_API_BYTES && actual.is_ok());
    kani::cover!(supplied == rebuilt && retained != rebuilt && actual.is_err());
    kani::cover!(
        supplied == retained
            && retained_len == rebuilt_len
            && retained != rebuilt
            && actual.is_err()
    );
    kani::cover!(
        rebuilt == retained
            && supplied_len == retained_len
            && supplied != retained
            && actual.is_err()
    );
    kani::cover!(
        rebuilt == retained
            && supplied_len < retained_len
            && retained.starts_with(supplied)
            && actual.is_err()
    );
}
