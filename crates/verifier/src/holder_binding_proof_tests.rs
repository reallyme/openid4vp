// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::validate_holder_binding_session_claims;
use crate::{VerifierError, VerifierErrorReason};

const CLIENT_IDENTIFIER: &str = "rp.example";
const CLIENT_AUDIENCE: &str = "x509_san_dns:rp.example";
const BROWSER_ORIGIN: &str = "https://browser.example:8443";
const ORIGIN_AUDIENCE: &[u8] = b"origin:https://browser.example:8443";
const MAX_AUDIENCES: usize = 3;
const MAX_NONCE_BYTES: usize = crate::binding::MIN_SESSION_BINDING_BYTES;

#[kani::proof]
#[kani::unwind(36)]
fn holder_binding_requires_retained_nonce_and_transport_audience() {
    let uses_browser: bool = kani::any();

    // Keep these wire literals independent of production audience construction.
    let candidates = [
        CLIENT_AUDIENCE.as_bytes(),
        ORIGIN_AUDIENCE,
        CLIENT_IDENTIFIER.as_bytes(),
        BROWSER_ORIGIN.as_bytes(),
        b"origin:https://browser.example",
        b"x509_san_dns:rp.other",
        b"",
    ];
    let count: usize = kani::any();
    kani::assume(count <= MAX_AUDIENCES);
    let mut audiences = [&[][..]; MAX_AUDIENCES];
    let mut first_match = None;
    for (position, audience) in audiences.iter_mut().enumerate() {
        let index: usize = kani::any();
        kani::assume(index < candidates.len());
        *audience = candidates[index];
        if position < count && index == usize::from(uses_browser) && first_match.is_none() {
            first_match = Some(position);
        }
    }

    let retained_nonce: [u8; MAX_NONCE_BYTES] = kani::any();
    let proof_nonce = if kani::any() {
        retained_nonce
    } else {
        kani::any()
    };
    let proof_len: usize = kani::any();
    kani::assume(proof_len <= MAX_NONCE_BYTES);
    let proof_nonce = &proof_nonce[..proof_len];
    let nonce_matches = proof_len == MAX_NONCE_BYTES && proof_nonce == retained_nonce;

    let expected = if count == 0 || proof_len == 0 {
        Some(VerifierErrorReason::MissingHolderBindingClaim)
    } else if first_match.is_none() {
        Some(VerifierErrorReason::HolderBindingAudienceMismatch)
    } else if !nonce_matches {
        Some(VerifierErrorReason::HolderBindingNonceMismatch)
    } else {
        None
    };
    // A fixed array for each modeled length lets the verifier establish the
    // end of iteration without reasoning about symbolic iterator pointers.
    let [first, second, third] = audiences;
    let actual = match count {
        0 => claims_result([], uses_browser, &retained_nonce, proof_nonce),
        1 => claims_result([first], uses_browser, &retained_nonce, proof_nonce),
        2 => claims_result([first, second], uses_browser, &retained_nonce, proof_nonce),
        _ => claims_result(
            [first, second, third],
            uses_browser,
            &retained_nonce,
            proof_nonce,
        ),
    }
    .err()
    .map(VerifierError::reason);
    assert_eq!(actual, expected);

    kani::cover!(!uses_browser && first_match == Some(MAX_AUDIENCES - 1) && actual.is_none());
    kani::cover!(uses_browser && first_match == Some(MAX_AUDIENCES - 1) && actual.is_none());
    kani::cover!(
        uses_browser
            && count == 1
            && first == CLIENT_AUDIENCE.as_bytes()
            && actual == Some(VerifierErrorReason::HolderBindingAudienceMismatch)
    );
    kani::cover!(
        !uses_browser
            && count == 1
            && first == ORIGIN_AUDIENCE
            && actual == Some(VerifierErrorReason::HolderBindingAudienceMismatch)
    );
    kani::cover!(
        uses_browser
            && proof_len == MAX_NONCE_BYTES
            && actual == Some(VerifierErrorReason::HolderBindingNonceMismatch)
    );
    kani::cover!(
        !uses_browser
            && proof_len == MAX_NONCE_BYTES
            && actual == Some(VerifierErrorReason::HolderBindingNonceMismatch)
    );
    kani::cover!(
        count == 0
            && proof_len != 0
            && actual == Some(VerifierErrorReason::MissingHolderBindingClaim)
    );
    kani::cover!(
        first_match.is_some()
            && proof_len == 0
            && actual == Some(VerifierErrorReason::MissingHolderBindingClaim)
    );
}

fn claims_result<const N: usize>(
    audiences: [&[u8]; N],
    uses_browser: bool,
    retained_nonce: &[u8],
    proof_nonce: &[u8],
) -> Result<(), VerifierError> {
    validate_holder_binding_session_claims(
        uses_browser.then_some(BROWSER_ORIGIN),
        || CLIENT_AUDIENCE,
        retained_nonce,
        audiences.into_iter(),
        proof_nonce,
    )
}
