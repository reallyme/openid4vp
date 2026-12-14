// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{select_response_body, DirectPostJwtBody};
use crate::RuntimeErrorReason;

#[kani::proof]
#[kani::unwind(6)]
fn direct_post_jwt_requires_an_exclusive_encrypted_success_or_plain_error() {
    let error: bool = kani::any();
    let plaintext: bool = kani::any();
    let encrypted: bool = kani::any();
    let payload = if kani::any() { "one" } else { "two" };
    let actual = select_response_body(error, plaintext, encrypted.then_some(payload));

    if plaintext || error == encrypted {
        let expected = if error || encrypted {
            RuntimeErrorReason::InvalidFormBody
        } else {
            RuntimeErrorReason::InvalidResponseJwt
        };
        assert_eq!(
            actual.as_ref().err().map(|error| error.reason()),
            Some(expected)
        );
    } else if error {
        assert_eq!(actual, Ok(DirectPostJwtBody::ProtocolError));
    } else {
        assert_eq!(actual, Ok(DirectPostJwtBody::Encrypted(payload)));
    }

    kani::cover!(plaintext && !error && !encrypted && actual.is_err());
    kani::cover!(plaintext && encrypted && !error && actual.is_err());
    kani::cover!(plaintext && error && !encrypted && actual.is_err());
    kani::cover!(error && encrypted && actual.is_err());
    kani::cover!(matches!(actual, Ok(DirectPostJwtBody::Encrypted(_))));
    kani::cover!(actual == Ok(DirectPostJwtBody::ProtocolError));
}
