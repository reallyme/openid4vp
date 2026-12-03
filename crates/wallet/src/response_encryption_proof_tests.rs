// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use core::cell::Cell;

use reallyme_openid4vp_types::ResponseMode;

use super::{
    invalid_key, missing_metadata, select_key_with_unique_id, with_encrypted_response_mode,
    UsableP256EncryptionKey, P256_COORDINATE_BYTES,
};
use crate::{WalletError, WalletErrorReason};

#[kani::proof]
#[kani::unwind(8)]
fn response_encryption_only_runs_for_requested_jwt_modes() {
    let cases = [
        (None, false),
        (Some(ResponseMode::Fragment), false),
        (Some(ResponseMode::FormPost), false),
        (Some(ResponseMode::DirectPost), false),
        (Some(ResponseMode::DirectPostJwt), true),
        (Some(ResponseMode::DcApi), false),
        (Some(ResponseMode::DcApiJwt), true),
    ];
    let index = usize::from(kani::any::<u8>());
    kani::assume(index < cases.len());
    let (mode, encrypted) = cases[index];
    let ready: bool = kani::any();
    let key: u8 = kani::any();
    let prepared = if ready { Ok(key) } else { Err(invalid_key()) };
    let mut called = false;
    let actual = with_encrypted_response_mode(mode, || {
        called = true;
        prepared
    });
    let expected = if encrypted {
        prepared
    } else {
        Err(WalletError::new(WalletErrorReason::UnsupportedFeature))
    };
    assert_eq!(called, encrypted);
    assert_eq!(actual, expected);
    kani::cover!(mode == Some(ResponseMode::DirectPostJwt) && actual.is_ok());
    kani::cover!(mode == Some(ResponseMode::DcApiJwt) && actual.is_ok());
    kani::cover!(mode.is_none() && ready && actual.is_err());
    kani::cover!(mode == Some(ResponseMode::DirectPost) && ready && actual.is_err());
    kani::cover!(called && actual == Err(invalid_key()));
}

#[kani::proof]
#[kani::unwind(8)]
fn response_encryption_selects_first_usable_key_with_unique_id() {
    // Model identifier equality independently of string length. Zero models
    // a missing or invalid ID projected by the metadata adapter.
    let ids: [u8; 3] = kani::any();
    kani::assume(ids[0] <= 3 && ids[1] <= 3 && ids[2] <= 3);
    let usable: [bool; 3] = kani::any();
    let count = usize::from(kani::any::<u8>());
    kani::assume(count <= ids.len());
    let indices = [0, 1, 2];
    let decode_called = Cell::new(false);
    let actual = select_key_with_unique_id(
        &indices[..count],
        |index| (ids[*index] != 0).then_some(ids[*index]),
        |index, kid| {
            decode_called.set(true);
            // Both inputs must identify the very same row.
            assert_eq!(kid, ids[*index]);
            if usable[*index] {
                Ok(*index)
            } else {
                Err(invalid_key())
            }
        },
    );

    let malformed = ids[..count].contains(&0);
    let duplicate =
        (count >= 2 && ids[0] == ids[1]) || (count == 3 && (ids[0] == ids[2] || ids[1] == ids[2]));
    let first_usable = usable[..count].iter().position(|value| *value);
    let expected = if count == 0 {
        Err(missing_metadata())
    } else if malformed || duplicate {
        Err(invalid_key())
    } else {
        first_usable.ok_or_else(invalid_key)
    };
    assert_eq!(actual, expected);
    assert_eq!(decode_called.get(), count > 0 && !malformed && !duplicate);
    kani::cover!(count == 3 && duplicate && usable[0] && actual == Err(invalid_key()));
    kani::cover!(count == 3 && ids[2] == 0 && usable[0] && actual == Err(invalid_key()));
    kani::cover!(count == 2 && usable[0] && usable[1] && actual == Ok(0));
    kani::cover!(count == 3 && !usable[0] && actual == Ok(1));
    kani::cover!(
        count == 2 && !malformed && !duplicate && first_usable.is_none() && actual.is_err()
    );
    kani::cover!(count == 0 && actual == Err(missing_metadata()));
}

#[kani::proof]
#[kani::unwind(66)]
fn response_encryption_binds_the_jwe_recipient_and_thumbprint_to_one_point() {
    let kid = if kani::any() { "a" } else { "b" };
    let x: [u8; P256_COORDINATE_BYTES] = kani::any();
    let y: [u8; P256_COORDINATE_BYTES] = kani::any();
    // The adapter separately validates that the point lies on P-256. This
    // proof exercises the byte layout and adapters for every coordinate pair.
    let selected = UsableP256EncryptionKey::from_coordinates(kid, &x, &y);
    assert!(selected.is_ok());
    if let Ok(selected) = selected {
        let (protected_kid, jwe_point) = selected.jwe_recipient();
        assert_eq!(protected_kid, kid);
        assert_eq!(jwe_point[0], 0x04);
        assert_eq!(&jwe_point[1..33], &x);
        assert_eq!(&jwe_point[33..65], &y);
        assert_eq!(selected.thumbprint_coordinates(), Ok([&x, &y]));
        kani::cover!(kid == "b" && x[0] != y[0]);
    }
}
