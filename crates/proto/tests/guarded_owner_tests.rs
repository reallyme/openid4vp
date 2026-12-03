// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Ownership contracts for native protobuf field representations.

#![cfg(feature = "generated")]
#![allow(missing_docs)]

use reallyme_openid4vp_proto::{GuardedBytes, SecretString};
use zeroize::{Zeroize, ZeroizeOnDrop};

#[test]
fn generated_scalar_owners_require_wiping_on_drop() {
    fn wiping<T: Zeroize + ZeroizeOnDrop>() {}
    wiping::<GuardedBytes>();
    wiping::<SecretString>();
    wiping::<buffa::sensitive::List<GuardedBytes>>();
}

#[test]
fn byte_owner_transfers_its_allocation_to_a_wiping_transport() {
    let mut bytes = Vec::with_capacity(64);
    bytes.extend_from_slice(&[241, 242, 243, 244]);
    let allocation = bytes.as_ptr();
    let owner = GuardedBytes::from(bytes);
    assert_eq!(owner.as_ptr(), allocation);
    let mut transport = owner.into_zeroizing();
    assert_eq!(transport.as_ptr(), allocation);
    assert_eq!(transport.as_slice(), &[241, 242, 243, 244]);
    transport.zeroize();
    assert!(transport.is_empty());
}

#[test]
fn clones_have_independent_wiping_storage_and_redacted_debug() {
    let mut first = GuardedBytes::from(vec![241, 242, 243, 244]);
    let second = first.clone();
    assert_ne!(first.as_ptr(), second.as_ptr());
    first.zeroize();
    assert!(first.is_empty());
    assert_eq!(second.as_slice(), &[241, 242, 243, 244]);
    let debug = format!("{second:?}");
    assert!(debug.contains("redacted") || debug.contains("REDACTED"));
    assert!(!debug.contains("241"));
}

#[test]
fn native_scalar_decoding_rejects_invalid_utf8_and_base64() {
    use reallyme_openid4vp_proto::generated::proto::reallyme::openid4vp::v1::PresentationValue;
    let options = buffa::DecodeOptions::new().reject_unknown_fields();
    // Field 1 is compact UTF-8 text. The bounded payload contains an invalid byte.
    assert!(options
        .decode_from_slice::<PresentationValue>(&[0x0a, 0x01, 0xff])
        .is_err());
    for json in [r#"{"compact":17}"#, r#"{"json":"%%%"}"#] {
        assert!(serde_json::from_str::<PresentationValue>(json).is_err());
    }
}

#[test]
fn guarded_view_rejects_a_truncated_payload() {
    use buffa::sensitive::GuardedOwnedView;
    use reallyme_openid4vp_proto::generated::proto::reallyme::openid4vp::v1::PresentationValueView;
    let options = buffa::DecodeOptions::new().reject_unknown_fields();
    // The length promises two text bytes, but the source contains only one.
    assert!(
        GuardedOwnedView::<PresentationValueView>::decode(&[0x0a, 0x02, b'a'], &options).is_err()
    );
}
