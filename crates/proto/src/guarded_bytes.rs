// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use buffa::bytes::Buf;
use buffa::json_helpers::{ProtoBytesJson, ProtoElemJson};
use buffa::{DecodeError, FieldPayload, ProtoBytes, WirePayload};
use reallyme_crypto_proto::SecretBytes;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Wipe-owned bytes with OpenID4VP's scalar and repeated ProtoJSON behavior.
///
/// Each clone has its own wipe owner. Debug delegates to the redacted Crypto
/// representation, and binary and JSON decoding use its guarded decoders.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct GuardedBytes(SecretBytes);

impl GuardedBytes {
    /// Borrow the decoded bytes without copying the allocation.
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        self.0.as_slice()
    }

    /// Transfer the allocation to another wiping owner without cloning it.
    #[must_use]
    pub fn into_zeroizing(mut self) -> Zeroizing<Vec<u8>> {
        core::mem::take(&mut self.0).into_zeroizing()
    }
}

impl From<Vec<u8>> for GuardedBytes {
    fn from(bytes: Vec<u8>) -> Self {
        Self(bytes.into())
    }
}

impl From<Zeroizing<Vec<u8>>> for GuardedBytes {
    fn from(bytes: Zeroizing<Vec<u8>>) -> Self {
        Self(bytes.into())
    }
}

impl AsRef<[u8]> for GuardedBytes {
    fn as_ref(&self) -> &[u8] {
        self.as_slice()
    }
}

impl core::ops::Deref for GuardedBytes {
    type Target = [u8];

    fn deref(&self) -> &Self::Target {
        self.as_slice()
    }
}

impl Zeroize for GuardedBytes {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl Drop for GuardedBytes {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for GuardedBytes {}

impl ProtoBytes for GuardedBytes {
    fn from_wire(payload: WirePayload<'_>) -> Result<Self, DecodeError> {
        SecretBytes::from_wire(payload).map(Self)
    }

    fn decode_length_delimited(payload: &mut FieldPayload<impl Buf>) -> Result<Self, DecodeError> {
        SecretBytes::decode_length_delimited(payload).map(Self)
    }
}

impl ProtoBytesJson for GuardedBytes {
    fn serialize_json<S: serde::Serializer>(
        value: &[u8],
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        SecretBytes::serialize_json(value, serializer)
    }

    fn deserialize_json<'de, D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Self, D::Error> {
        SecretBytes::deserialize_json(deserializer).map(Self)
    }
}

// The shared byte owner supplies the scalar policy. The local type also
// supplies Buffa's element integration for guarded repeated bytes.
impl ProtoElemJson for GuardedBytes {
    fn serialize_proto_json<S: serde::Serializer>(
        value: &Self,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        Self::serialize_json(value, serializer)
    }

    fn deserialize_proto_json<'de, D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Self, D::Error> {
        Self::deserialize_json(deserializer)
    }
}

impl PartialEq<Vec<u8>> for GuardedBytes {
    fn eq(&self, other: &Vec<u8>) -> bool {
        self.0.eq(other)
    }
}
impl PartialEq<GuardedBytes> for Vec<u8> {
    fn eq(&self, other: &GuardedBytes) -> bool {
        other.0.eq(self)
    }
}
