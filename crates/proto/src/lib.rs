// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! ReallyMe OpenID4VP protobuf bindings.

/// Generated protobuf boundary.
pub mod generated;

#[cfg(feature = "generated")]
mod guarded_bytes;
/// Wiping UTF-8 owner selected by the native protobuf generator.
#[cfg(feature = "generated")]
pub use buffa_types::sensitive::SecretString;
/// Wiping byte owner selected by the native protobuf generator.
#[cfg(feature = "generated")]
pub use guarded_bytes::GuardedBytes;
