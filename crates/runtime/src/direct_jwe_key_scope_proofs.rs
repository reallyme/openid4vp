// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_jose::jwe::JweError;

use super::SessionBoundDirectJweKeyResolver;
use crate::AuthorizationResponseDecryptionContext;

#[kani::proof]
#[kani::unwind(18)]
fn direct_jwe_resolver_only_exposes_key_material_in_its_exact_scope() {
    let key: [u8; 16] = kani::any();
    let expected = if kani::any() { "a" } else { "ab" };
    let supplied = if kani::any() { "a" } else { "ab" };
    let expected = kani::any::<bool>().then_some(expected);
    let supplied = kani::any::<bool>().then_some(supplied);
    let resolver = match expected {
        Some(route) => SessionBoundDirectJweKeyResolver::direct_post(&key, route),
        None => SessionBoundDirectJweKeyResolver::platform(&key),
    };
    let context = match supplied {
        Some(route) => AuthorizationResponseDecryptionContext::direct_post(route),
        None => AuthorizationResponseDecryptionContext::platform(),
    };
    let actual = resolver.scoped_key(context);
    if expected == supplied {
        assert_eq!(actual.as_ref().ok().copied(), Some(key.as_slice()));
    } else {
        assert!(matches!(actual, Err(JweError::InvalidEncryptedKey)));
    }
    kani::cover!(expected.is_some() && supplied.is_some() && actual.is_ok());
    kani::cover!(expected.is_some() && supplied.is_some() && actual.is_err());
    kani::cover!(expected.is_some() && supplied.is_none() && actual.is_err());
    kani::cover!(expected.is_none() && supplied.is_some() && actual.is_err());
    kani::cover!(expected.is_none() && supplied.is_none() && actual.is_ok());
}
