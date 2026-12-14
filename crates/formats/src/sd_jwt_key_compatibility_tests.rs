// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#![allow(clippy::expect_used)]

use reallyme_crypto::core::Algorithm;
use reallyme_crypto::dispatch::generate_keypair;
use reallyme_crypto::jwk::{ed25519_public_key_to_jwk, JwkOptions};
use reallyme_sd_jwt::SdJwtReceiptJwk as Jwk;
use zeroize::Zeroizing;

// Fixture-only conversion lets current JOSE sign a credential for the
// published SSI verifier without crossing Crypto generations in production.
pub(super) fn current_signing_jwk(
    jwk: &reallyme_sd_jwt::SdJwtReceiptJwk,
) -> reallyme_crypto::jwk::Jwk {
    serde_json::from_value(serde_json::to_value(jwk).expect("public JWK serializes"))
        .expect("current JOSE key type accepts the public JWK")
}

pub(super) struct TestKey {
    pub(super) public: Vec<u8>,
    pub(super) private: Zeroizing<Vec<u8>>,
    pub(super) jwk: Jwk,
}

pub(super) fn test_key() -> TestKey {
    let (public, private) =
        generate_keypair(Algorithm::Ed25519).expect("test Ed25519 key generation succeeds");
    let current_jwk = reallyme_crypto::jwk::Jwk::Okp(
        ed25519_public_key_to_jwk(
            &public,
            JwkOptions {
                alg: true,
                use_sig: true,
                ..JwkOptions::default()
            },
        )
        .expect("test public key converts to JWK")
        .into(),
    );
    let jwk =
        serde_json::from_value(serde_json::to_value(&current_jwk).expect("public JWK serializes"))
            .expect("published SSI key type accepts the public JWK");
    TestKey {
        public,
        private,
        jwk,
    }
}
