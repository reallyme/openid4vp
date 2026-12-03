// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_cose::{
    cose_sign1_with_signature_algorithm_and_external_aad, Algorithm, CoseSign1EncodeOptions,
    CoseSignatureAlgorithm, X5ChainHeaderPlacement,
};
use reallyme_mdoc::{DeviceAuthSigner, IssuerAuthSigner, MdocEnvelopeError};

// Issuer authentication uses an explicit COSE registration. DeviceAuth uses
// SSI's ISO profile so the key restriction and signature registration agree.
pub(super) struct CurrentIssuerSigner<'a> {
    pub(super) algorithm: CoseSignatureAlgorithm,
    pub(super) private_key: &'a [u8],
    pub(super) kid: Option<&'a [u8]>,
    pub(super) x5chain_der: &'a [Vec<u8>],
}

impl IssuerAuthSigner for CurrentIssuerSigner<'_> {
    fn sign_issuer_auth(&self, mso_cbor: &[u8]) -> Result<Vec<u8>, MdocEnvelopeError> {
        let options = CoseSign1EncodeOptions::new()
            .with_x5chain_der(self.x5chain_der.to_vec())
            .with_x5chain_header_placement(X5ChainHeaderPlacement::Unprotected);
        cose_sign1_with_signature_algorithm_and_external_aad(
            self.algorithm,
            mso_cbor,
            self.private_key,
            self.kid,
            &[],
            options,
        )
        .map(|signed| signed.to_vec())
        .map_err(|_| MdocEnvelopeError::Signing)
    }
}

pub(super) struct CurrentDeviceSigner<'a> {
    pub(super) alg: Algorithm,
    pub(super) private_key: &'a [u8],
    pub(super) kid: Option<&'a [u8]>,
}

impl DeviceAuthSigner for CurrentDeviceSigner<'_> {
    fn sign_device_auth(&self, bytes: &[u8]) -> Result<Vec<u8>, MdocEnvelopeError> {
        reallyme_mdoc::CoseDeviceAuthSigner {
            alg: self.alg,
            private_key: self.private_key,
            kid: self.kid,
        }
        .sign_device_auth(bytes)
    }
}
