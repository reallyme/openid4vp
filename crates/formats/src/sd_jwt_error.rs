// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Stable OpenID4VP error mapping for the SSI SD-JWT verifier boundary.

use reallyme_sd_jwt::SdJwtEnvelopeError;
use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason;

use crate::sd_jwt::{SdJwtFormatError, SdJwtFormatErrorReason};

pub(super) fn map_sd_jwt_envelope_error(error: SdJwtEnvelopeError) -> SdJwtFormatError {
    // SSI preserves the protocol context even when a failure originates in
    // JOSE or Crypto. Classify that authored context to keep this boundary stable.
    let reason = match IdentityCoreErrorReason::from(error) {
        IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_SD_JWT_INVALID_ISSUER_JWT => {
            SdJwtFormatErrorReason::InvalidCredentialSignature
        }
        IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_SD_JWT_INVALID_KEY_BINDING_JWT => {
            SdJwtFormatErrorReason::InvalidHolderBinding
        }
        IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_CREDENTIAL_INVALID_VALIDITY_WINDOW => {
            SdJwtFormatErrorReason::InvalidCredentialValidity
        }
        IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_CREDENTIAL_STATUS_CHECK_FAILED => {
            SdJwtFormatErrorReason::InvalidCredentialStatus
        }
        // The upstream enum is non-exhaustive. Unknown structural and policy
        // failures remain a closed, non-sensitive presentation rejection.
        _ => SdJwtFormatErrorReason::InvalidPresentation,
    };
    SdJwtFormatError::new(reason)
}
