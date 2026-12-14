// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use serde_json::Value as JsonValue;

use super::{SdJwtFormatError, SdJwtFormatErrorReason, SdJwtIssuerIdentity};

const DEFAULT_CLOCK_SKEW_SECONDS: u64 = 60;

pub(super) fn validate_issuer_identity(
    issuer_payload: &JsonValue,
    trusted_identity: &SdJwtIssuerIdentity,
) -> Result<(), SdJwtFormatError> {
    let signed_issuer = issuer_payload
        .get("iss")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| SdJwtFormatError::new(SdJwtFormatErrorReason::IssuerIdentityMismatch))?;
    if signed_issuer != trusted_identity.as_str() {
        return Err(SdJwtFormatError::new(
            SdJwtFormatErrorReason::IssuerIdentityMismatch,
        ));
    }
    Ok(())
}

pub(super) fn validate_issuer_temporal_claims(
    issuer_payload: &JsonValue,
    now_unix: u64,
) -> Result<Option<u64>, SdJwtFormatError> {
    let expiration = optional_numeric_date(issuer_payload, "exp")?;
    let not_before = optional_numeric_date(issuer_payload, "nbf")?;
    let issued_at = optional_numeric_date(issuer_payload, "iat")?;

    // The SD-JWT VC claims are optional, but accepting a present malformed or
    // inapplicable time would turn an issuer restriction into verifier bypass.
    let expiration_floor = now_unix.saturating_sub(DEFAULT_CLOCK_SKEW_SECONDS);
    if expiration.is_some_and(|value| value == 0 || expiration_floor >= value) {
        return Err(invalid_credential_validity());
    }

    let validity_ceiling = now_unix
        .checked_add(DEFAULT_CLOCK_SKEW_SECONDS)
        .ok_or_else(invalid_credential_validity)?;
    if not_before.is_some_and(|value| value == 0 || value > validity_ceiling)
        || issued_at.is_some_and(|value| value == 0 || value > validity_ceiling)
    {
        return Err(invalid_credential_validity());
    }

    Ok(expiration)
}

fn optional_numeric_date(
    payload: &JsonValue,
    claim_name: &str,
) -> Result<Option<u64>, SdJwtFormatError> {
    let Some(value) = payload.get(claim_name) else {
        return Ok(None);
    };
    value
        .as_u64()
        .map(Some)
        .ok_or_else(invalid_credential_validity)
}

const fn invalid_credential_validity() -> SdJwtFormatError {
    SdJwtFormatError::new(SdJwtFormatErrorReason::InvalidCredentialValidity)
}
