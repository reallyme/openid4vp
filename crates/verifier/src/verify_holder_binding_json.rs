// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use core::fmt;

use reallyme_openid4vp_dcql::{process_json_claims_path, ClaimsPath, DcqlErrorReason};
use reallyme_openid4vp_formats::sd_jwt::{SdJwtClaimOrigin, VerifiedSdJwtDisclosurePaths};
use serde_json::Value as JsonValue;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::{VerifierError, VerifierErrorReason};

const MAX_VERIFIED_CLAIMS_JSON_BYTES: usize = 256 * 1024;
const MAX_VERIFIED_CLAIMS_DEPTH: usize = 64;

/// Immutable issuer-authenticated JSON claims retained without reparsing.
#[derive(Clone, PartialEq, Eq)]
pub struct VerifiedJsonClaims {
    value: JsonValue,
    sd_jwt_disclosure_paths: Option<VerifiedSdJwtDisclosurePaths>,
}

impl VerifiedJsonClaims {
    /// Retain authenticated JSON values independent of SD-JWT provenance.
    pub fn from_authenticated(value: JsonValue) -> Result<Self, VerifierError> {
        Self::new(value, None)
    }

    #[cfg(any(feature = "native", feature = "wasm"))]
    pub(crate) fn from_verified_sd_jwt(
        value: JsonValue,
        disclosure_paths: VerifiedSdJwtDisclosurePaths,
    ) -> Result<Self, VerifierError> {
        Self::new(value, Some(disclosure_paths))
    }

    fn new(
        value: JsonValue,
        sd_jwt_disclosure_paths: Option<VerifiedSdJwtDisclosurePaths>,
    ) -> Result<Self, VerifierError> {
        // Own the claim tree before any fallible check so rejected projections
        // receive the same zeroization as successfully retained disclosures.
        let claims = Self {
            value,
            sd_jwt_disclosure_paths,
        };
        let encoded = reallyme_openid4vp_types::canonical_presentation_json_bytes(&claims.value)
            .map_err(|_| VerifierError::new(VerifierErrorReason::InvalidBinding))?;
        if encoded.len() > MAX_VERIFIED_CLAIMS_JSON_BYTES
            || json_depth(&claims.value, 0)? > MAX_VERIFIED_CLAIMS_DEPTH
        {
            return Err(VerifierError::new(VerifierErrorReason::InvalidBinding));
        }
        Ok(claims)
    }

    /// Borrow the already-authenticated claim tree.
    #[must_use]
    pub const fn as_value(&self) -> &JsonValue {
        &self.value
    }

    /// Classify a present claim at an exact path in the verified SD-JWT payload.
    /// Array indices address the RFC 9901 processed array. An absent path yields
    /// `None`. Wildcards and claims without an SSI provenance receipt are errors.
    pub fn sd_jwt_claim_origin(
        &self,
        path: &ClaimsPath,
    ) -> Result<Option<SdJwtClaimOrigin>, VerifierError> {
        self.exact_sd_jwt_claim(path)
            .map(|claim| claim.map(|(origin, _)| origin))
    }

    /// Borrow a scalar authenticated by a disclosure at this exact path.
    /// Call with paths authorized by the verifier's reveal policy. A DCQL value
    /// condition can authenticate a match without authorizing value release.
    /// Claims without an exact disclosure, including issuer-cleartext values and
    /// descendants carried by a parent disclosure, yield `None`.
    pub fn directly_disclosed_sd_jwt_value(
        &self,
        path: &ClaimsPath,
    ) -> Result<Option<&JsonValue>, VerifierError> {
        match self.exact_sd_jwt_claim(path)? {
            Some((SdJwtClaimOrigin::DirectDisclosure, value)) => {
                if value.is_object() || value.is_array() {
                    // Releasing a container would also release its descendants.
                    return Err(VerifierError::new(VerifierErrorReason::InvalidBinding));
                }
                Ok(Some(value))
            }
            _ => Ok(None),
        }
    }

    fn exact_sd_jwt_claim(
        &self,
        path: &ClaimsPath,
    ) -> Result<Option<(SdJwtClaimOrigin, &JsonValue)>, VerifierError> {
        let invalid = || VerifierError::new(VerifierErrorReason::InvalidBinding);
        let origins = self.sd_jwt_disclosure_paths.as_ref().ok_or_else(invalid)?;
        if path.components().len() > MAX_VERIFIED_CLAIMS_DEPTH {
            return Err(invalid());
        }
        let origin = origins.origin_of_present_claim(path).ok_or_else(invalid)?;
        let values = match process_json_claims_path(&self.value, path) {
            Ok(values) => values,
            Err(error) if error.reason() == DcqlErrorReason::ClaimsPathMismatch => return Ok(None),
            Err(_) => return Err(invalid()),
        };
        let [value] = values.values() else {
            return Err(invalid());
        };
        Ok(Some((origin, *value)))
    }
}

impl fmt::Debug for VerifiedJsonClaims {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("VerifiedJsonClaims(<redacted>)")
    }
}

impl Zeroize for VerifiedJsonClaims {
    fn zeroize(&mut self) {
        zeroize_json_value(&mut self.value);
        self.sd_jwt_disclosure_paths.zeroize();
    }
}

impl Drop for VerifiedJsonClaims {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for VerifiedJsonClaims {}

fn json_depth(value: &JsonValue, depth: usize) -> Result<usize, VerifierError> {
    if depth > MAX_VERIFIED_CLAIMS_DEPTH {
        return Err(VerifierError::new(VerifierErrorReason::InvalidBinding));
    }
    let next = depth
        .checked_add(1)
        .ok_or_else(|| VerifierError::new(VerifierErrorReason::InvalidBinding))?;
    match value {
        JsonValue::Array(values) => values.iter().try_fold(depth, |maximum, value| {
            json_depth(value, next).map(|child| maximum.max(child))
        }),
        JsonValue::Object(values) => values.values().try_fold(depth, |maximum, value| {
            json_depth(value, next).map(|child| maximum.max(child))
        }),
        JsonValue::Null | JsonValue::Bool(_) | JsonValue::Number(_) | JsonValue::String(_) => {
            Ok(depth)
        }
    }
}

fn zeroize_json_value(value: &mut JsonValue) {
    match value {
        JsonValue::Null | JsonValue::Bool(_) | JsonValue::Number(_) => {}
        JsonValue::String(value) => value.zeroize(),
        JsonValue::Array(values) => {
            for value in values {
                zeroize_json_value(value);
            }
        }
        JsonValue::Object(values) => {
            for (mut key, mut value) in core::mem::take(values) {
                key.zeroize();
                zeroize_json_value(&mut value);
            }
        }
    }
    *value = JsonValue::Null;
}

#[cfg(test)]
#[path = "verify_holder_binding_json_tests.rs"]
mod tests;
