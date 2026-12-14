// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{
    CredentialQuerySource, DcqlError, DcqlErrorReason, QueryEvaluationWork, TrustedAuthority,
    TrustedAuthorityQuery,
};
use reallyme_codec::base64url::{base64url_to_bytes, bytes_to_base64url};
use zeroize::Zeroizing;

pub(crate) fn matches(
    source: &mut impl CredentialQuerySource,
    authorities: &[TrustedAuthorityQuery],
    work: &mut QueryEvaluationWork<'_>,
) -> Result<bool, DcqlError> {
    // OpenID4VP 1.0 §6.1.1 uses OR across authority types and their values.
    // The adapter supplies independently authenticated evidence for each value.
    for authority in authorities {
        work.charge(1)?;
        for value in &authority.values {
            work.charge(value.len())?;
            let aki;
            let typed = match authority.authority_type.as_str() {
                "aki" => {
                    aki = decode_aki(value)?;
                    TrustedAuthority::AuthorityKeyIdentifier(&aki)
                }
                "etsi_tl" => TrustedAuthority::EtsiTrustedList(value),
                "openid_federation" => TrustedAuthority::OpenIdFederation(value),
                _ => {
                    return Err(DcqlError::new(
                        DcqlErrorReason::UnsupportedTrustedAuthorityType,
                    ))
                }
            };
            let matched = source.matches_trusted_authority(typed, work)?;
            work.charge(0)?;
            if matched {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

// Validate every AKI at the query boundary, including values after a match.
// Canonical unpadded base64url prevents different text forms naming one key id.
pub(crate) fn decode_aki(value: &str) -> Result<Zeroizing<Vec<u8>>, DcqlError> {
    if value.len() > crate::MAX_DCQL_JSON_BYTES {
        return Err(DcqlError::new(DcqlErrorReason::QueryTooLarge));
    }
    let decoded = Zeroizing::new(
        base64url_to_bytes(value)
            .map_err(|_| DcqlError::new(DcqlErrorReason::InvalidIdentifier))?,
    );
    let canonical = Zeroizing::new(bytes_to_base64url(&decoded));
    if decoded.is_empty() || canonical.as_str() != value {
        return Err(DcqlError::new(DcqlErrorReason::InvalidIdentifier));
    }
    Ok(decoded)
}
