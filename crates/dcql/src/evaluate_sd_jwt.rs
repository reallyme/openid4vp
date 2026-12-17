// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{
    credential_matches_query, evaluate_inventory, CredentialCandidate, DcqlError, DcqlQuery,
    Evaluation, MAX_EVALUATION_WORK_UNITS,
};
use reallyme_ssi_proto::generated::proto::identity::credential::disclosure::v1::SdJwtVcTypeClaims;

/// Evaluate a wallet inventory paired with authenticated SSI type projections.
/// Supply an empty metadata map for a typed entry. Keeping each projection
/// paired with its candidate avoids a second lookup by an untrusted identifier.
pub fn evaluate_query_with_types(
    query: &DcqlQuery,
    candidates: &[(&CredentialCandidate, Option<&SdJwtVcTypeClaims>)],
) -> Result<Evaluation, DcqlError> {
    evaluate_inventory(query, candidates.iter().copied())
}

/// Match an authenticated SD-JWT VC without serializing its types to JSON.
/// The supplied types must originate from the same credential as the claims.
pub fn sd_jwt_satisfies_query(
    query: &crate::CredentialQuery,
    candidate: &CredentialCandidate,
    types: &SdJwtVcTypeClaims,
) -> Result<bool, DcqlError> {
    let mut remaining_work = MAX_EVALUATION_WORK_UNITS;
    Ok(credential_matches_query(query, candidate, Some(types), &mut remaining_work)?.is_some())
}
