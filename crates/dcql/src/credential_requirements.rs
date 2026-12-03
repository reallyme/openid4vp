// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::DcqlError;

pub(super) struct CredentialConstraints<'a> {
    pub(super) format: &'a str,
    pub(super) holder_binding: bool,
}

pub(super) fn evaluate_credential_requirements<T>(
    requested: CredentialConstraints<'_>,
    candidate: CredentialConstraints<'_>,
    has_authority_constraints: bool,
    remaining_work: &mut usize,
    metadata_matches: impl FnOnce(&mut usize) -> Result<bool, DcqlError>,
    select_claims: impl FnOnce(&mut usize) -> Result<Option<T>, DcqlError>,
) -> Result<Option<T>, DcqlError> {
    // This matcher has no authenticated authority evidence. Reject authority
    // constraints before evaluating metadata or spending the claims budget.
    if requested.format != candidate.format
        || (requested.holder_binding && !candidate.holder_binding)
        || has_authority_constraints
    {
        return Ok(None);
    }
    if !metadata_matches(remaining_work)? {
        return Ok(None);
    }
    select_claims(remaining_work)
}

pub(crate) fn all_claims_match<T>(
    claims: &[T],
    mut matches: impl FnMut(&T) -> Result<bool, DcqlError>,
) -> Result<bool, DcqlError> {
    for claim in claims {
        if !matches(claim)? {
            return Ok(false);
        }
    }
    Ok(true)
}

pub(crate) fn select_claim_alternative<'a, T: 'a>(
    alternatives: impl IntoIterator<Item = &'a [T]>,
    mut matches: impl FnMut(&T) -> Result<bool, DcqlError>,
) -> Result<Option<&'a [T]>, DcqlError> {
    for alternative in alternatives {
        if all_claims_match(alternative, &mut matches)? {
            return Ok(Some(alternative));
        }
    }
    Ok(None)
}

pub(super) fn claim_values_match<T, U>(
    resolved: &[T],
    allowed: Option<&[U]>,
    mut matches: impl FnMut(&U, &T) -> Result<bool, DcqlError>,
) -> Result<bool, DcqlError> {
    let Some(allowed) = allowed else {
        // A successful claims-path evaluation yields at least one value.
        return Ok(!resolved.is_empty());
    };
    for actual in resolved {
        for expected in allowed {
            if matches(expected, actual)? {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

#[cfg(kani)]
#[path = "credential_requirements_proof_tests.rs"]
mod proofs;
