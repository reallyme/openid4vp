// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::evaluate::requirements::{all_claims_match, select_claim_alternative};
use crate::evaluate::MAX_EVALUATION_WORK_UNITS;
use crate::{
    validate_credential_query, ClaimQuery, ClaimValue, ClaimsPathComponent, CredentialQuery,
    CredentialQuerySelection, CredentialQuerySource, DcqlError, DcqlErrorReason,
    QueryEvaluationBudget, QueryEvaluationWork,
};
use zeroize::Zeroizing;

fn exhausted() -> DcqlError {
    DcqlError::new(DcqlErrorReason::QueryTooLarge)
}

impl Default for QueryEvaluationBudget {
    fn default() -> Self {
        Self::new()
    }
}
impl QueryEvaluationBudget {
    /// Start one response-wide budget at the protocol engine's local ceiling.
    pub const fn new() -> Self {
        Self {
            remaining: MAX_EVALUATION_WORK_UNITS,
            exhausted: false,
        }
    }
    /// Select a smaller deployment budget. The hard ceiling cannot be raised.
    pub fn with_limit(units: usize) -> Result<Self, DcqlError> {
        if units > MAX_EVALUATION_WORK_UNITS {
            return Err(exhausted());
        }
        Ok(Self {
            remaining: units,
            exhausted: false,
        })
    }
    /// Inspect remaining work without exposing a mutable counter.
    pub const fn remaining(&self) -> usize {
        self.remaining
    }
}
impl QueryEvaluationWork<'_> {
    /// Charge source traversal before performing it. Exhaustion is sticky even
    /// when a provider catches an error; wrapping or replenishing is impossible.
    pub fn charge(&mut self, units: usize) -> Result<(), DcqlError> {
        if *self.exhausted {
            return Err(exhausted());
        }
        match self.remaining.checked_sub(units) {
            Some(remaining) => {
                *self.remaining = remaining;
                Ok(())
            }
            None => {
                *self.remaining = 0;
                *self.exhausted = true;
                Err(exhausted())
            }
        }
    }
}

/// Evaluate one authenticated format source without constructing a JSON DTO.
///
/// A complete claim-set alternative must match within this credential alone.
/// Authority hints, when supplied, are enforced against the adapter's independent
/// evidence with OR semantics. Use the same budget across a multi-document response.
/// The caller remains responsible for proof verification and deployment policy.
/// # Errors
/// Returns typed query, source or work-budget errors without credential data.
pub fn evaluate_credential_source<'a>(
    query: &'a CredentialQuery,
    source: &mut impl CredentialQuerySource,
    budget: &mut QueryEvaluationBudget,
) -> Result<Option<CredentialQuerySelection<'a>>, DcqlError> {
    match explain_credential_source_match(query, source, budget)? {
        CredentialSourceMatch::Matched(selection) => Ok(Some(selection)),
        CredentialSourceMatch::Unmatched(_) => Ok(None),
    }
}

/// The first unsatisfied class of constraint for a validated credential query.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CredentialMismatch {
    /// The credential uses a different format than the query.
    Format,
    /// The query requires a holder proof unavailable for this credential.
    HolderBinding,
    /// The credential's format-specific metadata falls outside the query.
    Metadata,
    /// The credential lacks an independently authenticated authority match.
    TrustedAuthority,
    /// No required claim selection is satisfied by this credential.
    Claims,
}

/// The same credential decision used to select disclosures, with a coarse
/// mismatch reason. A mismatch discloses no credential data.
pub enum CredentialSourceMatch<'a> {
    /// The credential satisfies the query with this disclosure selection.
    Matched(CredentialQuerySelection<'a>),
    /// The first unsatisfied class of constraints prevented selection.
    Unmatched(CredentialMismatch),
}

/// Explain a DCQL candidate decision using the normal evaluation budget and
/// authority checks. Invalid queries and provider failures remain errors.
pub fn explain_credential_source_match<'a>(
    query: &'a CredentialQuery,
    source: &mut impl CredentialQuerySource,
    budget: &mut QueryEvaluationBudget,
) -> Result<CredentialSourceMatch<'a>, DcqlError> {
    validate_credential_query(query)?;
    let mut work = QueryEvaluationWork {
        remaining: &mut budget.remaining,
        exhausted: &mut budget.exhausted,
    };
    work.charge(1)?;
    if query.format.as_str() != source.format() {
        return Ok(CredentialSourceMatch::Unmatched(CredentialMismatch::Format));
    }
    if query.require_cryptographic_holder_binding && !source.cryptographic_holder_binding() {
        return Ok(CredentialSourceMatch::Unmatched(
            CredentialMismatch::HolderBinding,
        ));
    }
    let metadata = source.matches_metadata(query, &mut work)?;
    work.charge(0)?;
    if !metadata {
        return Ok(CredentialSourceMatch::Unmatched(
            CredentialMismatch::Metadata,
        ));
    }
    if let Some(authorities) = query.trusted_authorities.as_ref() {
        if !crate::match_authority_source::matches(source, authorities, &mut work)? {
            return Ok(CredentialSourceMatch::Unmatched(
                CredentialMismatch::TrustedAuthority,
            ));
        }
    }
    let Some(claims) = query.claims.as_ref() else {
        return Ok(CredentialSourceMatch::Matched(CredentialQuerySelection {
            query,
            alternative: None,
        }));
    };
    let Some(alternatives) = query.claim_sets.as_ref() else {
        return all_claims_match(claims, |claim| matches_claim(source, claim, &mut work)).map(
            |matched| {
                if matched {
                    CredentialSourceMatch::Matched(CredentialQuerySelection {
                        query,
                        alternative: None,
                    })
                } else {
                    CredentialSourceMatch::Unmatched(CredentialMismatch::Claims)
                }
            },
        );
    };
    // Cache each claim's answer once: alternatives may share claims and must not
    // multiply source parsing, network evidence lookup, or protected projection.
    let mut matches = Zeroizing::new(Vec::new());
    matches
        .try_reserve_exact(claims.len())
        .map_err(|_| exhausted())?;
    for claim in claims {
        matches.push(u8::from(matches_claim(source, claim, &mut work)?));
    }
    let alternative =
        select_claim_alternative(alternatives.iter().map(|set| set.0.as_slice()), |id| {
            for (claim, matched) in claims.iter().zip(matches.iter()) {
                work.charge(1)?;
                if claim.id.as_ref() == Some(id) {
                    return Ok(*matched != 0);
                }
            }
            Err(DcqlError::new(DcqlErrorReason::UnknownReference))
        })?;
    Ok(match alternative {
        Some(ids) => CredentialSourceMatch::Matched(CredentialQuerySelection {
            query,
            alternative: Some(ids),
        }),
        None => CredentialSourceMatch::Unmatched(CredentialMismatch::Claims),
    })
}

fn matches_claim(
    source: &mut impl CredentialQuerySource,
    claim: &ClaimQuery,
    work: &mut QueryEvaluationWork<'_>,
) -> Result<bool, DcqlError> {
    work.charge(1)?;
    for component in claim.path.components() {
        work.charge(1)?;
        if let ClaimsPathComponent::Name(value) = component {
            work.charge(value.len())?;
        }
    }
    if let Some(values) = claim.values.as_ref() {
        for value in values {
            work.charge(1)?;
            if let ClaimValue::String(value) = value {
                work.charge(value.len())?;
            }
        }
    }
    let matched = source.matches_claim(claim, work)?;
    work.charge(0)?;
    Ok(matched)
}

#[cfg(test)]
#[path = "evaluate_source_tests.rs"]
mod tests;
