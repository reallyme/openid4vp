// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{ClaimQuery, CredentialQuery, DcqlError, QueryId};

/// Trusted format adapter over one credential. This interface carries no wire
/// DTO or JSON credential tree. The caller must authenticate proofs and issuer
/// trust before using a successful semantic match to authorize a presentation.
pub trait CredentialQuerySource {
    /// Actual credential format, independent of the request.
    fn format(&self) -> &str;
    /// Whether the caller verified the credential's actual holder proof.
    fn cryptographic_holder_binding(&self) -> bool;
    /// Match format-owned metadata, charging any content traversal to `work`.
    fn matches_metadata(
        &mut self,
        query: &CredentialQuery,
        work: &mut QueryEvaluationWork<'_>,
    ) -> Result<bool, DcqlError>;
    /// Resolve this exact claim's path and value constraints in this credential.
    /// Charge source traversal and value comparisons to the shared budget.
    fn matches_claim(
        &mut self,
        claim: &ClaimQuery,
        work: &mut QueryEvaluationWork<'_>,
    ) -> Result<bool, DcqlError>;
    /// Match one authority alternative against independently authenticated
    /// evidence. OpenID4VP 1.0 §6.1.1 makes these selection hints; enforcing them
    /// must never substitute for issuer trust. Missing evidence does not match.
    fn matches_trusted_authority(
        &mut self,
        _authority: TrustedAuthority<'_>,
        _work: &mut QueryEvaluationWork<'_>,
    ) -> Result<bool, DcqlError> {
        Ok(false)
    }
}

/// One budget can span every credential in a response. Its private counter is
/// shared with borrowed callback capabilities that cannot replenish it.
pub struct QueryEvaluationBudget {
    pub(crate) remaining: usize,
    pub(crate) exhausted: bool,
}

/// Borrowed work capability. Only the engine can construct it; callbacks may
/// charge work but cannot construct or replace it with a fresh counter.
pub struct QueryEvaluationWork<'a> {
    pub(crate) remaining: &'a mut usize,
    pub(crate) exhausted: &'a mut bool,
}

/// Borrowed semantic selection for the exact validated query. It is not an
/// issuer-trust or cryptographic receipt and owns no credential data.
pub struct CredentialQuerySelection<'a> {
    pub(crate) query: &'a CredentialQuery,
    pub(crate) alternative: Option<&'a [QueryId]>,
}

impl CredentialQuerySelection<'_> {
    /// Iterate only the claims in the complete selected alternative. An omitted
    /// `claims` parameter yields none, per OpenID4VP 1.0 §6.4.1.
    pub fn claims(&self) -> impl Iterator<Item = &ClaimQuery> {
        self.query.claims.iter().flatten().filter(|claim| {
            self.alternative
                .is_none_or(|ids| claim.id.as_ref().is_some_and(|id| ids.contains(id)))
        })
    }
}

/// One validated authority-selection value. This is request metadata, never
/// evidence that a credential actually belongs to the authority.
pub enum TrustedAuthority<'a> {
    /// Raw decoded certificate authority key identifier from the request.
    AuthorityKeyIdentifier(&'a [u8]),
    /// Requested ETSI trust-list identifier; authenticate the actual list/cascade.
    EtsiTrustedList(&'a str),
    /// Requested federation entity; authenticate a path containing this entity.
    OpenIdFederation(&'a str),
}
