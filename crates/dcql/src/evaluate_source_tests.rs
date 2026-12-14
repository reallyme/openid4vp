// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

#![allow(
    clippy::unwrap_used,
    reason = "synthetic query invariants in focused tests"
)]
use super::{evaluate_credential_source, explain_credential_source_match};
use crate::{
    ClaimQuery, ClaimSet, ClaimValue, ClaimsPath, ClaimsPathComponent, CredentialFormat,
    CredentialMismatch, CredentialQuery, CredentialQuerySource, CredentialSourceMatch, DcqlError,
    DcqlErrorReason, QueryEvaluationBudget, QueryEvaluationWork, QueryId, TrustedAuthority,
    TrustedAuthorityQuery,
};

struct Source<'a> {
    attributes: &'a [&'a str],
    format: &'static str,
    holder_binding: bool,
    trusted: bool,
    calls: usize,
    error: bool,
    overdraw: bool,
}
impl<'a> Source<'a> {
    fn new(attributes: &'a [&'a str]) -> Self {
        Self {
            attributes,
            format: "mso_mdoc",
            holder_binding: true,
            trusted: false,
            calls: 0,
            error: false,
            overdraw: false,
        }
    }
}
impl CredentialQuerySource for Source<'_> {
    fn format(&self) -> &str {
        self.format
    }
    fn cryptographic_holder_binding(&self) -> bool {
        self.holder_binding
    }
    fn matches_metadata(
        &mut self,
        query: &CredentialQuery,
        work: &mut QueryEvaluationWork<'_>,
    ) -> Result<bool, DcqlError> {
        work.charge(1)?;
        Ok(query.meta.get("doctype_value").and_then(|v| v.as_str()) == Some("example.document"))
    }
    fn matches_trusted_authority(
        &mut self,
        _: TrustedAuthority<'_>,
        work: &mut QueryEvaluationWork<'_>,
    ) -> Result<bool, DcqlError> {
        work.charge(1)?;
        Ok(self.trusted)
    }
    fn matches_claim(
        &mut self,
        claim: &ClaimQuery,
        work: &mut QueryEvaluationWork<'_>,
    ) -> Result<bool, DcqlError> {
        self.calls += 1;
        if self.error {
            return Err(DcqlError::new(DcqlErrorReason::InvalidClaimValue));
        }
        if self.overdraw {
            // A source cannot turn budget exhaustion into acceptance by catching it.
            let _ = work.charge(usize::MAX);
            return Ok(true);
        }
        let Some(ClaimsPathComponent::Name(name)) = claim.path.components().get(1) else {
            return Ok(false);
        };
        for candidate in self.attributes {
            work.charge(candidate.len())?;
        }
        let present = self.attributes.contains(&name.as_str());
        Ok(present
            && claim
                .values
                .as_ref()
                .is_none_or(|v| v.contains(&ClaimValue::Boolean(true))))
    }
}
fn query() -> CredentialQuery {
    let mut query = CredentialQuery {
        id: QueryId::parse("document").unwrap(),
        format: CredentialFormat::new("mso_mdoc".into()).unwrap(),
        multiple: false,
        meta: Default::default(),
        trusted_authorities: None,
        require_cryptographic_holder_binding: true,
        claims: Some(vec![claim("name"), claim("age")]),
        claim_sets: None,
    };
    query
        .meta
        .insert("doctype_value".into(), "example.document".into());
    query
}
fn claim(name: &str) -> ClaimQuery {
    ClaimQuery {
        id: Some(QueryId::parse(name).unwrap()),
        path: ClaimsPath(vec![
            ClaimsPathComponent::Name("example.namespace".into()),
            ClaimsPathComponent::Name(name.into()),
        ]),
        values: None,
        intent_to_retain: Some(false),
    }
}
fn ids(names: &[&str]) -> ClaimSet {
    ClaimSet(names.iter().map(|n| QueryId::parse(n).unwrap()).collect())
}

#[test]
fn explains_the_same_match_and_claim_selection_as_evaluation() {
    let mut q = query();
    q.claim_sets = Some(vec![ids(&["name", "age"]), ids(&["age"])]);
    let outcome = explain_credential_source_match(
        &q,
        &mut Source::new(&["age"]),
        &mut QueryEvaluationBudget::new(),
    )
    .unwrap();
    assert!(matches!(&outcome, CredentialSourceMatch::Matched(_)));
    let CredentialSourceMatch::Matched(selection) = outcome else {
        return;
    };
    let normal = evaluate_credential_source(
        &q,
        &mut Source::new(&["age"]),
        &mut QueryEvaluationBudget::new(),
    )
    .unwrap()
    .unwrap();
    assert_eq!(selection.claims().count(), 1);
    assert!(selection.claims().eq(normal.claims()));
}

#[test]
fn explains_mismatches_without_evaluating_claims_after_an_earlier_failure() {
    let mut q = query();
    let mut source = Source::new(&["name"]);
    source.format = "dc+sd-jwt";
    assert_mismatch_before_claim_access(&q, &mut source, CredentialMismatch::Format);
    source.format = "mso_mdoc";
    source.holder_binding = false;
    assert_mismatch_before_claim_access(&q, &mut source, CredentialMismatch::HolderBinding);
    source.holder_binding = true;
    q.meta
        .insert("doctype_value".into(), "another.document".into());
    assert_mismatch_before_claim_access(&q, &mut source, CredentialMismatch::Metadata);
    q = query();
    q.trusted_authorities = Some(vec![TrustedAuthorityQuery {
        authority_type: "aki".into(),
        values: vec!["AQ".into()],
    }]);
    assert_mismatch_before_claim_access(&q, &mut source, CredentialMismatch::TrustedAuthority);
}

fn assert_mismatch_before_claim_access(
    query: &CredentialQuery,
    source: &mut Source<'_>,
    expected: CredentialMismatch,
) {
    let outcome =
        explain_credential_source_match(query, source, &mut QueryEvaluationBudget::new()).unwrap();
    assert!(matches!(outcome, CredentialSourceMatch::Unmatched(reason) if reason == expected));
    assert_eq!(source.calls, 0);
}

#[test]
fn explains_unsatisfied_claims_and_preserves_invalid_query_errors() {
    let mut q = query();
    let mut source = Source::new(&["name"]);
    let outcome =
        explain_credential_source_match(&q, &mut source, &mut QueryEvaluationBudget::new())
            .unwrap();
    assert!(matches!(
        outcome,
        CredentialSourceMatch::Unmatched(CredentialMismatch::Claims)
    ));

    q.claims.as_mut().unwrap()[0].path.0.clear();
    assert_eq!(
        explain_credential_source_match(&q, &mut source, &mut QueryEvaluationBudget::new())
            .err()
            .map(DcqlError::reason),
        Some(DcqlErrorReason::InvalidClaimsPath),
    );
}

#[test]
fn an_omitted_claims_query_never_selects_optional_attributes() {
    let mut q = query();
    q.claims = None;
    let mut s = Source::new(&["name", "age"]);
    let selected = evaluate_credential_source(&q, &mut s, &mut QueryEvaluationBudget::new())
        .unwrap()
        .unwrap();
    assert_eq!(selected.claims().count(), 0);
    assert_eq!(s.calls, 0);
}
#[test]
fn all_claims_are_required_without_alternatives() {
    let q = query();
    assert!(evaluate_credential_source(
        &q,
        &mut Source::new(&["name"]),
        &mut QueryEvaluationBudget::new()
    )
    .unwrap()
    .is_none());
    let mut source = Source::new(&["name", "age"]);
    let matched = evaluate_credential_source(&q, &mut source, &mut QueryEvaluationBudget::new())
        .unwrap()
        .unwrap();
    assert_eq!(matched.claims().count(), 2);
}
#[test]
fn a_later_complete_alternative_is_accepted_and_only_its_claims_selected() {
    let mut q = query();
    q.claim_sets = Some(vec![ids(&["name", "age"]), ids(&["age"])]);
    let mut source = Source::new(&["age"]);
    let selected = evaluate_credential_source(&q, &mut source, &mut QueryEvaluationBudget::new())
        .unwrap()
        .unwrap();
    assert_eq!(
        selected
            .claims()
            .map(|c| c.id.as_ref().unwrap().as_str())
            .collect::<Vec<_>>(),
        vec!["age"]
    );
    assert_eq!(source.calls, 2);
}
#[test]
fn preference_order_is_preserved_without_repeated_source_evaluation() {
    let mut q = query();
    q.claim_sets = Some(vec![ids(&["age"]), ids(&["name"]), ids(&["age", "name"])]);
    let mut source = Source::new(&["name", "age"]);
    let selected = evaluate_credential_source(&q, &mut source, &mut QueryEvaluationBudget::new())
        .unwrap()
        .unwrap();
    assert_eq!(
        selected
            .claims()
            .next()
            .unwrap()
            .id
            .as_ref()
            .unwrap()
            .as_str(),
        "age"
    );
    assert_eq!(source.calls, 2);
}
#[test]
fn incomplete_alternatives_cannot_be_stitched_across_credentials() {
    let mut q = query();
    q.claim_sets = Some(vec![ids(&["name", "age"])]);
    let mut budget = QueryEvaluationBudget::new();
    for names in [["name"], ["age"]] {
        assert!(
            evaluate_credential_source(&q, &mut Source::new(&names), &mut budget)
                .unwrap()
                .is_none()
        );
    }
}
#[test]
fn a_nonmatching_optional_value_does_not_reject_another_complete_alternative() {
    let mut q = query();
    q.claim_sets = Some(vec![ids(&["name"]), ids(&["age"])]);
    q.claims.as_mut().unwrap()[0].values = Some(vec![ClaimValue::String("different type".into())]);
    let mut source = Source::new(&["name", "age"]);
    let selection = evaluate_credential_source(&q, &mut source, &mut QueryEvaluationBudget::new())
        .unwrap()
        .unwrap();
    assert_eq!(
        selection
            .claims()
            .next()
            .unwrap()
            .id
            .as_ref()
            .unwrap()
            .as_str(),
        "age"
    );
}
#[test]
fn unknown_references_and_duplicate_ids_fail_before_source_access() {
    for duplicate in [false, true] {
        let mut q = query();
        q.claim_sets = Some(vec![ids(&["missing"])]);
        if duplicate {
            q.claims.as_mut().unwrap()[1].id = Some(QueryId::parse("name").unwrap());
        }
        let mut source = Source::new(&["name", "age"]);
        assert_eq!(
            evaluate_credential_source(&q, &mut source, &mut QueryEvaluationBudget::new())
                .err()
                .unwrap()
                .reason(),
            if duplicate {
                DcqlErrorReason::DuplicateIdentifier
            } else {
                DcqlErrorReason::UnknownReference
            }
        );
        assert_eq!(source.calls, 0);
    }
}
#[test]
fn authority_hints_require_independently_available_evidence() {
    let mut q = query();
    q.claims = None;
    q.trusted_authorities = Some(vec![TrustedAuthorityQuery {
        authority_type: "aki".into(),
        values: vec!["AQ".into()],
    }]);
    let mut source = Source::new(&[]);
    assert!(
        evaluate_credential_source(&q, &mut source, &mut QueryEvaluationBudget::new())
            .unwrap()
            .is_none()
    );
    source.trusted = true;
    assert!(
        evaluate_credential_source(&q, &mut source, &mut QueryEvaluationBudget::new())
            .unwrap()
            .is_some()
    );
}
#[test]
fn provider_failures_propagate_and_no_selection_escapes() {
    let q = query();
    let mut source = Source::new(&["name", "age"]);
    source.error = true;
    assert_eq!(
        evaluate_credential_source(&q, &mut source, &mut QueryEvaluationBudget::new())
            .err()
            .unwrap()
            .reason(),
        DcqlErrorReason::InvalidClaimValue
    );
}
#[test]
fn budget_exhaustion_is_response_wide_and_cannot_be_swallowed_by_sources() {
    let q = query();
    let mut source = Source::new(&["name", "age"]);
    let mut budget = QueryEvaluationBudget::with_limit(1).unwrap();
    assert_eq!(
        evaluate_credential_source(&q, &mut source, &mut budget)
            .err()
            .unwrap()
            .reason(),
        DcqlErrorReason::QueryTooLarge
    );
    source.overdraw = true;
    assert_eq!(
        evaluate_credential_source(&q, &mut source, &mut QueryEvaluationBudget::new())
            .err()
            .unwrap()
            .reason(),
        DcqlErrorReason::QueryTooLarge
    );
    assert!(evaluate_credential_source(&q, &mut source, &mut budget).is_err());
    assert!(QueryEvaluationBudget::with_limit(usize::MAX).is_err());
}

#[test]
fn malformed_later_aki_is_rejected_before_any_credential_source_callback() {
    let mut q = query();
    q.claims = None;
    q.trusted_authorities = Some(vec![TrustedAuthorityQuery {
        authority_type: "aki".into(),
        values: vec!["AQ".into(), "AQ==".into()],
    }]);
    let mut source = Source::new(&[]);
    source.trusted = true;
    assert_eq!(
        evaluate_credential_source(&q, &mut source, &mut QueryEvaluationBudget::new())
            .err()
            .unwrap()
            .reason(),
        DcqlErrorReason::InvalidIdentifier
    );
    assert_eq!(source.calls, 0);
}
