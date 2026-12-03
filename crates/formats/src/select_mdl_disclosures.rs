// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_mdoc::{decode_issuer_signed_item, MAX_MDOC_ISSUER_ELEMENTS};
use reallyme_openid4vp_dcql::{
    evaluate_credential_source, ClaimQuery, ClaimsPathComponent, CredentialFormat, CredentialQuery,
    QueryEvaluationBudget,
};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::mdoc::resolve_mdl_age::invalid_evidence;
use crate::mdoc::{
    IssuerNamespaceSelection, MdlAgeEvidence, MdocFormatError, MdocFormatErrorReason, VerifiedMdoc,
};

#[path = "match_mdl_claim_values.rs"]
mod values;

pub use values::matches_mdoc_claim_values;
use values::AuthenticatedMdlQuerySource;

const MDL_DOCTYPE: &str = "org.iso.18013.5.1.mDL";

/// Explicit set of actual issuer elements selected for one credential query.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SelectedMdlDisclosures {
    namespaces: Vec<IssuerNamespaceSelection>,
}

impl SelectedMdlDisclosures {
    /// Borrow the selected namespaces and identifiers for consent.
    #[must_use]
    pub fn namespaces(&self) -> &[IssuerNamespaceSelection] {
        &self.namespaces
    }

    /// Move the selected identifiers into the DeviceResponse builder.
    #[must_use]
    pub fn into_issuer_namespaces(mut self) -> Vec<IssuerNamespaceSelection> {
        core::mem::take(&mut self.namespaces)
    }
}

/// Whether an mdoc credential query addresses an ISO mDL age element.
pub fn requests_mdl_age_claim(query: &CredentialQuery) -> bool {
    is_mdl_query(query)
        && query.claims.iter().flatten().any(|claim| {
            path(claim).is_some_and(|(namespace, id)| MdlAgeEvidence::is_age_element(namespace, id))
        })
}

/// Evaluate an mDL credential query against an issuer-authenticated document.
///
/// Returns the actual element identifiers for the SSI DeviceResponse builder.
/// Wrap the resulting namespaces in Some when building the response, including
/// when they are empty. The separate selection type prevents passing a failed
/// match directly as the builder's default of full disclosure. The caller
/// still authorizes disclosure and authenticates the active DeviceResponse.
pub fn select_mdl_disclosures(
    document: &VerifiedMdoc,
    query: &CredentialQuery,
) -> Result<Option<SelectedMdlDisclosures>, MdocFormatError> {
    let Some(mut source) = source_for_query(document, query)? else {
        return Ok(None);
    };
    let mut budget = QueryEvaluationBudget::new();
    let Some(selection) = evaluate_credential_source(query, &mut source, &mut budget)
        .map_err(|_| query_mismatch())?
    else {
        return Ok(None);
    };

    let mut included = Zeroizing::new([false; MAX_MDOC_ISSUER_ELEMENTS]);
    let mut namespaces: Vec<IssuerNamespaceSelection> = Vec::new();
    for claim in selection.claims() {
        let (index, element) = source.resolve(claim)?.ok_or_else(query_mismatch)?;
        let seen = included.get_mut(index).ok_or_else(query_mismatch)?;
        if *seen {
            continue;
        }
        *seen = true;
        match namespaces
            .iter_mut()
            .find(|entry| entry.namespace == element.namespace)
        {
            Some(entry) => entry.element_identifiers.push(element.identifier.clone()),
            None => namespaces.push(IssuerNamespaceSelection {
                namespace: element.namespace.to_owned(),
                element_identifiers: vec![element.identifier.clone()],
            }),
        }
    }
    Ok(Some(SelectedMdlDisclosures { namespaces }))
}

pub(super) fn matches_mdl_query(
    document: &VerifiedMdoc,
    query: &CredentialQuery,
) -> Result<bool, MdocFormatError> {
    let Some(mut source) = source_for_query(document, query)? else {
        return Ok(false);
    };
    let mut budget = QueryEvaluationBudget::new();
    evaluate_credential_source(query, &mut source, &mut budget)
        .map(|selection| selection.is_some())
        .map_err(|_| query_mismatch())
}

fn source_for_query<'a>(
    document: &'a VerifiedMdoc,
    query: &CredentialQuery,
) -> Result<Option<AuthenticatedMdlQuerySource<'a>>, MdocFormatError> {
    if document.doc_type() != MDL_DOCTYPE || !is_mdl_query(query) {
        return Ok(None);
    }

    let mut elements = Vec::<DisclosedElement<'_>>::new();
    let mut values = Zeroizing::new(Vec::new());
    let mut age = MdlAgeEvidence::default();
    for (namespace, items) in document.namespaces().into_iter().flatten() {
        for tagged in items {
            if elements.len() >= MAX_MDOC_ISSUER_ELEMENTS {
                return Err(invalid_evidence());
            }
            let mut item = decode_issuer_signed_item(tagged).map_err(|_| invalid_evidence())?;
            if elements.iter().any(|element| {
                element.namespace == namespace && element.identifier == item.element_identifier
            }) {
                return Err(invalid_evidence());
            }
            age.record(
                namespace,
                &item.element_identifier,
                &item.element_value_cbor,
                elements.len(),
            )?;
            elements.push(DisclosedElement {
                namespace,
                identifier: item.element_identifier.clone(),
            });
            // The value index is established alongside the selected identifier.
            // Moving the decoder's allocation keeps failure paths protected.
            values.push(core::mem::take(&mut item.element_value_cbor));
        }
    }
    Ok(Some(AuthenticatedMdlQuerySource {
        selection: MdlQuerySource { elements, age },
        values,
    }))
}

fn is_mdl_query(query: &CredentialQuery) -> bool {
    query.format.as_str() == CredentialFormat::MSO_MDOC
        && query
            .meta
            .get("doctype_value")
            .and_then(serde_json::Value::as_str)
            == Some(MDL_DOCTYPE)
}

fn path(claim: &ClaimQuery) -> Option<(&str, &str)> {
    let [ClaimsPathComponent::Name(namespace), ClaimsPathComponent::Name(identifier)] =
        claim.path.components()
    else {
        return None;
    };
    Some((namespace, identifier))
}

#[derive(Zeroize, ZeroizeOnDrop)]
struct DisclosedElement<'a> {
    #[zeroize(skip)]
    namespace: &'a str,
    identifier: String,
}

#[derive(Zeroize, ZeroizeOnDrop)]
struct MdlQuerySource<'a> {
    elements: Vec<DisclosedElement<'a>>,
    age: MdlAgeEvidence,
}

impl MdlQuerySource<'_> {
    fn resolve(
        &self,
        claim: &ClaimQuery,
    ) -> Result<Option<(usize, &DisclosedElement<'_>)>, MdocFormatError> {
        let Some((namespace, identifier)) = path(claim) else {
            return Ok(None);
        };
        if MdlAgeEvidence::is_age_element(namespace, identifier) {
            return self
                .age
                .resolve(identifier)?
                .map(|index| {
                    self.elements
                        .get(index)
                        .map(|element| (index, element))
                        .ok_or_else(invalid_evidence)
                })
                .transpose();
        }
        Ok(self.elements.iter().enumerate().find(|(_, element)| {
            element.namespace == namespace && element.identifier == identifier
        }))
    }
}

pub(super) const fn query_mismatch() -> MdocFormatError {
    MdocFormatError::new(MdocFormatErrorReason::QueryMismatch)
}

#[cfg(test)]
#[path = "select_mdl_disclosures_tests.rs"]
mod tests;
