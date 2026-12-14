// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_codec::cbor::general::{frame_exact, LengthPolicy, Limits, MajorType};
use reallyme_mdoc::decode_mdoc_data_element_json;
use reallyme_openid4vp_dcql::{
    ClaimQuery, ClaimValue, CredentialFormat, CredentialQuery, CredentialQuerySource, DcqlError,
    DcqlErrorReason, QueryEvaluationWork,
};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use super::{is_mdl_query, path, DisclosedElement, MdlAgeEvidence, MdlQuerySource};
use crate::mdoc::MdocFormatError;

/// Retain each authenticated value with the selection index that identifies it.
/// CBOR remains owned by a wiping buffer; all semantic inspection is borrowed.
#[derive(Zeroize, ZeroizeOnDrop)]
pub(super) struct AuthenticatedMdlQuerySource<'a> {
    pub(super) selection: MdlQuerySource<'a>,
    pub(super) values: Zeroizing<Vec<Vec<u8>>>,
}

impl AuthenticatedMdlQuerySource<'_> {
    pub(super) fn resolve(
        &self,
        claim: &ClaimQuery,
    ) -> Result<Option<(usize, &DisclosedElement<'_>)>, MdocFormatError> {
        self.selection.resolve(claim)
    }
}

impl CredentialQuerySource for AuthenticatedMdlQuerySource<'_> {
    fn format(&self) -> &str {
        CredentialFormat::MSO_MDOC
    }
    fn cryptographic_holder_binding(&self) -> bool {
        true
    }
    fn matches_metadata(
        &mut self,
        query: &CredentialQuery,
        _work: &mut QueryEvaluationWork<'_>,
    ) -> Result<bool, DcqlError> {
        Ok(is_mdl_query(query))
    }
    fn matches_claim(
        &mut self,
        claim: &ClaimQuery,
        work: &mut QueryEvaluationWork<'_>,
    ) -> Result<bool, DcqlError> {
        if path(claim).is_some_and(|(ns, id)| MdlAgeEvidence::is_age_element(ns, id)) {
            work.charge(MdlAgeEvidence::MAX_RESOLUTION_WORK)?;
        } else {
            work.charge(self.selection.elements.len())?;
        }
        let Some((index, _)) = self
            .resolve(claim)
            .map_err(|_| DcqlError::new(DcqlErrorReason::InvalidCredentialMetadata))?
        else {
            return Ok(false);
        };
        let Some(expected) = claim.values.as_ref() else {
            return Ok(true);
        };
        let Some(bytes) = self.values.get(index) else {
            return Ok(false);
        };
        matches_mdoc_claim_values(bytes, expected, work)
    }
}

/// Compare an authenticated mdoc value with the DCQL primitive value domain.
///
/// CBOR framing and budget failures are handled before inspecting the value.
/// The mdoc projection defines the JSON representation of supported primitives,
/// including the base64url representation of an untagged byte string.
pub fn matches_mdoc_claim_values(
    bytes: &[u8],
    expected: &[ClaimValue],
    work: &mut QueryEvaluationWork<'_>,
) -> Result<bool, DcqlError> {
    work.charge(bytes.len())?;
    let Ok(item) = frame_exact(bytes, Limits::default(), LengthPolicy::DefiniteOnly) else {
        return Ok(false);
    };
    // The DCQL value domain has no collections. Do not allocate a projected
    // tree or strip a tag whose semantics we have not established for matching.
    if matches!(
        item.header().major_type(),
        MajorType::Array | MajorType::Map | MajorType::Tag
    ) {
        return Ok(false);
    }
    let Ok(projected) = decode_mdoc_data_element_json(bytes) else {
        return Ok(false);
    };
    for value in expected {
        work.charge(1)?;
        if let ClaimValue::String(expected) = value {
            work.charge(expected.len())?;
        }
        if value.matches_json(projected.as_value()) {
            return Ok(true);
        }
    }
    Ok(false)
}

#[cfg(test)]
#[path = "match_mdl_claim_values_tests.rs"]
mod tests;
