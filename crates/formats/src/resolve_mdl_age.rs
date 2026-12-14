// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use zeroize::{Zeroize, ZeroizeOnDrop};

use super::{MdocFormatError, MdocFormatErrorReason};

const MDL_NAMESPACE: &str = "org.iso.18013.5.1";
const AGE_PREFIX: &str = "age_over_";
const CBOR_FALSE: u8 = 0xf4;
const CBOR_TRUE: u8 = 0xf5;
const THRESHOLD_COUNT: usize = 100;

#[derive(Zeroize, ZeroizeOnDrop)]
struct AgeElement {
    index: usize,
    answer: bool,
}

/// Bounded ISO mDL age interpretation for one authenticated document.
///
/// Record only issuer-authenticated elements from the same mDL. The supplied
/// indices identify the caller's original elements. This type evaluates age
/// evidence and does not establish issuer trust or authenticate a document.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct MdlAgeEvidence {
    elements: [Option<AgeElement>; THRESHOLD_COUNT],
    highest_true: Option<u8>,
    lowest_false: Option<u8>,
    invalid: bool,
}

impl Default for MdlAgeEvidence {
    fn default() -> Self {
        Self {
            elements: core::array::from_fn(|_| None),
            highest_true: None,
            lowest_false: None,
            invalid: false,
        }
    }
}

impl MdlAgeEvidence {
    /// Upper bound for the work needed to resolve one age request.
    pub const MAX_RESOLUTION_WORK: usize = THRESHOLD_COUNT;

    /// Identify the reserved ISO age name family, including malformed spellings.
    pub fn is_age_element(namespace: &str, identifier: &str) -> bool {
        namespace == MDL_NAMESPACE && identifier.starts_with(AGE_PREFIX)
    }

    /// Record an original issuer element and return whether it is an age assertion.
    ///
    /// Malformed, duplicate, or contradictory age assertions invalidate the
    /// evidence so the caller cannot accidentally select a partial result.
    pub fn record(
        &mut self,
        namespace: &str,
        identifier: &str,
        value_cbor: &[u8],
        index: usize,
    ) -> Result<bool, MdocFormatError> {
        if self.invalid {
            return Err(invalid_evidence());
        }
        if !Self::is_age_element(namespace, identifier) {
            return Ok(false);
        }
        let result = self.record_age(identifier, value_cbor, index);
        self.invalid = result.is_err();
        result.map(|()| true)
    }

    fn record_age(
        &mut self,
        identifier: &str,
        value_cbor: &[u8],
        index: usize,
    ) -> Result<(), MdocFormatError> {
        let threshold = age_threshold(identifier).ok_or_else(invalid_evidence)?;
        let answer = match value_cbor {
            [CBOR_TRUE] => true,
            [CBOR_FALSE] => false,
            _ => return Err(invalid_evidence()),
        };
        let slot = self
            .elements
            .get_mut(usize::from(threshold))
            .filter(|entry| entry.is_none())
            .ok_or_else(invalid_evidence)?;
        *slot = Some(AgeElement { index, answer });
        if answer {
            self.highest_true = Some(
                self.highest_true
                    .map_or(threshold, |old| old.max(threshold)),
            );
        } else {
            self.lowest_false = Some(
                self.lowest_false
                    .map_or(threshold, |old| old.min(threshold)),
            );
        }
        if self
            .highest_true
            .zip(self.lowest_false)
            .is_some_and(|(yes, no)| yes >= no)
        {
            return Err(invalid_evidence());
        }
        Ok(())
    }

    /// Resolve an exact assertion or the nearest eligible ISO substitute.
    ///
    /// The caller must compare any DCQL value filter with the selected original
    /// element. A failed exact value comparison cannot reopen substitution.
    pub fn resolve(&self, identifier: &str) -> Result<Option<usize>, MdocFormatError> {
        if self.invalid {
            return Err(invalid_evidence());
        }
        let Some(threshold) = age_threshold(identifier) else {
            return Ok(None);
        };
        let requested = usize::from(threshold);
        let (lower, exact_and_higher) = self
            .elements
            .split_at_checked(requested)
            .ok_or_else(invalid_evidence)?;
        let Some((exact, higher)) = exact_and_higher.split_first() else {
            return Err(invalid_evidence());
        };
        // ISO 18013-5 section 7.2.5 prefers the nearest true at or above the
        // request, then the nearest false at or below. Exact claims take
        // precedence under the OpenID4VP claim selection rule.
        Ok(exact
            .as_ref()
            .or_else(|| higher.iter().flatten().find(|entry| entry.answer))
            .or_else(|| lower.iter().rev().flatten().find(|entry| !entry.answer))
            .map(|entry| entry.index))
    }
}

fn age_threshold(identifier: &str) -> Option<u8> {
    let digits = identifier.strip_prefix(AGE_PREFIX)?;
    if digits.len() != 2 || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    digits
        .parse()
        .ok()
        .filter(|value| usize::from(*value) < THRESHOLD_COUNT)
}

pub(super) const fn invalid_evidence() -> MdocFormatError {
    MdocFormatError::new(MdocFormatErrorReason::InvalidIssuerAuthentication)
}
