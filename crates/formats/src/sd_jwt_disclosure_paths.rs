// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::{collections::HashMap, sync::Arc};

use reallyme_openid4vp_dcql::{ClaimsPath, ClaimsPathComponent};
use reallyme_sd_jwt::{SdJwtDisclosurePathComponent, VerifiedSdJwt};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use super::{SdJwtFormatError, SdJwtFormatErrorReason};

/// How a value at an exact SD-JWT path entered the verified claim tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SdJwtClaimOrigin {
    /// The value was visible in the original issuer-signed payload.
    IssuerCleartext,
    /// A verified digest directly authenticated the disclosure at this path.
    DirectDisclosure,
    /// The value was carried by a verified disclosure of an ancestor.
    AncestorDisclosure,
}

#[derive(Clone, PartialEq, Eq)]
enum PathStep {
    Name(Arc<Zeroizing<String>>),
    Index(usize),
}

impl Zeroize for PathStep {
    fn zeroize(&mut self) {
        match self {
            // Dropping the final shared reference wipes the key buffer.
            Self::Name(_) => *self = Self::Index(0),
            Self::Index(index) => index.zeroize(),
        }
    }
}

/// Paths of digest-authenticated disclosures in the RFC 9901 processed tree.
/// The verification result retains coordinates without duplicating claim values.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct VerifiedSdJwtDisclosurePaths(Vec<Vec<PathStep>>);

impl VerifiedSdJwtDisclosurePaths {
    pub(super) fn from_verified(envelope: &VerifiedSdJwt) -> Result<Self, SdJwtFormatError> {
        // Multiple direct disclosures can share a large ancestor key. Copy
        // that key once while leaving all values in the authenticated tree.
        let mut names = HashMap::new();
        let paths = envelope
            .authenticated_disclosures()
            .map(|disclosure| {
                disclosure
                    .path()
                    .map(|component| match component {
                        SdJwtDisclosurePathComponent::Name(name) => Ok(PathStep::Name(Arc::clone(
                            names
                                .entry(name)
                                .or_insert_with(|| Arc::new(Zeroizing::new(name.to_owned()))),
                        ))),
                        SdJwtDisclosurePathComponent::Index(index) => Ok(PathStep::Index(index)),
                        _ => Err(SdJwtFormatError::new(
                            SdJwtFormatErrorReason::InvalidPresentation,
                        )),
                    })
                    .collect()
            })
            .collect::<Result<_, _>>()?;
        Ok(Self(paths))
    }

    /// Classify a known-present path in the same resolved payload.
    /// Empty paths and wildcards have no exact origin.
    #[must_use]
    pub fn origin_of_present_claim(&self, path: &ClaimsPath) -> Option<SdJwtClaimOrigin> {
        let query_path = path.components();
        if query_path.is_empty()
            || query_path
                .iter()
                .any(|component| matches!(component, ClaimsPathComponent::All))
        {
            return None;
        }
        let nearest_disclosure =
            self.0
                .iter()
                .filter(|disclosed| {
                    disclosed.len() <= query_path.len()
                        && disclosed.iter().zip(query_path).all(|(left, right)| {
                            match (left, right) {
                                (PathStep::Name(left), ClaimsPathComponent::Name(right)) => {
                                    left.as_str() == right
                                }
                                (PathStep::Index(left), ClaimsPathComponent::Index(right)) => {
                                    usize::try_from(*right).is_ok_and(|index| index == *left)
                                }
                                _ => false,
                            }
                        })
                })
                .map(Vec::len)
                .max();

        Some(match nearest_disclosure {
            Some(depth) if depth == query_path.len() => SdJwtClaimOrigin::DirectDisclosure,
            Some(_) => SdJwtClaimOrigin::AncestorDisclosure,
            None => SdJwtClaimOrigin::IssuerCleartext,
        })
    }
}
