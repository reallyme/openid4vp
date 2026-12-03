// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{
    validate_mdoc_claim_requirements, validate_single_mdoc_document_type, MdocClaimEvidence,
    MdocClaimPath, MdocClaimRequirement,
};
use crate::{VerifierError, VerifierErrorReason};

// Include both a strict prefix and a case variant to exercise exact
// comparisons. The reference compares IDs independently of the strings.
const NAMES: [&str; 3] = ["a", "ab", "A"];

fn name_id() -> usize {
    let id: usize = kani::any();
    kani::assume(id < NAMES.len());
    id
}

#[kani::proof]
#[kani::unwind(6)]
fn mdoc_requires_one_document_of_the_exact_requested_type() {
    let expected = name_id();
    let documents = [name_id(), name_id()];
    let has_expected: bool = kani::any();
    let count: usize = kani::any();
    kani::assume(count <= documents.len());
    let actual = validate_single_mdoc_document_type(
        has_expected.then_some(NAMES[expected]),
        documents[..count].iter().map(|id| NAMES[*id]),
    );
    let accepted = has_expected && count == 1 && expected == documents[0];
    assert_eq!(
        actual.err().map(VerifierError::reason),
        (!accepted).then_some(VerifierErrorReason::VpTokenQueryMismatch)
    );
    kani::cover!(has_expected && count == 1 && actual.is_ok());
    kani::cover!(has_expected && count == 0 && actual.is_err());
    kani::cover!(has_expected && count == 2 && expected == documents[0] && actual.is_err());
    kani::cover!(
        has_expected && count == 1 && expected == 0 && documents[0] == 1 && actual.is_err()
    );
    kani::cover!(
        has_expected && count == 1 && expected == 0 && documents[0] == 2 && actual.is_err()
    );
    kani::cover!(!has_expected && count == 1 && actual.is_err());
}

#[derive(Clone, Copy, PartialEq, Eq, kani::Arbitrary)]
struct PathIds {
    namespace: bool,
    element: bool,
}

impl PathIds {
    fn path(self) -> MdocClaimPath<'static> {
        MdocClaimPath {
            namespace: if self.namespace { "a" } else { "ab" },
            element: if self.element { "x" } else { "X" },
        }
    }
}

#[kani::proof]
#[kani::unwind(8)]
fn mdoc_requires_each_complete_claim_path_on_the_verified_document() {
    let requested: [PathIds; 2] = kani::any();
    let disclosed: [PathIds; 2] = kani::any();
    let document_indices: [u8; 2] = kani::any();
    let valid_paths: [bool; 2] = kani::any();
    let value_constraints: [bool; 2] = kani::any();
    let has_claim_sets: bool = kani::any();
    let has_authorities: bool = kani::any();
    let request_count = usize::from(kani::any::<u8>());
    kani::assume(request_count <= requested.len());
    let disclosure_count = usize::from(kani::any::<u8>());
    kani::assume(disclosure_count <= disclosed.len());

    let requirements = [0, 1]
        .into_iter()
        .take(request_count)
        .map(|index| MdocClaimRequirement {
            path: valid_paths[index].then(|| requested[index].path()),
            has_value_constraints: value_constraints[index],
        });
    let disclosures = [0, 1]
        .into_iter()
        .take(disclosure_count)
        .map(|index| MdocClaimEvidence {
            document_index: usize::from(document_indices[index]),
            path: disclosed[index].path(),
        });
    let actual = validate_mdoc_claim_requirements(
        has_claim_sets,
        has_authorities,
        requirements,
        disclosures,
    );

    let at_document_zero = |row: usize, wanted| {
        disclosure_count > row && document_indices[row] == 0 && disclosed[row] == wanted
    };
    let path_exists = |wanted| at_document_zero(0, wanted) || at_document_zero(1, wanted);
    let first_present = valid_paths[0] && path_exists(requested[0]);
    let second_present = valid_paths[1] && path_exists(requested[1]);
    let accepted = !has_claim_sets
        && !has_authorities
        && (request_count == 0 || (first_present && !value_constraints[0]))
        && (request_count <= 1 || (second_present && !value_constraints[1]));
    assert_eq!(
        actual.err().map(VerifierError::reason),
        (!accepted).then_some(VerifierErrorReason::VpTokenQueryMismatch)
    );

    let supported = !has_claim_sets && !has_authorities;
    let presence_only = !value_constraints[0] && !value_constraints[1];
    kani::cover!(request_count == 2 && requested[0] != requested[1] && actual.is_ok());
    kani::cover!(request_count == 0 && disclosure_count == 0 && supported && actual.is_ok());
    kani::cover!(
        supported
            && presence_only
            && request_count == 2
            && first_present
            && !second_present
            && actual.is_err()
    );
    kani::cover!(
        supported
            && presence_only
            && request_count == 1
            && valid_paths[0]
            && disclosure_count == 1
            && requested[0] == disclosed[0]
            && document_indices[0] != 0
            && actual.is_err()
    );
    kani::cover!(
        supported
            && presence_only
            && request_count == 1
            && disclosure_count == 2
            && valid_paths[0]
            && document_indices[0] == 0
            && document_indices[1] == 0
            && requested[0].namespace == disclosed[0].namespace
            && requested[0].element != disclosed[0].element
            && requested[0].namespace != disclosed[1].namespace
            && requested[0].element == disclosed[1].element
            && actual.is_err()
    );
    kani::cover!(
        has_claim_sets
            && !has_authorities
            && request_count == 1
            && first_present
            && presence_only
            && actual.is_err()
    );
    kani::cover!(
        supported
            && request_count == 2
            && first_present
            && second_present
            && !value_constraints[0]
            && value_constraints[1]
            && actual.is_err()
    );
    kani::cover!(
        supported
            && presence_only
            && request_count == 1
            && !valid_paths[0]
            && path_exists(requested[0])
            && actual.is_err()
    );
}
