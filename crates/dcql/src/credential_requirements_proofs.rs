// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{
    all_claims_match, claim_values_match, evaluate_credential_requirements,
    select_claim_alternative, CredentialConstraints,
};
use crate::{ClaimValue, CredentialFormat, DcqlError, DcqlErrorReason};
use serde_json::Value as JsonValue;

#[derive(PartialEq, kani::Arbitrary)]
enum ClaimMode {
    Unconstrained,
    AllRequired,
    Alternatives,
}

#[kani::proof]
#[kani::unwind(14)]
fn sd_jwt_matching_requires_format_holder_binding_type_and_claims() {
    let sd_jwt_requested: bool = kani::any();
    let holder_binding_required: bool = kani::any();
    let issuer_bound: bool = kani::any();
    let authority_required: bool = kani::any();
    let type_matches: bool = kani::any();
    let matches: [bool; 3] = kani::any();
    let claim_mode: ClaimMode = kani::any();
    let mut work = 100;
    let actual = evaluate_credential_requirements(
        CredentialConstraints {
            format: if sd_jwt_requested {
                CredentialFormat::DC_SD_JWT
            } else {
                CredentialFormat::MSO_MDOC
            },
            holder_binding: holder_binding_required,
        },
        CredentialConstraints {
            format: CredentialFormat::DC_SD_JWT,
            holder_binding: issuer_bound,
        },
        authority_required,
        &mut work,
        |_| Ok(type_matches),
        |_| match claim_mode {
            ClaimMode::Unconstrained => Ok(Some(())),
            ClaimMode::AllRequired => all_claims_match(&matches, |matched| Ok(*matched))
                .map(|matched| matched.then_some(())),
            ClaimMode::Alternatives => {
                let pair = [matches[0], matches[1]];
                let single = [matches[2]];
                select_claim_alternative([pair.as_slice(), single.as_slice()], |matched| {
                    Ok(*matched)
                })
                .map(|matched| matched.map(|_| ()))
            }
        },
    );
    let claims_match = match claim_mode {
        ClaimMode::Unconstrained => true,
        ClaimMode::AllRequired => matches[0] && matches[1] && matches[2],
        ClaimMode::Alternatives => (matches[0] && matches[1]) || matches[2],
    };
    let expected = sd_jwt_requested
        && (!holder_binding_required || issuer_bound)
        && !authority_required
        && type_matches
        && claims_match;
    assert_eq!(actual, Ok(expected.then_some(())));
    kani::cover!(
        holder_binding_required && claim_mode == ClaimMode::AllRequired && actual == Ok(Some(()))
    );
    kani::cover!(
        claim_mode == ClaimMode::Alternatives
            && matches == [true, false, true]
            && actual == Ok(Some(()))
    );
    kani::cover!(
        sd_jwt_requested
            && !authority_required
            && type_matches
            && claims_match
            && holder_binding_required
            && !issuer_bound
            && actual == Ok(None)
    );
    kani::cover!(
        !sd_jwt_requested
            && issuer_bound
            && !authority_required
            && type_matches
            && claims_match
            && actual == Ok(None)
    );
    kani::cover!(
        sd_jwt_requested
            && issuer_bound
            && !authority_required
            && !type_matches
            && claims_match
            && actual == Ok(None)
    );
    kani::cover!(
        sd_jwt_requested
            && issuer_bound
            && !authority_required
            && type_matches
            && claim_mode == ClaimMode::Alternatives
            && matches == [true, false, false]
            && actual == Ok(None)
    );
}

#[kani::proof]
fn matching_does_not_treat_evaluation_errors_as_evidence() {
    let metadata_fails: bool = kani::any();
    let mut work = 100;
    let metadata_error = DcqlError::new(DcqlErrorReason::QueryTooLarge);
    let claim_error = DcqlError::new(DcqlErrorReason::UnknownReference);
    let actual = evaluate_credential_requirements::<()>(
        CredentialConstraints {
            format: CredentialFormat::DC_SD_JWT,
            holder_binding: true,
        },
        CredentialConstraints {
            format: CredentialFormat::DC_SD_JWT,
            holder_binding: true,
        },
        false,
        &mut work,
        |_| {
            if metadata_fails {
                Err(metadata_error)
            } else {
                Ok(true)
            }
        },
        |_| Err(claim_error),
    );
    let expected = if metadata_fails {
        metadata_error
    } else {
        claim_error
    };
    assert_eq!(actual, Err(expected));
}

#[kani::proof]
#[kani::unwind(4)]
fn a_claim_requires_a_resolved_value_satisfying_its_constraint() {
    // Static values keep the proof focused on comparison of resolved values
    // without introducing JSON parsing or allocation into the model.
    static JSON_VALUES: [JsonValue; 3] = [
        JsonValue::Bool(false),
        JsonValue::Bool(true),
        JsonValue::Null,
    ];
    static BOOLEAN_CONSTRAINTS: [ClaimValue; 2] =
        [ClaimValue::Boolean(false), ClaimValue::Boolean(true)];

    let resolved: [usize; 2] = kani::any();
    kani::assume(resolved[0] < JSON_VALUES.len() && resolved[1] < JSON_VALUES.len());
    let allowed: [usize; 2] = kani::any();
    kani::assume(allowed[0] < BOOLEAN_CONSTRAINTS.len() && allowed[1] < BOOLEAN_CONSTRAINTS.len());
    let path_resolved: bool = kani::any();
    let has_constraint: bool = kani::any();
    let resolved_values = [&JSON_VALUES[resolved[0]], &JSON_VALUES[resolved[1]]];
    let allowed_values = [
        &BOOLEAN_CONSTRAINTS[allowed[0]],
        &BOOLEAN_CONSTRAINTS[allowed[1]],
    ];
    let actual = claim_values_match(
        if path_resolved { &resolved_values } else { &[] },
        has_constraint.then_some(allowed_values.as_slice()),
        |expected, actual| Ok(expected.matches_json(actual)),
    );
    let has_matching_value = resolved[0] == allowed[0]
        || resolved[0] == allowed[1]
        || resolved[1] == allowed[0]
        || resolved[1] == allowed[1];
    assert_eq!(
        actual,
        Ok(path_resolved && (!has_constraint || has_matching_value))
    );
    kani::cover!(path_resolved && has_constraint && has_matching_value && actual == Ok(true));
    kani::cover!(path_resolved && has_constraint && !has_matching_value && actual == Ok(false));
    kani::cover!(!path_resolved && !has_constraint && actual == Ok(false));
    kani::cover!(
        path_resolved
            && has_constraint
            && resolved[0] == 2
            && resolved[1] == 2
            && actual == Ok(false)
    );
}
