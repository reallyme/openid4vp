// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use core::cell::Cell;

use super::{complete_reserved_response, require_matching_reservation};
use crate::{RuntimeError, RuntimeErrorReason};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LastOperation {
    Reserved,
    Validated,
    Committed,
    Released,
}

#[kani::proof]
fn reserved_response_commits_only_after_validation_and_releases_on_failure() {
    let lease: u8 = kani::any();
    let receipt: u8 = kani::any();
    let code: u8 = kani::any();
    let validation_succeeds: bool = kani::any();
    let commit_succeeds: bool = kani::any();
    let release_succeeds: bool = kani::any();
    let validation_error = if kani::any() {
        RuntimeError::new(RuntimeErrorReason::ResponseJwtDecryptionFailed)
    } else {
        RuntimeError::new(RuntimeErrorReason::ResponseValidationFailed)
    };
    let commit_error = RuntimeError::new(RuntimeErrorReason::SessionCommitFailed);
    let release_error = RuntimeError::new(RuntimeErrorReason::SessionReleaseFailed);
    let last_operation = Cell::new(LastOperation::Reserved);
    let commit_called = Cell::new(false);

    let actual = complete_reserved_response(
        &lease,
        |active_lease| {
            assert!(core::ptr::eq(active_lease, &lease));
            assert_eq!(last_operation.get(), LastOperation::Reserved);
            last_operation.set(LastOperation::Validated);
            if validation_succeeds {
                Ok(receipt)
            } else {
                Err(validation_error)
            }
        },
        |active_lease, verified| {
            assert!(core::ptr::eq(active_lease, &lease));
            assert_eq!(last_operation.get(), LastOperation::Validated);
            assert!(validation_succeeds);
            assert_eq!(verified, receipt);
            assert!(!commit_called.replace(true));
            if commit_succeeds {
                last_operation.set(LastOperation::Committed);
                Ok(code)
            } else {
                Err(commit_error)
            }
        },
        |active_lease| {
            assert!(core::ptr::eq(active_lease, &lease));
            assert_eq!(last_operation.get(), LastOperation::Validated);
            last_operation.set(LastOperation::Released);
            if release_succeeds {
                Ok(())
            } else {
                Err(release_error)
            }
        },
    );

    // A failing commit leaves the row reserved until the release attempt.
    // A release error takes precedence so the caller can detect that the
    // failed response may still hold the lease.
    let (expected, operation) = if validation_succeeds && commit_succeeds {
        (Ok(code), LastOperation::Committed)
    } else if !release_succeeds {
        (Err(release_error), LastOperation::Released)
    } else if validation_succeeds {
        (Err(commit_error), LastOperation::Released)
    } else {
        (Err(validation_error), LastOperation::Released)
    };
    assert_eq!(actual, expected);
    assert_eq!(last_operation.get(), operation);
    assert_eq!(commit_called.get(), validation_succeeds);

    kani::cover!(actual == Ok(code));
    kani::cover!(actual == Err(validation_error));
    kani::cover!(actual == Err(commit_error));
    kani::cover!(actual == Err(release_error));
}

#[kani::proof]
fn mismatched_session_snapshot_releases_the_issued_lease_before_validation() {
    let lease: u8 = kani::any();
    let matches_session: bool = kani::any();
    let release_succeeds: bool = kani::any();
    let mut released = None;
    let actual = require_matching_reservation(lease, matches_session, |issued| {
        released = Some(*issued);
        if release_succeeds {
            Ok(())
        } else {
            Err(RuntimeError::new(RuntimeErrorReason::SessionReleaseFailed))
        }
    });
    assert_eq!(released, (!matches_session).then_some(lease));
    assert_eq!(
        actual.map_err(RuntimeError::reason),
        if matches_session {
            Ok(lease)
        } else if release_succeeds {
            Err(RuntimeErrorReason::SessionConsumeFailed)
        } else {
            Err(RuntimeErrorReason::SessionReleaseFailed)
        }
    );
    kani::cover!(actual.is_ok() && released.is_none());
    kani::cover!(!matches_session && release_succeeds && actual.is_err());
    kani::cover!(!matches_session && !release_succeeds && actual.is_err());
}
