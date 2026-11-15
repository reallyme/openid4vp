// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use buffa::EnumValue;

use super::{normalize_unprivileged_operation, OpenId4VpProtoError};
use reallyme_openid4vp_proto::generated::proto::reallyme::openid4vp::v1 as pb;

#[kani::proof]
fn binary_and_json_operation_gate_only_normalizes_admitted_requests() {
    let wire_version: i32 = kani::any();
    let version: EnumValue<pb::OpenId4VpOperationContractVersion> = wire_version.into();
    let present: bool = kani::any();
    let requires_authorization: bool = kani::any();
    let normalization_succeeds: bool = kani::any();
    let payload: u8 = kani::any();
    let mut classified = false;
    let mut normalized = false;
    let actual = normalize_unprivileged_operation(
        version,
        present.then_some(payload),
        |candidate| {
            assert_eq!(*candidate, payload);
            classified = true;
            requires_authorization
        },
        |candidate| {
            assert_eq!(candidate, payload);
            normalized = true;
            if normalization_succeeds {
                Ok(candidate)
            } else {
                Err(OpenId4VpProtoError::Decode)
            }
        },
    );

    // The wire value of the sole supported version is 1.
    let expected = if wire_version != 1 {
        Err(pb::OpenId4VpErrorReason::ProtoInvalidEnumValue)
    } else if !present {
        Err(pb::OpenId4VpErrorReason::ProtoMissingField)
    } else if requires_authorization {
        Err(pb::OpenId4VpErrorReason::RuntimeUnsupportedFeature)
    } else if !normalization_succeeds {
        Err(pb::OpenId4VpErrorReason::ProtoDecode)
    } else {
        Ok(payload)
    };
    assert_eq!(actual, expected);
    assert_eq!(classified, wire_version == 1 && present);
    assert_eq!(
        normalized,
        wire_version == 1 && present && !requires_authorization
    );

    kani::cover!(wire_version == 2 && present && actual.is_err());
    kani::cover!(wire_version == 1 && !present && actual.is_err());
    kani::cover!(
        present
            && requires_authorization
            && actual == Err(pb::OpenId4VpErrorReason::RuntimeUnsupportedFeature)
    );
    kani::cover!(normalized && !normalization_succeeds && actual.is_err());
    kani::cover!(actual == Ok(payload));
}
