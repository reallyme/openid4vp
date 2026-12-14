// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use buffa::MessageField;
use reallyme_openid4vp_proto::generated::proto::reallyme::openid4vp::v1 as pb;

use super::{
    validate_zk_presentation_shape, DerivedClaimStatement, ZkPresentation,
    ZkPresentationArtifactIdentity, ZkPresentationBinding, ZkPresentationCircuitRef,
    ZkPresentationProfile, ZkPresentationProofSuite, ZkPresentationStage, ZkPresentationStageKind,
};
use crate::report_zk_error::ZkFormatErrorReason;
use thiserror::Error;

/// Failure while converting the generated ZK envelope into a validated format model.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Error)]
#[error("ZK presentation protobuf mapping failed: {reason:?}")]
pub struct ZkPresentationProtoError {
    reason: ZkPresentationProtoErrorReason,
}

impl ZkPresentationProtoError {
    /// Stable reason preserved by transport adapters.
    pub const fn reason(self) -> ZkPresentationProtoErrorReason {
        self.reason
    }
}

/// Distinguishes invalid protobuf structure from semantic ZK validation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ZkPresentationProtoErrorReason {
    /// The presentation or stage omitted a required message.
    MissingField,
    /// An enum value is unknown or unspecified.
    InvalidEnumValue,
    /// An encoded field violates structural constraints.
    InvalidField,
    /// The structurally decoded presentation fails the format's policy.
    Shape(ZkFormatErrorReason),
}

fn error(reason: ZkPresentationProtoErrorReason) -> ZkPresentationProtoError {
    ZkPresentationProtoError { reason }
}

/// Project a typed ZK presentation into its canonical generated contract.
pub fn zk_presentation_to_proto(presentation: &ZkPresentation) -> pb::ZkPresentation {
    pb::ZkPresentation {
        r#type: presentation.type_.clone().into(),
        derived_claims: presentation
            .derived_claims
            .iter()
            .map(derived_claim_statement_to_proto)
            .collect(),
        binding: MessageField::some(zk_presentation_binding_to_proto(&presentation.binding)),
        proof_suite: buffa::EnumValue::from(zk_presentation_proof_suite_to_proto(
            presentation.proof_suite,
        )),
        profile: buffa::EnumValue::from(zk_presentation_profile_to_proto(presentation.profile)),
        stages: presentation
            .stages
            .iter()
            .map(zk_presentation_stage_to_proto)
            .collect(),
    }
}

/// Validate and convert the canonical generated ZK presentation.
pub fn proto_to_zk_presentation(
    presentation: &pb::ZkPresentation,
) -> Result<ZkPresentation, ZkPresentationProtoError> {
    let Some(binding) = presentation.binding.as_option() else {
        return Err(error(ZkPresentationProtoErrorReason::MissingField));
    };
    let presentation = ZkPresentation {
        type_: presentation.r#type.as_ref().to_owned(),
        derived_claims: presentation
            .derived_claims
            .iter()
            .map(proto_to_derived_claim_statement)
            .collect(),
        binding: proto_to_zk_presentation_binding(binding)?,
        proof_suite: proto_to_zk_presentation_proof_suite(&presentation.proof_suite)?,
        profile: proto_to_zk_presentation_profile(&presentation.profile)?,
        stages: presentation
            .stages
            .iter()
            .map(proto_to_zk_presentation_stage)
            .collect::<Result<Vec<_>, _>>()?,
    };
    validate_zk_presentation_shape(&presentation)
        .map_err(|failure| error(ZkPresentationProtoErrorReason::Shape(failure.reason())))?;
    Ok(presentation)
}

fn zk_presentation_profile_to_proto(profile: ZkPresentationProfile) -> pb::ZkPresentationProfile {
    match profile {
        ZkPresentationProfile::CredentialSubjectClaimV1 => {
            pb::ZkPresentationProfile::CredentialSubjectClaimV1
        }
        ZkPresentationProfile::PrivatePersonaClaimV1 => {
            pb::ZkPresentationProfile::PrivatePersonaClaimV1
        }
        ZkPresentationProfile::CommonCredentialRootPrivatePersonaV1 => {
            pb::ZkPresentationProfile::CommonCredentialRootPrivatePersonaV1
        }
        ZkPresentationProfile::CommonCredentialRootPublicPersonaV1 => {
            pb::ZkPresentationProfile::CommonCredentialRootPublicPersonaV1
        }
    }
}

fn proto_to_zk_presentation_profile(
    profile: &buffa::EnumValue<pb::ZkPresentationProfile>,
) -> Result<ZkPresentationProfile, ZkPresentationProtoError> {
    match profile.as_known() {
        Some(pb::ZkPresentationProfile::CredentialSubjectClaimV1) => {
            Ok(ZkPresentationProfile::CredentialSubjectClaimV1)
        }
        Some(pb::ZkPresentationProfile::PrivatePersonaClaimV1) => {
            Ok(ZkPresentationProfile::PrivatePersonaClaimV1)
        }
        Some(pb::ZkPresentationProfile::CommonCredentialRootPrivatePersonaV1) => {
            Ok(ZkPresentationProfile::CommonCredentialRootPrivatePersonaV1)
        }
        Some(pb::ZkPresentationProfile::CommonCredentialRootPublicPersonaV1) => {
            Ok(ZkPresentationProfile::CommonCredentialRootPublicPersonaV1)
        }
        Some(pb::ZkPresentationProfile::Unspecified) | None => {
            Err(error(ZkPresentationProtoErrorReason::InvalidEnumValue))
        }
    }
}

fn zk_presentation_stage_to_proto(stage: &ZkPresentationStage) -> pb::ZkPresentationStage {
    let (artifact_manifest_sha256, artifact_set_identity_sha256) = match &stage.artifact_identity {
        ZkPresentationArtifactIdentity::Manifest(digest) => (digest.to_vec(), None),
        ZkPresentationArtifactIdentity::ArtifactSet(digest) => (Vec::new(), Some(digest.to_vec())),
    };
    pb::ZkPresentationStage {
        stage: buffa::EnumValue::from(zk_presentation_stage_kind_to_proto(stage.stage)),
        circuit_ref: MessageField::some(zk_presentation_circuit_ref_to_proto(&stage.circuit_ref)),
        artifact_manifest_sha256: artifact_manifest_sha256.into(),
        artifact_set_identity_sha256: artifact_set_identity_sha256.map(Into::into),
        proof: stage.proof.clone().into(),
        public_inputs: stage.public_inputs.clone().into(),
    }
}

fn proto_to_zk_presentation_stage(
    stage: &pb::ZkPresentationStage,
) -> Result<ZkPresentationStage, ZkPresentationProtoError> {
    let Some(circuit_ref) = stage.circuit_ref.as_option() else {
        return Err(error(ZkPresentationProtoErrorReason::MissingField));
    };
    let stage_kind = proto_to_zk_presentation_stage_kind(&stage.stage)?;
    let artifact_identity = match (
        stage.artifact_manifest_sha256.as_slice(),
        stage.artifact_set_identity_sha256.as_deref(),
    ) {
        ([], None) => return Err(error(ZkPresentationProtoErrorReason::MissingField)),
        ([], Some(digest)) => {
            ZkPresentationArtifactIdentity::ArtifactSet(hash_bytes_to_array(digest)?)
        }
        (digest, None) => ZkPresentationArtifactIdentity::Manifest(hash_bytes_to_array(digest)?),
        // Choosing one of two supplied digests would let different consumers
        // verify the same stage against different artifact constructions.
        (_, Some(_)) => return Err(error(ZkPresentationProtoErrorReason::InvalidField)),
    };
    Ok(ZkPresentationStage {
        stage: stage_kind,
        circuit_ref: proto_to_zk_presentation_circuit_ref(circuit_ref),
        artifact_identity,
        proof: stage.proof.as_slice().to_vec(),
        public_inputs: stage.public_inputs.as_slice().to_vec(),
    })
}

fn zk_presentation_stage_kind_to_proto(
    stage: ZkPresentationStageKind,
) -> pb::ZkPresentationStageKind {
    match stage {
        ZkPresentationStageKind::Session => pb::ZkPresentationStageKind::Session,
        ZkPresentationStageKind::CredentialEnvelope => {
            pb::ZkPresentationStageKind::CredentialEnvelope
        }
        ZkPresentationStageKind::CredentialRoot => pb::ZkPresentationStageKind::CredentialRoot,
        ZkPresentationStageKind::Claim => pb::ZkPresentationStageKind::Claim,
        ZkPresentationStageKind::RootAttestation => pb::ZkPresentationStageKind::RootAttestation,
        ZkPresentationStageKind::RootStatus => pb::ZkPresentationStageKind::RootStatus,
        ZkPresentationStageKind::Lineage0 => pb::ZkPresentationStageKind::Lineage0,
        ZkPresentationStageKind::Lineage1 => pb::ZkPresentationStageKind::Lineage1,
        ZkPresentationStageKind::SelectedClaim0 => pb::ZkPresentationStageKind::SelectedClaim0,
        ZkPresentationStageKind::SelectedClaim1 => pb::ZkPresentationStageKind::SelectedClaim1,
        ZkPresentationStageKind::IssuerCredentialStatus0 => {
            pb::ZkPresentationStageKind::IssuerCredentialStatus0
        }
        ZkPresentationStageKind::IssuerCredentialStatus1 => {
            pb::ZkPresentationStageKind::IssuerCredentialStatus1
        }
        ZkPresentationStageKind::IssuerCredentialStatus => {
            pb::ZkPresentationStageKind::IssuerCredentialStatus
        }
    }
}

fn proto_to_zk_presentation_stage_kind(
    stage: &buffa::EnumValue<pb::ZkPresentationStageKind>,
) -> Result<ZkPresentationStageKind, ZkPresentationProtoError> {
    match stage.as_known() {
        Some(pb::ZkPresentationStageKind::Session) => Ok(ZkPresentationStageKind::Session),
        Some(pb::ZkPresentationStageKind::CredentialEnvelope) => {
            Ok(ZkPresentationStageKind::CredentialEnvelope)
        }
        Some(pb::ZkPresentationStageKind::CredentialRoot) => {
            Ok(ZkPresentationStageKind::CredentialRoot)
        }
        Some(pb::ZkPresentationStageKind::Claim) => Ok(ZkPresentationStageKind::Claim),
        Some(pb::ZkPresentationStageKind::RootAttestation) => {
            Ok(ZkPresentationStageKind::RootAttestation)
        }
        Some(pb::ZkPresentationStageKind::RootStatus) => Ok(ZkPresentationStageKind::RootStatus),
        Some(pb::ZkPresentationStageKind::Lineage0) => Ok(ZkPresentationStageKind::Lineage0),
        Some(pb::ZkPresentationStageKind::Lineage1) => Ok(ZkPresentationStageKind::Lineage1),
        Some(pb::ZkPresentationStageKind::SelectedClaim0) => {
            Ok(ZkPresentationStageKind::SelectedClaim0)
        }
        Some(pb::ZkPresentationStageKind::SelectedClaim1) => {
            Ok(ZkPresentationStageKind::SelectedClaim1)
        }
        Some(pb::ZkPresentationStageKind::IssuerCredentialStatus0) => {
            Ok(ZkPresentationStageKind::IssuerCredentialStatus0)
        }
        Some(pb::ZkPresentationStageKind::IssuerCredentialStatus1) => {
            Ok(ZkPresentationStageKind::IssuerCredentialStatus1)
        }
        Some(pb::ZkPresentationStageKind::IssuerCredentialStatus) => {
            Ok(ZkPresentationStageKind::IssuerCredentialStatus)
        }
        Some(pb::ZkPresentationStageKind::Unspecified) | None => {
            Err(error(ZkPresentationProtoErrorReason::InvalidEnumValue))
        }
    }
}

fn zk_presentation_proof_suite_to_proto(
    suite: ZkPresentationProofSuite,
) -> pb::ZkPresentationProofSuite {
    match suite {
        ZkPresentationProofSuite::BarretenbergUltraHonkKeccakZkNoIpa => {
            pb::ZkPresentationProofSuite::BarretenbergUltraHonkKeccakZkNoIpa
        }
    }
}

fn proto_to_zk_presentation_proof_suite(
    suite: &buffa::EnumValue<pb::ZkPresentationProofSuite>,
) -> Result<ZkPresentationProofSuite, ZkPresentationProtoError> {
    match suite.as_known() {
        Some(pb::ZkPresentationProofSuite::BarretenbergUltraHonkKeccakZkNoIpa) => {
            Ok(ZkPresentationProofSuite::BarretenbergUltraHonkKeccakZkNoIpa)
        }
        Some(pb::ZkPresentationProofSuite::Unspecified) | None => {
            Err(error(ZkPresentationProtoErrorReason::InvalidEnumValue))
        }
    }
}

fn derived_claim_statement_to_proto(
    statement: &DerivedClaimStatement,
) -> pb::DerivedClaimStatement {
    pb::DerivedClaimStatement {
        statement_id: statement.statement_id.clone().into(),
        statement: statement.statement.clone().into(),
    }
}

fn proto_to_derived_claim_statement(
    statement: &pb::DerivedClaimStatement,
) -> DerivedClaimStatement {
    DerivedClaimStatement {
        statement_id: statement.statement_id.as_ref().to_owned(),
        statement: statement.statement.as_ref().to_owned(),
    }
}

fn zk_presentation_binding_to_proto(binding: &ZkPresentationBinding) -> pb::ZkPresentationBinding {
    pb::ZkPresentationBinding {
        nonce_hash: binding.nonce_hash.to_vec().into(),
        audience_hash: binding.audience_hash.to_vec().into(),
        transaction_data_hash: binding
            .transaction_data_hash
            .map(|hash| hash.to_vec())
            .map(Into::into),
    }
}

fn proto_to_zk_presentation_binding(
    binding: &pb::ZkPresentationBinding,
) -> Result<ZkPresentationBinding, ZkPresentationProtoError> {
    Ok(ZkPresentationBinding {
        nonce_hash: hash_bytes_to_array(&binding.nonce_hash)?,
        audience_hash: hash_bytes_to_array(&binding.audience_hash)?,
        transaction_data_hash: binding
            .transaction_data_hash
            .as_deref()
            .map(hash_bytes_to_array)
            .transpose()?,
    })
}

fn zk_presentation_circuit_ref_to_proto(
    circuit_ref: &ZkPresentationCircuitRef,
) -> pb::ZkPresentationCircuitRef {
    pb::ZkPresentationCircuitRef {
        hash_strategy: circuit_ref.hash_strategy.clone().into(),
        family: circuit_ref.family.clone().into(),
        stage: circuit_ref.stage.clone().into(),
        version: circuit_ref.version,
    }
}

fn proto_to_zk_presentation_circuit_ref(
    circuit_ref: &pb::ZkPresentationCircuitRef,
) -> ZkPresentationCircuitRef {
    ZkPresentationCircuitRef {
        hash_strategy: circuit_ref.hash_strategy.as_ref().to_owned(),
        family: circuit_ref.family.as_ref().to_owned(),
        stage: circuit_ref.stage.as_ref().to_owned(),
        version: circuit_ref.version,
    }
}

fn hash_bytes_to_array(value: &[u8]) -> Result<[u8; 32], ZkPresentationProtoError> {
    <[u8; 32]>::try_from(value).map_err(|_| error(ZkPresentationProtoErrorReason::InvalidField))
}
