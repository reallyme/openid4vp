// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use buffa::MessageField;
use reallyme_openid4vp_proto::generated::proto::reallyme::openid4vp::v1 as pb;
use reallyme_openid4vp_verifier::{
    VerifiedDisclosureSet, VerifiedPresentation, VerifiedTrustProvenance,
};

use crate::{
    RuntimeError, RuntimeErrorReason, VerifiedAuthorizationResult, VerifierEvidenceContext,
    VerifierEvidenceObservation, VerifierEvidenceObservationKind, VerifierEvidenceOutcome,
};

fn invalid_record() -> RuntimeError {
    RuntimeError::new(RuntimeErrorReason::InvalidProto)
}

/// Project authenticated results into the privacy-minimized durable contract.
pub fn verified_authorization_record(
    result: &VerifiedAuthorizationResult,
) -> Result<pb::VerifiedAuthorizationRecord, RuntimeError> {
    if result.presentations().is_empty() {
        return Err(invalid_record());
    }
    Ok(pb::VerifiedAuthorizationRecord {
        inbound_body_sha256: result.inbound_body_sha256().to_vec().into(),
        presentations: result
            .presentations()
            .iter()
            .map(project_presentation)
            .collect::<Result<_, _>>()?,
    })
}

fn project_presentation(
    presentation: &VerifiedPresentation,
) -> Result<pb::VerifiedPresentationRecord, RuntimeError> {
    use pb::VerifiedDisclosureKind as Disclosure;
    use pb::VerifiedIssuerProvenance as Provenance;

    let (kind, count, root) = match presentation.holder_binding().disclosures() {
        VerifiedDisclosureSet::SdJwt(claims) => (
            Disclosure::SdJwt,
            claims
                .as_value()
                .as_object()
                .map_or(0, serde_json::Map::len),
            MessageField::none(),
        ),
        VerifiedDisclosureSet::Mdoc(claims) => {
            (Disclosure::Mdoc, claims.len(), MessageField::none())
        }
        VerifiedDisclosureSet::Derived => (Disclosure::Derived, 0, MessageField::none()),
        VerifiedDisclosureSet::ZkClaim(_)
        | VerifiedDisclosureSet::ZkPersonaCredentialEvidence(_) => {
            (Disclosure::Derived, 1, MessageField::none())
        }
        VerifiedDisclosureSet::ZkCommonCredentialRoot(root) => (
            Disclosure::ZkCommonRoot,
            root.claims().len(),
            MessageField::some(pb::ZkCommonRootRecord {
                profile: root.persona_mode().as_str().into(),
                hash_strategy: root.credential_hash_algorithm().as_str().into(),
                verified_proof_count: u32::from(root.verified_proof_count()),
                claims: root
                    .claims()
                    .iter()
                    .map(|claim| {
                        let issuer = claim.issuer();
                        pb::ZkCommonRootClaimRecord {
                            issuer_x: issuer.x.to_vec().into(),
                            issuer_y: issuer.y.to_vec().into(),
                            claim_name_hash: claim.claim_name_hash().to_vec().into(),
                            claim_value: claim.claim_value().to_vec().into(),
                        }
                    })
                    .collect(),
            }),
        ),
    };
    let provenance = match presentation.holder_binding().trust_provenance() {
        VerifiedTrustProvenance::ResolvedIssuerKey => Provenance::ResolvedIssuerKey,
        VerifiedTrustProvenance::AuthenticatedX509 => Provenance::AuthenticatedX509,
        VerifiedTrustProvenance::MdocIssuerCertificate => Provenance::MdocIssuerCertificate,
        VerifiedTrustProvenance::VerifiedDerivedProof => Provenance::VerifiedDerivedProof,
    };
    Ok(pb::VerifiedPresentationRecord {
        query_id: presentation.query_id().as_str().into(),
        presentation_sha256: presentation.presentation_sha256().to_vec().into(),
        trust_provenance: provenance.into(),
        disclosure_kind: kind.into(),
        disclosure_count: u32::try_from(count).map_err(|_| invalid_record())?,
        zk_common_root: root,
    })
}

impl From<&VerifierEvidenceContext> for pb::VerifierEvidenceContext {
    fn from(context: &VerifierEvidenceContext) -> Self {
        Self {
            plan_id: context.plan_id().into(),
            profile_id: context.profile_id().into(),
            module_id: context.module_id().into(),
            module_name: context.module_name().into(),
        }
    }
}

impl TryFrom<&pb::VerifierEvidenceContext> for VerifierEvidenceContext {
    type Error = RuntimeError;

    fn try_from(context: &pb::VerifierEvidenceContext) -> Result<Self, Self::Error> {
        Self::new(
            context.plan_id.as_ref().to_owned(),
            context.profile_id.as_ref().to_owned(),
            context.module_id.as_ref().to_owned(),
            context.module_name.as_ref().to_owned(),
        )
    }
}

impl From<VerifierEvidenceObservation> for pb::VerifierEvidenceObservation {
    fn from(observation: VerifierEvidenceObservation) -> Self {
        use pb::VerifierEvidenceKind as Kind;
        use pb::VerifierEvidenceOutcome as Outcome;
        use VerifierEvidenceObservationKind as DomainKind;
        use VerifierEvidenceOutcome as DomainOutcome;

        let kind = match observation.kind {
            DomainKind::RequestObjectRetrieval => Kind::RequestObjectRetrieval,
            DomainKind::DirectPostValidation => Kind::DirectPostValidation,
            DomainKind::DirectPostJwtValidation => Kind::DirectPostJwtValidation,
            DomainKind::FollowBackRedemption => Kind::FollowBackRedemption,
        };
        let outcome = match observation.outcome {
            DomainOutcome::Accepted => Outcome::Accepted,
            DomainOutcome::Rejected => Outcome::Rejected,
        };
        Self {
            kind: kind.into(),
            outcome: outcome.into(),
            http_status: u32::from(observation.http_status),
        }
    }
}

impl TryFrom<&pb::VerifierEvidenceObservation> for VerifierEvidenceObservation {
    type Error = RuntimeError;

    fn try_from(observation: &pb::VerifierEvidenceObservation) -> Result<Self, Self::Error> {
        use pb::VerifierEvidenceKind as Kind;
        use pb::VerifierEvidenceOutcome as Outcome;
        use VerifierEvidenceObservationKind as DomainKind;
        use VerifierEvidenceOutcome as DomainOutcome;

        let kind = match observation.kind.as_known() {
            Some(Kind::RequestObjectRetrieval) => DomainKind::RequestObjectRetrieval,
            Some(Kind::DirectPostValidation) => DomainKind::DirectPostValidation,
            Some(Kind::DirectPostJwtValidation) => DomainKind::DirectPostJwtValidation,
            Some(Kind::FollowBackRedemption) => DomainKind::FollowBackRedemption,
            Some(Kind::Unspecified) | None => return Err(invalid_record()),
        };
        let outcome = match observation.outcome.as_known() {
            Some(Outcome::Accepted) => DomainOutcome::Accepted,
            Some(Outcome::Rejected) => DomainOutcome::Rejected,
            Some(Outcome::Unspecified) | None => return Err(invalid_record()),
        };
        let http_status = u16::try_from(observation.http_status).map_err(|_| invalid_record())?;
        let result = Self {
            kind,
            outcome,
            http_status,
        };
        if !result.has_valid_http_disposition() {
            return Err(invalid_record());
        }
        Ok(result)
    }
}
