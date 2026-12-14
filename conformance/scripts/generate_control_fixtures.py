# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Reproduce the shared control API fixtures from the generated descriptors."""

import argparse
import json
from pathlib import Path

from google.protobuf import json_format

from control_proto_json import encode_projected_json
from verifier_control_proto import (
    VerifierEvidenceContext,
    VerifierEvidenceExport,
    VerifierLaunchRequest,
    VerifierLaunchResponse,
)
from wallet_control_proto import FLOW_DC_API, LAUNCH_COMPLETED, WalletLaunchRecord


ROOT = Path(__file__).resolve().parents[2]
RUNTIME = ROOT / "crates/runtime/tests/fixtures/protojson"
WALLET = ROOT / "vectors/protojson/wallet-harness-launch-record.json"


def fixture_documents():
    query = VerifierEvidenceContext(
        plan_id="oid4vp-1final-verifier-haip-test-plan",
        profile_id="verifier-sd-jwt-vc-direct-post-jwt",
        module_id="module-1",
        module_name="oid4vp-1final-verifier-invalid-kb-jwt-signature",
    )
    report = VerifierEvidenceExport(
        schema_version=1,
        plan_id=query.plan_id,
        profile_id=query.profile_id,
        module_id=query.module_id,
        module_name=query.module_name,
        decision="VERIFIER_EVIDENCE_OUTCOME_REJECTED",
        reason_code="VERIFIER_EVIDENCE_REASON_RUNTIME_REJECTED",
    )
    for kind, accepted in (
        ("REQUEST_OBJECT_RETRIEVAL", True),
        ("AUTHORIZATION_RESPONSE_VALIDATION", False),
        ("FOLLOW_BACK_REDEMPTION", True),
    ):
        result = "ACCEPTED" if accepted else "REJECTED"
        report.observations.add(
            kind=f"VERIFIER_EVIDENCE_EXPORT_KIND_{kind}",
            outcome=f"VERIFIER_EVIDENCE_OUTCOME_{result}",
            reason_code=f"VERIFIER_EVIDENCE_REASON_RUNTIME_{result}",
        )
    launch = VerifierLaunchRequest(
        authorization_endpoint="https://suite.example/authorize",
        module_id="module-1",
        plan_id="verifier-plan",
        profile_id="haip",
        module_name="request-object",
    )
    response = VerifierLaunchResponse(
        authorization_endpoint=launch.authorization_endpoint,
        method="GET",
    )
    response.parameters.add(name="client_id", value="x509_hash:test")
    response.parameters.add(name="request_uri", value="https://verifier.example/request")

    def project(message):
        return json.loads(encode_projected_json(message))

    record = WalletLaunchRecord(session_id=(1 << 64) - 1, status=LAUNCH_COMPLETED)
    record.transport.kind = "OIDF_HARNESS_TRANSPORT_KIND_BROWSER_API"
    record.transport.request_count = 1
    record.flow.status = FLOW_DC_API
    wallet = project(record)
    # Wallet's existing HTTP projection provides the uint64 as a JSON number.
    wallet[record.DESCRIPTOR.fields_by_name["session_id"].json_name] = record.session_id

    return {
        RUNTIME / "verifier-evidence-query.json": json_format.MessageToDict(query),
        RUNTIME / "verifier-evidence-export.json": json_format.MessageToDict(report),
        RUNTIME / "verifier-launch-request.json": json_format.MessageToDict(launch),
        RUNTIME / "verifier-launch-response.json": json_format.MessageToDict(response),
        WALLET: wallet,
    }


def fixture_text(document):
    return json.dumps(document, indent=2, ensure_ascii=True, allow_nan=False) + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true", help="refresh the checked-in fixtures")
    args = parser.parse_args()
    for path, document in fixture_documents().items():
        expected = fixture_text(document)
        if args.write:
            path.write_text(expected, encoding="ascii")
        elif path.read_text(encoding="ascii") != expected:
            parser.exit(1, f"stale generated fixture: {path.relative_to(ROOT)}\n")


if __name__ == "__main__":
    main()
