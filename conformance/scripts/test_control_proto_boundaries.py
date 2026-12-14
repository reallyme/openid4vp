# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
#
# SPDX-License-Identifier: MIT OR Apache-2.0

import json
import sys
import unittest
from pathlib import Path

from google.protobuf import json_format

sys.path.insert(0, str(Path(__file__).resolve().parent))

from collect_oidf_verifier_evidence import (
    CollectorConfig,
    EvidenceExpectation,
    EvidenceFailure,
    ModuleInstance,
    validate_evidence,
)
from control_proto_json import decode_projected_json, encode_projected_json
from generate_control_fixtures import fixture_documents, fixture_text
from verifier_control_proto import VerifierEvidenceContext, VerifierEvidenceHttpError
from wallet_control_proto import (
    FLOW_DC_API,
    LAUNCH_COMPLETED,
    decode_wallet_launch_record,
    encode_wallet_browser_launch,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
VECTORS = REPO_ROOT / "vectors" / "protojson"
RUNTIME_FIXTURES = REPO_ROOT / "crates" / "runtime" / "tests" / "fixtures" / "protojson"


class ControlProtoBoundaryTests(unittest.TestCase):
    def test_checked_in_control_fixtures_match_generated_messages(self):
        for path, document in fixture_documents().items():
            with self.subTest(fixture=path.relative_to(REPO_ROOT)):
                self.assertEqual(path.read_text(encoding="ascii"), fixture_text(document))

    def test_rust_and_python_share_the_verifier_evidence_query_and_report(self):
        query_json = json.loads((RUNTIME_FIXTURES / "verifier-evidence-query.json").read_bytes())
        query = decode_projected_json(query_json, VerifierEvidenceContext())
        self.assertEqual(json.loads(encode_projected_json(query)), query_json)
        report_json = json.loads((RUNTIME_FIXTURES / "verifier-evidence-export.json").read_bytes())
        config = CollectorConfig(
            conformance_server="", conformance_api_token=None, verify_ssl=True,
            evidence_endpoint="", evidence_token="", plan_id=query.plan_id,
            alias="", started_after=0, profile_id=query.profile_id,
            output_directory=Path("."), matrix_path=Path("matrix.json"),
        )
        instance = ModuleInstance(query.module_id, query.module_name)
        expectation = EvidenceExpectation(
            "rejected", "authorization_response_validation", 1, frozenset(("PASSED",))
        )
        report = validate_evidence(
            report_json, config, instance, expectation
        )
        self.assertEqual(json_format.MessageToDict(report), report_json)
        with self.assertRaises(EvidenceFailure) as error:
            validate_evidence(
                {**report_json, "reason_code": "runtime_accepted"}, config, instance, expectation
            )
        self.assertEqual(error.exception.reason, "evidence_reason_invalid")

    def test_wallet_launch_request_preserves_the_embedded_browser_api_object(self):
        browser = {"digital": {"requests": [{"protocol": "openid4vp-v1-signed", "data": {"request": "a.b.c"}}]}}
        encoded = encode_wallet_browser_launch(browser, "https://verifier.example/submit")
        self.assertEqual(json.loads(encoded), {
            "browser_api_request": browser,
            "submit_url": "https://verifier.example/submit",
        })

    def test_evidence_error_keeps_the_schema_reason_in_the_deployed_json(self):
        payload = {"error": "VERIFIER_EVIDENCE_HTTP_ERROR_REASON_EVIDENCE_UNAVAILABLE"}
        error = decode_projected_json(payload, VerifierEvidenceHttpError())
        self.assertEqual(json_format.MessageToDict(error), payload)
        self.assertEqual(
            decode_projected_json({"error": "evidence_unavailable"}, VerifierEvidenceHttpError()),
            error,
        )
        with self.assertRaises(json_format.ParseError):
            decode_projected_json({"error": "unrecognized"}, VerifierEvidenceHttpError())

    def test_wallet_host_fixture_decodes_without_truncating_the_session_id(self):
        payload = json.loads((VECTORS / "wallet-harness-launch-record.json").read_bytes())
        record = decode_wallet_launch_record(payload)
        self.assertEqual(record.session_id, (1 << 64) - 1)
        self.assertEqual(record.status, LAUNCH_COMPLETED)
        self.assertEqual(record.flow.status, FLOW_DC_API)
        self.assertEqual(record.transport.request_count, 1)

    def test_wallet_record_rejects_unknown_nested_fields_and_invalid_enum_values(self):
        payload = json.loads((VECTORS / "wallet-harness-launch-record.json").read_bytes())
        for invalid in (
            {"flow": {"status": "dc_api_jwt_submitted", "unrecognized": True}},
            {"flow": {"status": 913}},
            {"flow": {"status": "913"}},
            {"session_id": True},
            {"session_id": 1 << 64},
        ):
            with self.subTest(invalid=invalid), self.assertRaises(json_format.ParseError):
                decode_wallet_launch_record({**payload, **invalid})
