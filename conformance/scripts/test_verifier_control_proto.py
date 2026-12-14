# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
#
# SPDX-License-Identifier: MIT OR Apache-2.0

import json
import unittest
from pathlib import Path

from google.protobuf import json_format

from drive_oidf_verifier_flow import DriverFailure, parse_verifier_launch_response
from verifier_control_proto import VerifierLaunchRequest

RUNTIME_FIXTURES = (
    Path(__file__).resolve().parents[2] / "crates" / "runtime" / "tests" / "fixtures" / "protojson"
)


class VerifierControlContractTests(unittest.TestCase):
    def test_generated_launch_request_matches_rust_fixture(self):
        fixture = (RUNTIME_FIXTURES / "verifier-launch-request.json").read_text(encoding="utf-8")
        request = json_format.Parse(fixture, VerifierLaunchRequest())
        self.assertEqual(json.loads(json_format.MessageToJson(request)), json.loads(fixture))

    def test_launch_response_decodes_generated_http_field_names(self):
        fixture = (RUNTIME_FIXTURES / "verifier-launch-response.json").read_bytes()
        self.assertEqual(parse_verifier_launch_response(fixture), {
            "authorization_endpoint": "https://suite.example/authorize",
            "method": "GET",
            "parameters": {
                "client_id": "x509_hash:test",
                "request_uri": "https://verifier.example/request",
            },
        })

    def test_launch_response_rejects_unknown_and_duplicate_members(self):
        fixture = (RUNTIME_FIXTURES / "verifier-launch-response.json").read_bytes().rstrip()
        for extra in (b', "unknown_member": true}', b', "method": "POST"}'):
            with self.subTest(extra=extra), self.assertRaises(DriverFailure):
                parse_verifier_launch_response(fixture[:-1] + extra)
