# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
#
# SPDX-License-Identifier: MIT OR Apache-2.0

import json
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from oidf_certification_contract import (
    ContractFailure,
    RunnerResult,
    enum_number,
    read_matrix_document,
    read_runner_coverage,
    write_compatibility_receipt,
    write_discovery_document,
    write_runner_result,
)

SCRIPTS = Path(__file__).resolve().parent
MATRIX = SCRIPTS.parent / "oidf" / "profile-matrix.json"


class OidfCertificationContractTests(unittest.TestCase):
    def test_driver_and_shell_share_the_runner_result(self):
        with tempfile.TemporaryDirectory() as directory:
            result = Path(directory) / "driver.json"
            write_runner_result(result, "passed", "flow_driver_completed", 3, "test-profile", "plan-instance")
            self.assertEqual(json.loads(result.read_bytes()), {
                "status": "passed", "reason": "flow_driver_completed",
                "triggered_modules": 3, "profile_id": "test-profile", "plan_instance_id": "plan-instance",
            })
            command = subprocess.run(
                [sys.executable, SCRIPTS / "oidf_certification_result.py",
                 "coverage", result, "3", "test-profile"],
                capture_output=True, check=True, text=True,
            )
            self.assertEqual(command.stdout.strip(), "plan-instance")
            self.assertEqual(result.stat().st_mode & 0o777, 0o600)
            for expected, profile in ((2, "test-profile"), (3, "wrong-profile")):
                with self.assertRaises(ContractFailure):
                    read_runner_coverage(result, expected, profile)

    def test_result_rejects_unknown_reasons_and_malformed_coverage(self):
        with tempfile.TemporaryDirectory() as directory:
            result = Path(directory) / "driver.json"
            with self.assertRaises(ContractFailure):
                write_runner_result(result, "failed", "unreviewed_reason", 0)
            for count in (-1, True, 1 << 32):
                with self.subTest(count=count), self.assertRaises(ContractFailure):
                    write_runner_result(result, "passed", "flow_driver_completed", count)
            valid = (
                '{"status":"passed","reason":"flow_driver_completed","triggered_modules":2,'
                '"profile_id":"test-profile","plan_instance_id":"plan-instance"}'
            )
            for invalid in (
                valid.replace('"passed"', '"running"'),
                valid.replace('"flow_driver_completed"', '"unreviewed_reason"'),
                valid.replace('"triggered_modules":2', '"triggered_modules":true'),
                valid.replace('"triggered_modules":2', '"triggered_modules":"2"'),
                valid.replace('"status":"passed"', '"status":"passed","status":"failed"'),
                valid.replace('"plan-instance"', '"../plan-instance"'),
                valid[:-1] + ',"unexpected":true}',
            ):
                with self.subTest(invalid=invalid), self.assertRaises(ContractFailure):
                    result.write_text(invalid, encoding="utf-8")
                    read_runner_coverage(result, 2, "test-profile")

    def test_shell_plan_results_use_schema_reasons_and_preserve_optional_counts(self):
        for role in ("verifier", "wallet"):
            shell = (SCRIPTS / f"run_oidf_{role}_plan.sh").read_text(encoding="utf-8")
            failures = re.findall(r'fail_with_result\s+"([a-z][a-z0-9_]+)"', shell)
            self.assertTrue(failures)
            for reason in failures:
                with self.subTest(role=role, reason=reason):
                    self.assertGreater(enum_number(RunnerResult, "reason", reason), 0)
        with tempfile.TemporaryDirectory() as directory:
            result = Path(directory) / "plan.json"
            subprocess.run(
                [sys.executable, SCRIPTS / "oidf_certification_result.py", "write-plan",
                 result, "test-profile", "test-plan", "failed", "oidf_suite_runner_failed"],
                capture_output=True, check=True, text=True,
            )
            self.assertEqual(json.loads(result.read_bytes()), {
                "status": "failed", "reason": "oidf_suite_runner_failed",
                "profile_id": "test-profile", "plan_id": "test-plan",
            })

    def test_summary_uses_the_shared_runner_result_schema(self):
        with tempfile.TemporaryDirectory() as directory:
            result = Path(directory) / "driver.json"
            command = [
                sys.executable, SCRIPTS / "summarize_conformance_result.py",
                "--output", "", result,
            ]
            write_runner_result(result, "running", "flow_driver_active", 1, "fixture-profile")
            summary = subprocess.run(command, text=True, capture_output=True, check=True)
            self.assertIn("| fixture-profile | running | flow_driver_active | 1 |", summary.stdout)
            document = json.loads(result.read_bytes())
            document["reason"] = "invented_reason"
            result.write_text(json.dumps(document), encoding="utf-8")
            rejected = subprocess.run(command, text=True, capture_output=True, check=False)
            self.assertEqual(rejected.returncode, 2)
            self.assertEqual(rejected.stdout, "")

    def test_reviewed_policy_round_trips_through_the_generated_matrix(self):
        policy, schema = read_matrix_document(MATRIX)
        self.assertEqual(schema.schema_version, 1)
        self.assertEqual(len(schema.profiles), len(policy["profiles"]))
        self.assertTrue(schema.result_policy_sources)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "policy.json"
            for invalid in (
                {"schema_version": 1, "profiles": [{"role": "invented"}]},
                {"schema_version": 1, "profiles": [{"unexpected": True}]},
                {"schema_version": 1, "result_policy_sources": {"module": {"mode": "invented"}}},
                {"schema_version": 1, "plans": [{"excluded_modules": ["module"]}]},
            ):
                path.write_text(json.dumps(invalid), encoding="utf-8")
                with self.subTest(invalid=invalid), self.assertRaises(ContractFailure):
                    read_matrix_document(path)

    def test_ci_receipt_counts_validated_profiles_and_preserves_explicit_false(self):
        _, matrix = read_matrix_document(MATRIX)
        with tempfile.TemporaryDirectory() as directory:
            receipt = Path(directory) / "receipt.json"
            write_compatibility_receipt(receipt, MATRIX, "a" * 40, matrix.suite.commit)
            report = json.loads(receipt.read_bytes())
            self.assertEqual(report["profile_inventory_count"], len(matrix.profiles))
            self.assertFalse(report["oidf_plan_execution"])
            self.assertFalse(report["certification_evidence"])
            self.assertEqual(report["scope"], "protocol_compatibility")
            with self.assertRaises(ContractFailure):
                write_compatibility_receipt(receipt, MATRIX, "a" * 40, "b" * 40)

    def test_discovery_uses_the_generated_shape_and_retains_nulls(self):
        with tempfile.TemporaryDirectory() as directory:
            result = Path(directory) / "modules.json"
            payload = {
                "schema_version": 1,
                "modules": [{"module_id": "module", "plan_id": None, "sections": []}],
            }
            write_discovery_document(result, "OidfDiscoveredModules", payload)
            self.assertEqual(json.loads(result.read_bytes()), payload)
            payload["modules"][0]["unreviewed"] = True
            with self.assertRaises(ContractFailure):
                write_discovery_document(result, "OidfDiscoveredModules", payload)
