# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
#
# SPDX-License-Identifier: MIT OR Apache-2.0

import json
from dataclasses import replace
from pathlib import Path
import tempfile
import unittest
import zipfile

from google.protobuf import json_format

from assert_oidf_results import ObservedResult, ResultFailure
from collect_oidf_local_observation import (
    BASE_MODULE,
    BASE_PROFILE,
    BASE_VARIANTS,
    LocalSuiteObservation,
    MDL_AGE_OVER_18,
    PID_OBJECT_MEMBER,
    PREFERRED_CLAIM_SET,
    PREFERRED_MDOC_CLAIM_SET,
    collect_campaign,
    collect_observation,
    condition_outcomes,
)


MATRIX = Path(__file__).resolve().parents[1] / "oidf" / "profile-matrix.json"


class CollectOidfLocalObservationTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.archive = Path(directory.name) / "result.zip"
        version = json.loads(MATRIX.read_text())["suite"]["version"]
        self.document = {
            "exportedVersion": version,
            "testInfo": {
                "testId": "test-1",
                "testName": BASE_MODULE,
                "version": version,
                "planId": "plan-1",
                "status": "FINISHED",
                "result": "REVIEW",
                "variant": dict(BASE_VARIANTS),
                "config": {"wallet_key": "synthetic-private-configuration"},
            },
            "results": [{"result": "SUCCESS", "msg": "synthetic-private-test-log"}],
        }

    def write_export(self, *documents):
        with zipfile.ZipFile(self.archive, "w") as archive:
            for index, document in enumerate(documents):
                archive.writestr(f"case-{index}.json", json.dumps(document))

    def test_keeps_review_disposition_and_removes_raw_logs_and_configuration(self):
        self.write_export(self.document)
        report = collect_observation(MATRIX, BASE_PROFILE, self.archive)
        self.assertIsInstance(report, LocalSuiteObservation)
        self.assertEqual(report.plan_instance_id, "plan-1")
        self.assertEqual(report.modules[0].module_id, BASE_MODULE)
        self.assertEqual(report.modules[0].conditions_passed, 1)
        encoded = json_format.MessageToJson(report)
        self.assertIn("OIDF_SUITE_DISPOSITION_REVIEW", encoded)
        self.assertNotIn("synthetic-private", encoded)

    def test_rejects_failed_conditions_and_duplicate_modules(self):
        self.write_export(self.document, self.document)
        with self.assertRaisesRegex(ResultFailure, "duplicate_module_instance"):
            collect_observation(MATRIX, BASE_PROFILE, self.archive)
        self.document["results"].append({"result": "FAILURE"})
        self.write_export(self.document)
        with self.assertRaisesRegex(ResultFailure, "condition_failure"):
            collect_observation(MATRIX, BASE_PROFILE, self.archive)

    def test_campaign_rejects_repeated_profiles(self):
        self.write_export(self.document)
        source = (BASE_PROFILE, str(self.archive))
        with self.assertRaisesRegex(ResultFailure, "duplicate_profile"):
            collect_campaign(MATRIX, [source, source])

    def test_rejects_an_unrelated_variant_or_unfinished_module(self):
        variant = self.document["testInfo"]["variant"]
        variant["response_mode"] = "direct_post"
        self.write_export(self.document)
        with self.assertRaisesRegex(ResultFailure, "module_coverage_mismatch"):
            collect_observation(MATRIX, BASE_PROFILE, self.archive)
        variant["response_mode"] = "direct_post.jwt"
        self.document["testInfo"]["status"] = "INTERRUPTED"
        self.write_export(self.document)
        with self.assertRaisesRegex(ResultFailure, "module_not_finished"):
            collect_observation(MATRIX, BASE_PROFILE, self.archive)

    def test_admits_only_the_documented_synthetic_claim_fallback(self):
        observed = ObservedResult(
            exported_version="5.3.5",
            test_version="5.3.5",
            plan_instance_id="plan-1",
            module_id=PID_OBJECT_MEMBER,
            match_variants=(("credential_format", "sd_jwt_vc"),),
            status="FINISHED",
            result="WARNING",
        )
        warning = {
            "result": "WARNING",
            "src": PREFERRED_CLAIM_SET,
            "most_preferred_claim_paths": [["place_of_birth", "locality"]],
            "returned_claim_paths": [["place_of_birth", "country"]],
            "returned_option_number": 3,
        }
        self.document["results"].append(warning)
        self.assertEqual(condition_outcomes(self.document, observed), (1, [PREFERRED_CLAIM_SET]))
        with self.assertRaisesRegex(ResultFailure, "unexpected_suite_disposition"):
            condition_outcomes(self.document, replace(observed, test_version="5.3.6"))
        warning["returned_claim_paths"] = [["family_name"]]
        with self.assertRaisesRegex(ResultFailure, "unexpected_suite_disposition"):
            condition_outcomes(self.document, observed)

    def test_retains_mdl_age_fallback_warning_in_the_result(self):
        observed = ObservedResult(
            exported_version="5.3.5",
            test_version="5.3.5",
            plan_instance_id="plan-1",
            module_id=MDL_AGE_OVER_18,
            match_variants=(("credential_format", "iso_mdl"),),
            status="FINISHED",
            result="WARNING",
        )
        self.document["results"].append({
            "result": "WARNING",
            "src": PREFERRED_MDOC_CLAIM_SET,
            "most_preferred_claim_paths": [["org.iso.18013.5.1", "age_over_18"]],
            "returned_claim_paths": [["org.iso.18013.5.1", "birth_date"]],
            "returned_option_number": 4,
        })
        self.assertEqual(condition_outcomes(self.document, observed), (1, [PREFERRED_MDOC_CLAIM_SET]))


if __name__ == "__main__":
    unittest.main()
