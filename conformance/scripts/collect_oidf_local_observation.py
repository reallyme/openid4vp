# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Project local OIDF exports into redacted, module-bound protobuf evidence."""

from __future__ import annotations

import argparse
from collections import Counter
from dataclasses import dataclass, replace
import hashlib
from pathlib import Path
import sys

from google.protobuf import json_format

import assert_oidf_results as results
from oidf_certification_contract import (
    ContractFailure,
    OIDF_INSTANCE_ID_PATTERN,
    read_matrix_document,
    write_json_bytes,
)
from verifier_control_proto import verifier_message


LocalSuiteObservation = verifier_message("OidfLocalSuiteObservation")
BASE_PROFILE = "wallet-plain-vp-response-uri-binding"
BASE_MODULE = "oid4vp-1final-wallet-negative-test-response-uri-not-client-id"
BASE_VARIANTS = (
    ("client_id_prefix", "redirect_uri"),
    ("credential_format", "iso_mdl"),
    ("credential_type", "mdl"),
    ("request_method", "request_uri_unsigned"),
    ("response_mode", "direct_post.jwt"),
    ("vp_profile", "plain_vp"),
)
PID_OBJECT_MEMBER = "oid4vp-1final-wallet-pid-claims-path-object-member"
PREFERRED_CLAIM_SET = "EnsureMostPreferredDcqlClaimSetReturned"
MDL_AGE_OVER_18 = "oid4vp-1final-wallet-age-over-18"
PREFERRED_MDOC_CLAIM_SET = "EnsureMostPreferredMdocDcqlClaimSetReturned"
FIXTURE_SUITE_VERSION = "5.3.5"


@dataclass(frozen=True)
class FixtureFallback:
    condition: str
    preferred_path: tuple[str, ...]
    fallback_path: tuple[str, ...]
    option_number: int

    def matches(self, warning) -> bool:
        return (
            warning.get("src") == self.condition
            and warning.get("most_preferred_claim_paths") == [list(self.preferred_path)]
            and warning.get("returned_claim_paths") == [list(self.fallback_path)]
            and warning.get("returned_option_number") == self.option_number
        )


# These expectations are specific to the pinned suite's synthetic credentials.
# VP1FinalWalletPidObjectMember and VP1FinalWalletAgeOver18 explicitly allow the
# fallback when their preferred elements are absent from the issued credential.
FIXTURE_FALLBACKS = {
    (PID_OBJECT_MEMBER, "sd_jwt_vc"): FixtureFallback(
        PREFERRED_CLAIM_SET, ("place_of_birth", "locality"), ("place_of_birth", "country"), 3,
    ),
    (MDL_AGE_OVER_18, "iso_mdl"): FixtureFallback(
        PREFERRED_MDOC_CLAIM_SET,
        ("org.iso.18013.5.1", "age_over_18"),
        ("org.iso.18013.5.1", "birth_date"),
        4,
    ),
}


def expected_profile(matrix, profile_id, version):
    if profile_id != BASE_PROFILE:
        return results.load_expected_profile(matrix, profile_id)
    case = (BASE_MODULE, BASE_VARIANTS)
    return results.ExpectedProfile(
        suite_version=version,
        plan_id="oid4vp-1final-wallet-test-plan",
        variant_keys=tuple(key for key, _ in BASE_VARIANTS),
        cases=Counter({case: 1}),
        allowed_results={case: frozenset({results.REVIEW_MODULE_RESULT})},
    )


def collect_observation(matrix: Path, profile_id: str, archive: Path):
    _, matrix_message = read_matrix_document(matrix)
    expected = expected_profile(matrix, profile_id, matrix_message.suite.version)
    digest = export_digest(archive)
    report = LocalSuiteObservation(
        schema_version=1,
        profile_id=profile_id,
        plan_id=expected.plan_id,
        suite_version=expected.suite_version,
        suite_revision=matrix_message.suite.commit,
        export_sha256=digest,
    )
    module_ids = set()
    coverage = []
    for document in results.read_zip_documents(archive):
        observed = []
        results.append_observed(document, observed, expected.variant_keys)
        if not observed:
            continue
        case = observed[0]
        module_instance_id = document["testInfo"].get("testId")
        if not isinstance(module_instance_id, str) or not OIDF_INSTANCE_ID_PATTERN.fullmatch(
            module_instance_id
        ):
            raise results.ResultFailure("local_observation_module_instance_invalid")
        if module_instance_id in module_ids:
            raise results.ResultFailure("local_observation_duplicate_module_instance")
        module_ids.add(module_instance_id)
        count, warnings = condition_outcomes(document, case)
        # The observer records the upstream WARNING verbatim. For the pinned
        # synthetic fixture, coverage permits the documented fallback so the
        # standard profile validator can still verify every case and variant.
        coverage.append(replace(case, result=results.PASSED_MODULE_RESULT) if warnings else case)
        report.modules.add(
            module_id=case.module_id,
            module_instance_id=module_instance_id,
            variants=dict(case.match_variants),
            disposition=f"OIDF_SUITE_DISPOSITION_{case.result}",
            conditions_passed=count,
            warning_conditions=warnings,
        )
    results.assert_complete_results(expected, coverage)
    if export_digest(archive) != digest:
        raise results.ResultFailure("local_observation_export_changed")
    report.plan_instance_id = coverage[0].plan_instance_id
    if not OIDF_INSTANCE_ID_PATTERN.fullmatch(report.plan_instance_id):
        raise results.ResultFailure("local_observation_plan_instance_invalid")
    report.modules.sort(key=lambda module: (module.module_id, sorted(module.variants.items())))
    return report


def condition_outcomes(document, case):
    entries = document.get("results")
    if not isinstance(entries, list) or any(not isinstance(item, dict) for item in entries):
        raise results.ResultFailure("local_observation_condition_log_invalid")
    successes = sum(item.get("result") == "SUCCESS" for item in entries)
    if not successes or any(item.get("result") == "FAILURE" for item in entries):
        raise results.ResultFailure("local_observation_condition_failure")
    warnings = [item for item in entries if item.get("result") == "WARNING"]
    if not warnings and case.result in {results.PASSED_MODULE_RESULT, results.REVIEW_MODULE_RESULT}:
        return successes, []
    credential_format = dict(case.match_variants).get("credential_format")
    fallback = FIXTURE_FALLBACKS.get((case.module_id, credential_format))
    if (
        case.result == "WARNING"
        and case.test_version == FIXTURE_SUITE_VERSION
        and fallback is not None
        and len(warnings) == 1
        and fallback.matches(warnings[0])
    ):
        return successes, [fallback.condition]
    raise results.ResultFailure("local_observation_unexpected_suite_disposition")


def export_digest(path: Path) -> str:
    if path.is_symlink() or not path.is_file() or path.stat().st_size > results.MAX_ZIP_BYTES:
        raise results.ResultFailure("local_observation_export_invalid")
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def collect_campaign(matrix, exports):
    report = verifier_message("OidfLocalObservationCampaign")()
    profiles = set()
    for profile, export in sorted(exports):
        if profile in profiles:
            raise results.ResultFailure("local_observation_duplicate_profile")
        profiles.add(profile)
        report.suites.append(collect_observation(matrix, profile, Path(export)))
    return report


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--matrix", required=True, type=Path)
    parser.add_argument("--source", required=True, action="append", nargs=2, metavar=("PROFILE", "ZIP"))
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    try:
        report = collect_campaign(args.matrix, args.source)
        text = json_format.MessageToJson(report, preserving_proto_field_name=True, sort_keys=True)
        write_json_bytes(args.output, (text + "\n").encode("ascii"))
        return 0
    except (ContractFailure, results.ResultFailure) as error:
        print(error.reason, file=sys.stderr)
    except OSError:
        print("local_observation_io_failed", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
