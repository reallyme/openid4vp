# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
# SPDX-License-Identifier: MIT OR Apache-2.0

from collections import Counter
from contextlib import redirect_stderr
import hashlib
from io import StringIO
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from check_eudi_evidence import (
    EvidenceCheckError,
    INVENTORIES,
    Inventory,
    Status,
    compile_workspace_tests,
    executable_evidence,
    main,
    verify_inventories,
)


UNIT_TEST = "reallyme_openid4vp_wallet::jar::tests::rejects_unbound_origin"
INTEGRATION_TEST = (
    "reallyme_openid4vp_proto_codec::verify_codec::encodes_and_decodes_authorization_request_proto"
)


class EudiEvidenceTests(unittest.TestCase):
    def setUp(self) -> None:
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.directory = Path(directory.name).resolve()
        self.build = self.directory / "build"
        self.build.mkdir()
        self.manifest = self.directory / "Cargo.toml"
        self.manifest.write_text(
            '[package]\nname = "reallyme-openid4vp-proto-codec"\n', encoding="utf-8"
        )
        for inventory in INVENTORIES:
            self.write_row(inventory, UNIT_TEST)

    def write_row(self, inventory: Inventory, *identities: str, status: str = Status.COVERED) -> None:
        field = inventory.evidence_field
        evidence = identities[0] if field == "local_test" else list(identities)
        (self.directory / inventory.filename).write_text(
            json.dumps({
                "schema_version": inventory.schema_version,
                inventory.collection: [{"status": status, field: evidence}],
            }),
            encoding="utf-8",
        )

    def artifact(self, executable: Path) -> str:
        return json.dumps({
            "reason": "compiler-artifact",
            "profile": {"test": True},
            "target": {"kind": ["test"], "name": "verify_codec"},
            "manifest_path": str(self.manifest),
            "executable": str(executable),
        })

    @staticmethod
    def build_finished(success: bool = True) -> str:
        return json.dumps({"reason": "build-finished", "success": success})

    def test_fixture_case_and_upstream_rows_resolve_executable_evidence(self) -> None:
        upstream = next(inventory for inventory in INVENTORIES if inventory.collection == "tests")
        self.write_row(upstream, INTEGRATION_TEST)
        result = verify_inventories(self.directory, Counter({UNIT_TEST: 1, INTEGRATION_TEST: 1}))
        self.assertEqual(result.covered_rows, len(INVENTORIES))

    def test_verification_binds_exact_bytes_of_all_three_inventories(self) -> None:
        identities = Counter({UNIT_TEST: 1})
        original = verify_inventories(self.directory, identities)
        expected = {
            inventory.filename: hashlib.sha256(
                (self.directory / inventory.filename).read_bytes()
            ).hexdigest()
            for inventory in INVENTORIES
        }
        self.assertEqual(dict(original.digests), expected)
        for inventory in INVENTORIES:
            path = self.directory / inventory.filename
            path.write_bytes(path.read_bytes() + b"\n")
            changed = verify_inventories(self.directory, identities)
            self.assertEqual(changed.covered_rows, original.covered_rows)
            self.assertNotEqual(
                dict(changed.digests)[inventory.filename], expected[inventory.filename],
            )
            expected[inventory.filename] = hashlib.sha256(path.read_bytes()).hexdigest()
            self.assertEqual(dict(changed.digests), expected)

    def test_unknown_status_is_rejected_in_every_inventory(self) -> None:
        for inventory in INVENTORIES:
            for status in ("covered_locally", "covered-locally ", "reviewed-elsewhere"):
                with self.subTest(filename=inventory.filename, status=status):
                    self.write_row(inventory, UNIT_TEST, status=status)
                    with self.assertRaises(EvidenceCheckError) as rejected:
                        verify_inventories(self.directory, Counter({UNIT_TEST: 1}))
                    self.assertEqual(
                        str(rejected.exception), f"{inventory.filename} row 1: unknown status",
                    )
            self.write_row(inventory, UNIT_TEST)

    def test_duplicate_status_member_cannot_mask_an_unknown_status(self) -> None:
        inventory = INVENTORIES[0]
        path = self.directory / inventory.filename
        original = path.read_text(encoding="utf-8")
        path.write_text(original.replace('"status":', '"status": "undeclared", "status":', 1),
                        encoding="utf-8")
        with self.assertRaisesRegex(EvidenceCheckError, "duplicate member"):
            verify_inventories(self.directory, Counter({UNIT_TEST: 1}))

    def test_cli_rejects_caller_supplied_cargo_catalog(self) -> None:
        with (
            patch("sys.argv", ["check_eudi_evidence.py", "caller-catalog.jsonl"]),
            patch("check_eudi_evidence.compile_workspace_tests") as compile_tests,
            redirect_stderr(StringIO()),
            self.assertRaises(SystemExit) as rejected,
        ):
            main()
        self.assertEqual(rejected.exception.code, 2)
        compile_tests.assert_not_called()

    def test_compilation_uses_repository_toolchain_and_private_output_paths(self) -> None:
        (self.directory / "rust-toolchain.toml").write_text(
            '[toolchain]\nchannel = "1.100.1"\n', encoding="utf-8",
        )
        built = self.build_finished()
        with patch("check_eudi_evidence.subprocess.run", return_value=subprocess.CompletedProcess(
            args=[], returncode=0, stdout=built + "\n",
        )) as run:
            result = compile_workspace_tests(self.directory, self.build, offline=True)
            self.assertEqual(result, [built])
        command = run.call_args.args[0]
        self.assertEqual(command[:3], ["cargo", "+1.100.1", "test"])
        self.assertIn("--locked", command)
        self.assertIn("--no-run", command)
        self.assertIn("--offline", command)
        self.assertEqual(command[command.index("--target-dir") + 1], str(self.build))
        self.assertEqual(
            command[command.index("--config") + 1], f"build.build-dir={json.dumps(str(self.build))}",
        )
        self.assertEqual(run.call_args.kwargs["cwd"], self.directory)
        self.assertIs(run.call_args.kwargs["check"], True)

    def test_outside_build_harness_is_rejected_before_any_harness_runs(self) -> None:
        inside = self.build / "inside"
        outside = self.directory / "outside"
        for path in (inside, outside):
            path.touch(mode=0o700)
        messages = [self.artifact(inside), self.artifact(outside), self.build_finished()]
        with patch("check_eudi_evidence.harness_tests") as list_tests:
            with self.assertRaisesRegex(EvidenceCheckError, "inside the build directory"):
                executable_evidence(self.directory, self.build, messages)
        list_tests.assert_not_called()

    def test_harness_symlink_escaping_build_directory_is_rejected(self) -> None:
        outside = self.directory / "outside"
        outside.touch(mode=0o700)
        link = self.build / "linked"
        link.symlink_to(outside)
        messages = [self.artifact(link), self.build_finished()]
        with patch("check_eudi_evidence.harness_tests") as list_tests:
            with self.assertRaisesRegex(EvidenceCheckError, "inside the build directory"):
                executable_evidence(self.directory, self.build, messages)
        list_tests.assert_not_called()

    def test_build_directory_entry_must_be_an_executable_file(self) -> None:
        non_executable = self.build / "non-executable"
        non_executable.touch(mode=0o600)
        directory = self.build / "directory"
        directory.mkdir(mode=0o700)
        with patch("check_eudi_evidence.harness_tests") as list_tests:
            for entry in (non_executable, directory):
                with self.subTest(entry=entry.name):
                    messages = [self.artifact(entry), self.build_finished()]
                    with self.assertRaisesRegex(EvidenceCheckError, "runnable file"):
                        executable_evidence(self.directory, self.build, messages)
        list_tests.assert_not_called()

    def test_unsuccessful_build_never_runs_a_harness(self) -> None:
        executable = self.build / "verify_codec"
        executable.touch(mode=0o700)
        messages = [self.artifact(executable), self.build_finished(False)]
        with patch("check_eudi_evidence.harness_tests") as list_tests:
            with self.assertRaisesRegex(EvidenceCheckError, "no successful workspace test catalog"):
                executable_evidence(self.directory, self.build, messages)
        list_tests.assert_not_called()

    def test_known_uncovered_status_is_allowed_only_in_its_inventory(self) -> None:
        fixture, local, upstream = INVENTORIES
        self.write_row(fixture, UNIT_TEST, status=Status.DELEGATED)
        self.write_row(upstream, UNIT_TEST, status=Status.PENDING_REVIEW)
        self.assertEqual(
            verify_inventories(self.directory, Counter({UNIT_TEST: 1})).covered_rows, 1,
        )
        self.write_row(local, UNIT_TEST, status=Status.DELEGATED)
        with self.assertRaisesRegex(EvidenceCheckError, "unknown status"):
            verify_inventories(self.directory, Counter({UNIT_TEST: 1}))

    def test_covered_fixture_case_and_upstream_rows_reject_labels_alone(self) -> None:
        for inventory in INVENTORIES:
            filename, field = inventory.filename, inventory.evidence_field
            for identity in ("passing local test", f"{UNIT_TEST}_retired", ""):
                with self.subTest(filename=filename, identity=identity):
                    # In an array, a valid first test cannot excuse an unresolved peer.
                    entries = (identity,) if field == "local_test" else (UNIT_TEST, identity)
                    self.write_row(inventory, *entries)
                    with self.assertRaises(EvidenceCheckError) as rejected:
                        verify_inventories(self.directory, Counter({UNIT_TEST: 1}))
                    self.assertEqual(
                        str(rejected.exception),
                        f"{filename} row 1: {field} must resolve to one executable test",
                    )
            self.write_row(inventory, UNIT_TEST)

    def test_duplicate_harness_identity_does_not_qualify(self) -> None:
        with self.assertRaisesRegex(EvidenceCheckError, "must resolve to one executable test"):
            verify_inventories(self.directory, Counter({UNIT_TEST: 2}))

    def test_catalog_qualifies_integration_tests_and_excludes_ignored_tests(self) -> None:
        executable = self.build / "verify_codec"
        executable.touch(mode=0o700)
        artifact = self.artifact(executable)
        built = self.build_finished()
        selector = INTEGRATION_TEST.rsplit("::", maxsplit=1)[1]
        with patch("check_eudi_evidence.harness_tests", side_effect=[
            {selector, "ignored_selector"},
            {"ignored_selector"},
        ]):
            self.assertEqual(
                executable_evidence(self.directory, self.build, [artifact, artifact, built]),
                Counter({INTEGRATION_TEST: 1}),
            )


if __name__ == "__main__":
    unittest.main()
