# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Check EUDI coverage identities against the compiled workspace test harnesses."""

import argparse
from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass
from enum import StrEnum
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import tomllib


class Status(StrEnum):
    COVERED = "covered-locally"
    DELEGATED = "delegated"
    EXCLUDED = "excluded"
    PENDING_REVIEW = "pending-upstream-review"


@dataclass(frozen=True)
class Inventory:
    filename: str
    collection: str
    evidence_field: str
    schema_version: int
    statuses: frozenset[Status]


# Keep the vocabulary closed for each inventory version. A row cannot declare
# its own new status and thereby opt out of the executable-evidence check.
INVENTORIES = (
    Inventory(
        "fixture-inventory.json", "fixtures", "local_evidence", 1,
        frozenset({Status.COVERED, Status.DELEGATED}),
    ),
    Inventory("test-cases.json", "test_cases", "local_evidence", 1, frozenset({Status.COVERED})),
    Inventory("upstream-tests.json", "tests", "local_test", 2, frozenset(Status)),
)
HARNESS_TIMEOUT_SECONDS = 15
BUILD_TIMEOUT_SECONDS = 900


class EvidenceCheckError(ValueError):
    """An EUDI inventory or test catalog cannot establish executable evidence."""


@dataclass(frozen=True)
class InventoryVerification:
    covered_rows: int
    digests: tuple[tuple[str, str], ...]


def compile_workspace_tests(repository: Path, build_directory: Path, *, offline: bool) -> list[str]:
    with (repository / "rust-toolchain.toml").open("rb") as toolchain_file:
        toolchain = tomllib.load(toolchain_file)["toolchain"]["channel"]
    command = [
        "cargo", f"+{toolchain}", "test", "--locked", "--workspace", "--all-features",
        "--lib", "--tests", "--no-run", "--message-format=json",
        "--target-dir", str(build_directory),
        # Cargo also supports a separate build directory for intermediate products.
        "--config", f"build.build-dir={json.dumps(str(build_directory), ensure_ascii=False)}",
    ]
    if offline:
        command.append("--offline")
    result = subprocess.run(
        command, cwd=repository, check=True, stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE, encoding="utf-8", timeout=BUILD_TIMEOUT_SECONDS,
    )
    return result.stdout.splitlines()


def harness_tests(executable: Path, *filters: str) -> set[str]:
    result = subprocess.run(
        [str(executable), "--list", "--format", "terse", *filters],
        check=True,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=HARNESS_TIMEOUT_SECONDS,
    )
    suffix = ": test"
    return {
        line.removesuffix(suffix)
        for line in result.stdout.splitlines()
        if line.endswith(suffix)
    }


def confined_executable(path: Path, build_directory: Path) -> Path:
    message = "workspace test harness must be a runnable file inside the build directory"
    if not path.is_absolute() or not path.is_relative_to(build_directory):
        raise EvidenceCheckError(message)
    try:
        resolved = path.resolve(strict=True)
    except (OSError, RuntimeError) as error:
        raise EvidenceCheckError(message) from error
    if (
        not resolved.is_relative_to(build_directory)
        or not resolved.is_file()
        or not os.access(resolved, os.X_OK)
    ):
        raise EvidenceCheckError(message)
    return resolved


def executable_evidence(
    repository: Path, build_directory: Path, cargo_messages: Iterable[str],
) -> Counter[str]:
    harnesses: set[tuple[str, Path]] = set()
    successful_build = False
    for line in cargo_messages:
        message = json.loads(line)
        reason = message["reason"]
        if reason == "build-finished":
            successful_build = message["success"] is True
        if reason != "compiler-artifact" or not message["profile"]["test"]:
            continue

        target = message["target"]
        manifest = Path(message["manifest_path"]).resolve()
        if not manifest.is_relative_to(repository) or message["executable"] is None:
            continue
        if target["kind"] == ["lib"]:
            prefix = target["name"]
        elif target["kind"] == ["test"]:
            with manifest.open("rb") as manifest_file:
                package = tomllib.load(manifest_file)["package"]["name"]
            prefix = f"{package.replace('-', '_')}::{target['name']}"
        else:
            continue

        executable = confined_executable(Path(message["executable"]), build_directory)
        harnesses.add((prefix, executable))

    # Validate the whole build result before invoking any harness.
    if not successful_build or not harnesses:
        raise EvidenceCheckError("no successful workspace test catalog")

    identities: Counter[str] = Counter()
    for prefix, executable in sorted(harnesses):
        # An ignored test appears in a normal listing but does not run in CI.
        for selector in harness_tests(executable) - harness_tests(executable, "--ignored"):
            identities[f"{prefix}::{selector}"] += 1

    if not identities:
        raise EvidenceCheckError("no successful workspace test catalog")
    return identities


def unique_members(entries: list[tuple[str, object]]) -> dict[str, object]:
    unique: dict[str, object] = {}
    for key, value in entries:
        if key in unique:
            raise EvidenceCheckError("inventory JSON contains a duplicate member")
        unique[key] = value
    return unique


def verify_inventories(directory: Path, identities: Counter[str]) -> InventoryVerification:
    verified = 0
    digests = []
    for inventory in INVENTORIES:
        filename = inventory.filename
        collection = inventory.collection
        field = inventory.evidence_field
        data = (directory / filename).read_bytes()
        document = json.loads(data.decode("utf-8"), object_pairs_hook=unique_members)
        version = document.get("schema_version") if isinstance(document, dict) else None
        if type(version) is not int or version != inventory.schema_version:
            raise EvidenceCheckError(f"{filename}: unsupported schema version")
        rows = document.get(collection)
        if not isinstance(rows, list) or not rows:
            raise EvidenceCheckError(f"{filename}: expected nonempty {collection} array")
        for number, row in enumerate(rows, start=1):
            location = f"{filename} row {number}"
            if not isinstance(row, dict) or not isinstance(row.get("status"), str):
                raise EvidenceCheckError(f"{location}: missing status")
            if row["status"] not in inventory.statuses:
                raise EvidenceCheckError(f"{location}: unknown status")
            if row["status"] != Status.COVERED:
                continue

            evidence = row.get(field)
            entries = [evidence] if field == "local_test" else evidence
            if not isinstance(entries, list) or not entries:
                raise EvidenceCheckError(f"{location}: missing {field}")
            for identity in entries:
                if not isinstance(identity, str) or identities[identity] != 1:
                    raise EvidenceCheckError(
                        f"{location}: {field} must resolve to one executable test"
                    )
            verified += 1
        # Hash the exact bytes already parsed, so the evidence cannot refer to
        # a later read of a changed inventory.
        digests.append((filename, sha256(data).hexdigest()))
    return InventoryVerification(verified, tuple(digests))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--offline", action="store_true", help="use cached Cargo dependencies")
    arguments = parser.parse_args()
    repository = Path(__file__).resolve().parents[2]
    try:
        with TemporaryDirectory(prefix="openid4vp-eudi-") as directory:
            build_directory = Path(directory).resolve(strict=True)
            messages = compile_workspace_tests(
                repository, build_directory, offline=arguments.offline,
            )
            identities = executable_evidence(repository, build_directory, messages)
        verified = verify_inventories(repository / "conformance/eudi", identities)
    except EvidenceCheckError as error:
        print(f"EUDI evidence check failed: {error}", file=sys.stderr)
        return 1
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
        print(
            "EUDI evidence check failed: unable to read inventories or test harnesses",
            file=sys.stderr,
        )
        return 1

    print(f"Verified executable test identities for {verified.covered_rows} locally covered EUDI rows.")
    for filename, digest in verified.digests:
        print(f"{digest}  conformance/eudi/{filename}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
