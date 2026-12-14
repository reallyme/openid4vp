# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
#
# SPDX-License-Identifier: MIT OR Apache-2.0

import json
import unittest

from release_evidence_proto import (
    MAX_EVIDENCE_BYTES,
    MAX_PRECISE_JSON_INTEGER,
    ReleaseEvidenceError,
    encode_release_record,
)


def attestation():
    return {
        "schema": "reallyme.openid4vp.crates_preflight.v5",
        "crates": [{"file": "reallyme-openid4vp-0.4.0.crate", "sha256": "a" * 64, "size": 10}],
        "prerequisites": {"ci": MAX_PRECISE_JSON_INTEGER, "secret_scan": 42},
        "repository": "reallyme/openid4vp",
        "workflow": "crates-package-preflight.yml",
        "run_id": MAX_PRECISE_JSON_INTEGER,
        "run_attempt": 1,
        "release_sha": "a" * 40,
        "version": "0.4.0",
    }


def ledger():
    return {
        "schema": "reallyme.openid4vp.crates-publication-ledger.v1",
        "repository": "reallyme/openid4vp",
        "source_commit": "a" * 40,
        "release_version": "0.4.0",
        "state": "in_progress",
        "crates": [{
            "name": "reallyme-openid4vp",
            "version": "0.4.0",
            "publish_order": 0,
            "state": "attempting",
            "archive_sha256": None,
        }],
    }


def encode(kind, document):
    return encode_release_record(kind, json.dumps(document).encode("ascii"))


class ReleaseEvidenceProtoTests(unittest.TestCase):
    def test_attestation_preserves_original_format_and_safe_numeric_run_ids(self):
        document = attestation()
        self.assertEqual(encode("attestation", document), (json.dumps(document, indent=2) + "\n").encode())

    def test_ledger_has_explicit_null_hash_and_zero_order_until_publication(self):
        document = ledger()
        self.assertEqual(json.loads(encode("ledger", document)), document)
        document["crates"][0]["state"] = "verified_existing"
        document["crates"][0]["archive_sha256"] = "b" * 64
        self.assertEqual(json.loads(encode("ledger", document)), document)

    def test_rejects_invalid_and_ambiguous_release_records(self):
        document = attestation()
        for bad in (True, "2", 1.5, MAX_PRECISE_JSON_INTEGER + 1, -1):
            with self.subTest(run_id=bad), self.assertRaises(ReleaseEvidenceError):
                encode("attestation", {**document, "run_id": bad})
        for payload in (
            b'{"run_id":1,"run_id":1}',
            b'{"prerequisites":{"ci":1,"ci":1}}',
            b'{"run_id": NaN}',
            b" " * (MAX_EVIDENCE_BYTES + 1),
            b"[" * 2000,
            b"\xff",
        ):
            with self.subTest(size=len(payload)), self.assertRaises(ReleaseEvidenceError):
                encode_release_record("attestation", payload)
        for bad in ("new-state", "unspecified", 3, None):
            with self.subTest(state=bad), self.assertRaises(ReleaseEvidenceError):
                encode("ledger", {**ledger(), "state": bad})
        with self.assertRaises(ReleaseEvidenceError):
            encode("attestation", {**document, "unreviewed": True})
        with self.assertRaises(ReleaseEvidenceError):
            encode("ledger", {**ledger(), "crates": [{"publish_order": 0}]})
