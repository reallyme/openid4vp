// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import assert from "node:assert/strict";
import test from "node:test";
import { encodeReleaseRecord, ReleaseEvidenceError } from "./release-evidence-proto.mjs";
import { verifyCompletedLedger } from "./verify-publication-ledger.mjs";

const expected = Object.freeze({
  repository: "reallyme/openid4vp",
  releaseSha: "a".repeat(40),
  releaseVersion: "0.4.0",
});
const names = ["reallyme-openid4vp-proto", "reallyme-openid4vp"];
const attestation = { crates: names.map((name, index) => ({
  file: `${name}-${expected.releaseVersion}.crate`,
  sha256: String(index).repeat(64),
})) };
const project = (ledger) => JSON.parse(encodeReleaseRecord("ledger", ledger));
const ledger = () => ({
  schema: "reallyme.openid4vp.crates-publication-ledger.v1",
  repository: expected.repository,
  source_commit: expected.releaseSha,
  release_version: expected.releaseVersion,
  state: "completed",
  crates: names.map((name, index) => ({
    name,
    version: expected.releaseVersion,
    publish_order: index,
    state: index === 0 ? "published" : "verified_existing",
    archive_sha256: attestation.crates[index].sha256,
  })),
});

test("completed ledger binds publication and recovery to the same attested archives", () => {
  assert.doesNotThrow(() => verifyCompletedLedger(project(ledger()), attestation, expected));
});

test("ledger rejects incomplete, reordered, mismatched and changed evidence before finalization", () => {
  for (const mutate of [
    (value) => { value.state = "in_progress"; },
    (value) => { value.crates[0].state = "attempting"; },
    (value) => { value.crates[0].archive_sha256 = null; },
    (value) => { value.crates[0].archive_sha256 = "c".repeat(64); },
    (value) => { value.crates.reverse(); },
    (value) => { value.crates.pop(); },
    (value) => { value.source_commit = "b".repeat(40); },
  ]) {
    const value = ledger();
    mutate(value);
    assert.throws(() => verifyCompletedLedger(project(value), attestation, expected), ReleaseEvidenceError);
  }
});
