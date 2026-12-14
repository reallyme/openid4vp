// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { readReleaseRecord, ReleaseEvidenceError } from "./release-evidence-proto.mjs";
import { readAttestation, verifyAttestationDocument, verifyAttestedCrateArchives } from "./verify_release_attestation.mjs";

export function verifyCompletedLedger(ledger, attestation, expected) {
  // The finalizer can publish the ledger only for the same archive set that
  // was reviewed and subsequently downloaded back from the registry.
  if (
    ledger.schema !== "reallyme.openid4vp.crates-publication-ledger.v1" ||
    ledger.repository !== expected.repository ||
    ledger.source_commit !== expected.releaseSha ||
    ledger.release_version !== expected.releaseVersion ||
    ledger.state !== "completed" ||
    ledger.crates.length !== attestation.crates.length
  ) {
    throw new ReleaseEvidenceError("publication-ledger-identity-mismatch");
  }
  for (const [index, entry] of ledger.crates.entries()) {
    const archive = attestation.crates[index];
    if (
      entry.publish_order !== index || entry.version !== expected.releaseVersion ||
      `${entry.name}-${entry.version}.crate` !== archive.file ||
      (entry.state !== "published" && entry.state !== "verified_existing") ||
      entry.archive_sha256 !== archive.sha256
    ) {
      throw new ReleaseEvidenceError("publication-ledger-archive-mismatch");
    }
  }
}

if (process.argv[1] !== undefined && fileURLToPath(import.meta.url) === process.argv[1]) {
  try {
    const runId = Number(process.env.PREFLIGHT_RUN_ID);
    if (!Number.isSafeInteger(runId) || runId < 1) {
      throw new ReleaseEvidenceError("publication-ledger-invalid-run");
    }
    const expected = {
      repository: process.env.GITHUB_REPOSITORY,
      releaseSha: process.env.RELEASE_SHA,
      releaseVersion: process.env.RELEASE_VERSION,
      runId,
    };
    const directory = "release-evidence";
    const attestation = verifyAttestationDocument(readAttestation(join(directory, "crates-preflight.json")), expected);
    verifyAttestedCrateArchives(attestation, directory);
    verifyCompletedLedger(readReleaseRecord("ledger", join(directory, "crates-publication-ledger.json")), attestation, expected);
  } catch {
    console.error("release publication ledger verification failed");
    process.exitCode = 1;
  }
}
