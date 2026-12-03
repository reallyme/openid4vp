// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { spawnSync } from "node:child_process";
import { constants, closeSync, fstatSync, openSync, readSync } from "node:fs";
import { fileURLToPath } from "node:url";

const MAX_EVIDENCE_BYTES = 16_384;
const PROTO_ADAPTER = fileURLToPath(new URL("../conformance/scripts/release_evidence_proto.py", import.meta.url));

export class ReleaseEvidenceError extends Error {
  constructor(code) {
    super(code);
    this.name = "ReleaseEvidenceError";
    this.code = code;
  }
}

function projectRecord(kind, input) {
  if (input === undefined || Buffer.byteLength(input) > MAX_EVIDENCE_BYTES) {
    throw new ReleaseEvidenceError("invalid-release-evidence");
  }
  const result = spawnSync(process.env.OPENID4VP_RELEASE_PYTHON ?? "python3", ["-E", "-s", "-B", PROTO_ADAPTER, kind], {
    input,
    encoding: "utf8",
    maxBuffer: MAX_EVIDENCE_BYTES,
    timeout: 10_000,
    // Schema validation never needs GitHub or registry credentials.
    env: { PATH: process.env.PATH ?? "" },
    stdio: ["pipe", "pipe", "ignore"],
  });
  if (result.error !== undefined || result.status !== 0 || typeof result.stdout !== "string" || result.stdout.length === 0) {
    throw new ReleaseEvidenceError("invalid-release-evidence");
  }
  return result.stdout;
}

export function encodeReleaseRecord(kind, value) {
  let input;
  try {
    input = JSON.stringify(value);
  } catch {
    throw new ReleaseEvidenceError("invalid-release-evidence");
  }
  return projectRecord(kind, input);
}

export function readReleaseRecord(kind, path) {
  let descriptor;
  let content;
  try {
    descriptor = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
    const status = fstatSync(descriptor);
    if (!status.isFile() || status.size < 1 || status.size > MAX_EVIDENCE_BYTES) {
      throw new ReleaseEvidenceError("invalid-release-evidence-file");
    }
    const bytes = Buffer.alloc(MAX_EVIDENCE_BYTES + 1);
    let count = 0;
    while (count < bytes.length) {
      const read = readSync(descriptor, bytes, count, bytes.length - count, null);
      if (read === 0) break;
      count += read;
    }
    if (count !== status.size) {
      throw new ReleaseEvidenceError("invalid-release-evidence-file");
    }
    content = bytes.subarray(0, count);
  } catch {
    throw new ReleaseEvidenceError("invalid-release-evidence-file");
  } finally {
    if (descriptor !== undefined) closeSync(descriptor);
  }
  // Only the output of the generated schema adapter reaches the caller.
  try {
    return JSON.parse(projectRecord(kind, content));
  } catch {
    throw new ReleaseEvidenceError("invalid-release-evidence");
  }
}
