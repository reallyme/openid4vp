// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import test from "node:test";
import { encodeReleaseRecord } from "./release-evidence-proto.mjs";

const finalizer = fileURLToPath(new URL("./finalize-github-release.sh", import.meta.url));
const repository = "reallyme/openid4vp";
const version = "0.5.0";
const tag = `reallyme-openid4vp-v${version}`;
const source = "a".repeat(40);
const names = [
  "proto", "dcql", "types", "dc-api", "formats", "wallet", "profiles", "verifier",
  "http", "proto-codec", "runtime", "",
].map((suffix) => suffix ? `reallyme-openid4vp-${suffix}` : "reallyme-openid4vp");
const assetFiles = [
  "crates-preflight.json",
  "crates-publication-ledger.json",
  ...names.map((name) => `${name}-${version}.crate`),
];
const sha256 = (content) => createHash("sha256").update(content).digest("hex");

function writeEvidence(directory) {
  const evidence = join(directory, "release-evidence");
  mkdirSync(evidence);
  const crates = names.map((name) => {
    const file = `${name}-${version}.crate`;
    const contents = Buffer.from(`reviewed archive for ${name}`);
    writeFileSync(join(evidence, file), contents);
    return { file, size: contents.length, sha256: sha256(contents) };
  });
  writeFileSync(join(evidence, "crates-preflight.json"), encodeReleaseRecord("attestation", {
    schema: "reallyme.openid4vp.crates_preflight.v5",
    repository,
    release_sha: source,
    version,
    workflow: "crates-package-preflight.yml",
    run_id: 42,
    run_attempt: 1,
    prerequisites: { ci: 40, secret_scan: 41 },
    crates,
  }));
  writeFileSync(join(evidence, "crates-publication-ledger.json"), encodeReleaseRecord("ledger", {
    schema: "reallyme.openid4vp.crates-publication-ledger.v1",
    repository,
    source_commit: source,
    release_version: version,
    state: "completed",
    crates: names.map((name, index) => ({
      name,
      version,
      publish_order: index,
      state: "published",
      archive_sha256: crates[index].sha256,
    })),
  }));
  return assetFiles.map((name) => ({
    name,
    state: "uploaded",
    digest: `sha256:${sha256(readFileSync(join(evidence, name)))}`,
  }));
}

function runCase(change = () => {}) {
  const directory = mkdtempSync(join(tmpdir(), "openid4vp-release-assets-test-"));
  try {
    const reviewed = writeEvidence(directory);
    const fixture = { isDraft: true, assets: [], tagCommit: source, reviewed };
    change(fixture, directory);
    const fixturePath = join(directory, "fixture.json");
    writeFileSync(fixturePath, JSON.stringify(fixture));
    writeFileSync(join(directory, "operations"), "");
    writeFileSync(join(directory, "gh"), `#!${process.execPath}
const assert = require("node:assert/strict");
const fs = require("node:fs");
const args = process.argv.slice(2);
const fixture = JSON.parse(fs.readFileSync("fixture.json", "utf8"));
const save = () => fs.writeFileSync("fixture.json", JSON.stringify(fixture));
if (args[0] === "api" && args[1] === "repos/${repository}/commits/${tag}") {
  assert.deepEqual(args.slice(2), ["--jq", ".sha"]);
  console.log(fixture.tagCommit);
} else if (args[0] === "api" && args[1] === "--method") {
  assert.deepEqual(args.slice(2), ["PATCH", "repos/${repository}/releases/123", "-F", "draft=false"]);
  fs.appendFileSync("operations", "publish\\n");
  fixture.isDraft = false;
  save();
  console.log(JSON.stringify({ id: 123, tag_name: "${tag}", draft: false }));
} else if (args[0] === "api") {
  assert.deepEqual(args.slice(1), ["--paginate", "--slurp", "repos/${repository}/releases/123/assets?per_page=100"]);
  console.log(JSON.stringify([fixture.assets.slice(0, 1), fixture.assets.slice(1)]));
} else {
  assert.equal(args[0], "release");
  assert.deepEqual(args.slice(2, 5), ["${tag}", "--repo", "${repository}"]);
  switch (args[1]) {
    case "view":
      assert.deepEqual(args.slice(5), ["--json", "databaseId,isDraft"]);
      console.log(JSON.stringify({ databaseId: 123, isDraft: fixture.isDraft }));
      break;
    case "upload": {
      const expected = fixture.reviewed.find(({ name }) => args[5] === "release-evidence/" + name);
      assert.ok(expected);
      assert.equal(fixture.isDraft, true);
      fixture.assets.push(expected);
      if (fixture.moveTagOnUpload) fixture.tagCommit = "b".repeat(40);
      if (fixture.changeUploadDigest) fixture.assets.at(-1).digest = "sha256:" + "b".repeat(64);
      fs.appendFileSync("operations", "upload " + expected.name + "\\n");
      save();
      break;
    }
    default:
      assert.fail("unexpected GitHub CLI operation");
  }
}
`, { mode: 0o700 });
    const result = spawnSync("bash", [finalizer], {
      cwd: directory,
      encoding: "utf8",
      env: {
        ...process.env,
        PATH: `${directory}:${process.env.PATH}`,
        GITHUB_REPOSITORY: repository,
        RELEASE_VERSION: version,
        RELEASE_SHA: source,
        PREFLIGHT_RUN_ID: "42",
      },
    });
    const operations = readFileSync(join(directory, "operations"), "utf8").trim().split("\n").filter(Boolean);
    return { result, operations };
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
}

test("resumes an exact draft and uploads only reviewed missing assets", () => {
  const { result, operations } = runCase((fixture, directory) => {
    fixture.assets.push(...fixture.reviewed.slice(0, 2));
    writeFileSync(join(directory, "release-evidence", "unreviewed.json"), "extra file");
  });
  assert.equal(result.status, 0, result.stderr);
  assert.deepEqual(operations, [...assetFiles.slice(2).map((name) => `upload ${name}`), "publish"]);
});

test("verifies the exact assets when the release is already public", () => {
  const { result, operations } = runCase((fixture) => {
    fixture.isDraft = false;
    fixture.assets = fixture.reviewed;
  });
  assert.equal(result.status, 0, result.stderr);
  assert.deepEqual(operations, []);
});

test("rejects unrelated, duplicate, incomplete and different bytes before uploading", () => {
  for (const change of [
    (fixture) => fixture.assets.push({ ...fixture.reviewed[0], name: "unexpected.json" }),
    (fixture) => fixture.assets.push(fixture.reviewed[0], fixture.reviewed[0]),
    (fixture) => fixture.assets.push({ ...fixture.reviewed[0], state: "starter" }),
    (fixture) => fixture.assets.push({ ...fixture.reviewed[0], digest: null }),
    (fixture) => fixture.assets.push({ ...fixture.reviewed[0], digest: `sha256:${"c".repeat(64)}` }),
  ]) {
    const { result, operations } = runCase(change);
    assert.notEqual(result.status, 0);
    assert.match(result.stderr, /unreviewed or incomplete asset/u);
    assert.deepEqual(operations, []);
  }
});

test("rejects changed local bytes and detects a moved tag or changed uploaded bytes", () => {
  const local = runCase((_, directory) => {
    writeFileSync(join(directory, "release-evidence", assetFiles[2]), "different archive");
  });
  assert.notEqual(local.result.status, 0);
  assert.match(local.result.stderr, /publication ledger verification failed/u);
  assert.deepEqual(local.operations, []);

  for (const field of ["moveTagOnUpload", "changeUploadDigest"]) {
    const { result, operations } = runCase((fixture) => {
      fixture.assets.push(...fixture.reviewed.slice(1));
      fixture[field] = true;
    });
    assert.notEqual(result.status, 0);
    assert.deepEqual(operations, [`upload ${assetFiles[0]}`]);
  }
});
