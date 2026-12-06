// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited

// SPDX-License-Identifier: MIT OR Apache-2.0

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import test from "node:test";

const script = fileURLToPath(new URL("./publish-crates-in-order.mjs", import.meta.url));
const publishManifest = readFileSync(new URL("../crates/openid4vp/Cargo.toml", import.meta.url), "utf8");
const releaseVersion = /^version = "(\d+\.\d+\.\d+)"$/mu.exec(publishManifest)?.[1];
assert.ok(releaseVersion, "the published facade declares an exact package version");
// A full publication fixture invokes the real protobuf adapter for every
// ledger transition. Allow for slow process startup on a busy test host.
const FIXTURE_TIMEOUT_MS = 120_000;
const packageNames = Object.freeze([
  "reallyme-openid4vp-proto",
  "reallyme-openid4vp-dcql",
  "reallyme-openid4vp-types",
  "reallyme-openid4vp-dc-api",
  "reallyme-openid4vp-formats",
  "reallyme-openid4vp-wallet",
  "reallyme-openid4vp-profiles",
  "reallyme-openid4vp-verifier",
  "reallyme-openid4vp-http",
  "reallyme-openid4vp-proto-codec",
  "reallyme-openid4vp-runtime",
  "reallyme-openid4vp",
]);

function runFixture({
  corruptChecksum = false,
  extraPublishable = false,
  mode = "publish",
  registryToken = "test-placeholder",
  reorderIndependent = false,
  rustVersion = "1.100",
  scenario = "success",
  version = releaseVersion,
  requirement = `^${version}`,
} = {}) {
  const directory = mkdtempSync(join(tmpdir(), "openid4vp-publish-test-"));
  try {
    const workspaceDependency = (name, path) => ({
      name,
      source: null,
      path,
      kind: null,
      req: requirement,
    });
    const metadataPackages = [
      {
        name: "reallyme-openid4vp-proto",
        version,
        rust_version: rustVersion,
        publish: null,
        dependencies: [],
      },
      {
        name: "reallyme-openid4vp-types",
        version,
        rust_version: rustVersion,
        publish: null,
        dependencies: [{
          name: "reallyme-openid4vp-dcql",
          source: null,
          path: "crates/dcql",
          kind: null,
          req: requirement,
        }],
      },
      {
        name: "reallyme-openid4vp-dcql",
        version,
        rust_version: rustVersion,
        publish: null,
        dependencies: [],
      },
      {
        name: "reallyme-openid4vp-dc-api",
        version,
        rust_version: rustVersion,
        publish: null,
        dependencies: [
          {
            name: "reallyme-openid4vp-types",
            source: null,
            path: "crates/types",
            kind: null,
            req: requirement,
          },
          {
            name: "reallyme-openid4vp-dcql",
            source: null,
            path: "crates/dcql",
            kind: null,
            req: requirement,
          },
        ],
      },
      {
        name: "reallyme-openid4vp-formats",
        version,
        rust_version: rustVersion,
        publish: null,
        dependencies: [
          {
            name: "reallyme-openid4vp-types",
            source: null,
            path: "crates/types",
            kind: null,
            req: requirement,
          },
          {
            name: "reallyme-openid4vp-dcql",
            source: null,
            path: "crates/dcql",
            kind: null,
            req: requirement,
          },
        ],
      },
      {
        name: "reallyme-openid4vp-wallet",
        version,
        rust_version: rustVersion,
        publish: null,
        dependencies: [
          {
            name: "reallyme-openid4vp-dc-api",
            source: null,
            path: "crates/dc-api",
            kind: null,
            req: requirement,
          },
          {
            name: "reallyme-openid4vp-formats",
            source: null,
            path: "crates/formats",
            kind: null,
            req: requirement,
          },
          {
            name: "reallyme-openid4vp-types",
            source: null,
            path: "crates/types",
            kind: null,
            req: requirement,
          },
          {
            name: "reallyme-openid4vp-dcql",
            source: null,
            path: "crates/dcql",
            kind: null,
            req: requirement,
          },
        ],
      },
      {
        name: "reallyme-openid4vp-profiles",
        version,
        rust_version: rustVersion,
        publish: null,
        dependencies: [
          workspaceDependency("reallyme-openid4vp-dcql", "crates/dcql"),
          workspaceDependency("reallyme-openid4vp-types", "crates/types"),
        ],
      },
      {
        name: "reallyme-openid4vp-verifier",
        version,
        rust_version: rustVersion,
        publish: null,
        dependencies: [
          workspaceDependency("reallyme-openid4vp-dc-api", "crates/dc-api"),
          workspaceDependency("reallyme-openid4vp-dcql", "crates/dcql"),
          workspaceDependency("reallyme-openid4vp-formats", "crates/formats"),
          workspaceDependency("reallyme-openid4vp-types", "crates/types"),
        ],
      },
      {
        name: "reallyme-openid4vp-http",
        version,
        rust_version: rustVersion,
        publish: null,
        dependencies: [
          workspaceDependency("reallyme-openid4vp-types", "crates/types"),
          workspaceDependency("reallyme-openid4vp-wallet", "crates/wallet"),
        ],
      },
      {
        name: "reallyme-openid4vp-proto-codec",
        version,
        rust_version: rustVersion,
        publish: null,
        dependencies: [
          workspaceDependency("reallyme-openid4vp-dcql", "crates/dcql"),
          workspaceDependency("reallyme-openid4vp-dc-api", "crates/dc-api"),
          workspaceDependency("reallyme-openid4vp-formats", "crates/formats"),
          workspaceDependency("reallyme-openid4vp-proto", "crates/proto"),
          workspaceDependency("reallyme-openid4vp-types", "crates/types"),
          workspaceDependency("reallyme-openid4vp-verifier", "crates/verifier"),
          workspaceDependency("reallyme-openid4vp-wallet", "crates/wallet"),
        ],
      },
      {
        name: "reallyme-openid4vp-runtime",
        version,
        rust_version: rustVersion,
        publish: null,
        dependencies: [
          workspaceDependency("reallyme-openid4vp-dc-api", "crates/dc-api"),
          workspaceDependency("reallyme-openid4vp-proto", "crates/proto"),
          workspaceDependency("reallyme-openid4vp-proto-codec", "crates/proto-codec"),
          workspaceDependency("reallyme-openid4vp-types", "crates/types"),
          workspaceDependency("reallyme-openid4vp-verifier", "crates/verifier"),
        ],
      },
      {
        name: "reallyme-openid4vp",
        version,
        rust_version: rustVersion,
        publish: null,
        dependencies: packageNames.slice(0, -1).map((name) =>
          workspaceDependency(name, `crates/${name.replace("reallyme-openid4vp-", "")}`)
        ),
      },
      {
        name: "reallyme-openid4vp-conformance",
        version,
        rust_version: rustVersion,
        publish: extraPublishable ? null : [],
        dependencies: [],
      },
    ];
    if (reorderIndependent) {
      metadataPackages.push(metadataPackages.shift());
    }
    const callsPath = join(directory, "calls.json");
    const attestationPath = join(directory, "attestation.json");
    const ledgerPath = join(directory, "publication-ledger.json");
    const reviewedDirectory = join(directory, "reviewed-crates");
    const preload = join(directory, "mock.mjs");
    writeFileSync(callsPath, "[]");
    mkdirSync(reviewedDirectory);
    for (const name of packageNames) {
      writeFileSync(join(reviewedDirectory, `${name}-${version}.crate`), `archive-${name}`);
    }
    writeFileSync(attestationPath, JSON.stringify({
      schema: "reallyme.openid4vp.crates_preflight.v5",
      crates: packageNames.map((name) => ({
        file: `${name}-${version}.crate`,
        sha256: corruptChecksum
          ? "f".repeat(64)
          : createHash("sha256").update(`archive-${name}`).digest("hex"),
        size: Buffer.byteLength(`archive-${name}`),
      })),
      prerequisites: {
        ci: 1001,
        secret_scan: 1004,
      },
      repository: "reallyme/openid4vp",
      workflow: "crates-package-preflight.yml",
      run_id: 123,
      run_attempt: 1,
      release_sha: "a".repeat(40),
      version,
    }));
    // Only the local protobuf adapter may run. Cargo, registry access, and
    // retry waits stay simulated throughout the publication tests.
    writeFileSync(preload, `
import childProcess from "node:child_process";
import { syncBuiltinESMExports } from "node:module";
import { existsSync, mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
const calls = [];
const releaseAdapter = ${JSON.stringify(fileURLToPath(new URL("../conformance/scripts/release_evidence_proto.py", import.meta.url)))};
const realSpawn = childProcess.spawnSync;
const scenario = ${JSON.stringify(scenario)};
const packageNames = ${JSON.stringify(packageNames)};
let attempts = 0;
let delayedIndexChecks = scenario === "index-lag" ? 1 : 0;
let delayedPublishIndexChecks = scenario === "publish-index-lag" ? 1 : 0;
const registry = new Set(
  scenario === "partial"
    ? ["reallyme-openid4vp-proto", "reallyme-openid4vp-dcql"]
    : [],
);
Atomics.wait = (_array, _index, _value, delay) => {
  calls.push(["wait", delay]);
  writeFileSync(${JSON.stringify(callsPath)}, JSON.stringify(calls));
  return "timed-out";
};
childProcess.spawnSync = (command, args, options) => {
  if (
    command === (process.env.OPENID4VP_RELEASE_PYTHON ?? "python3") &&
    args.length === 5 && args[0] === "-E" && args[1] === "-s" && args[2] === "-B" &&
    args[3] === releaseAdapter && ["attestation", "ledger"].includes(args[4])
  ) return realSpawn(command, args, options);
  calls.push([command, ...args]);
  writeFileSync(${JSON.stringify(callsPath)}, JSON.stringify(calls));
  const ok = { status: 0, stdout: "", stderr: "" };
  if (command === "curl") {
    const outputPath = args[args.indexOf("--output") + 1];
    const archiveName = outputPath.slice(outputPath.lastIndexOf("/") + 1);
    const packageName = archiveName.slice(0, -("-${version}.crate".length));
    if (!registry.has(packageName)) return { ...ok, status: 22, stderr: "not visible" };
    writeFileSync(outputPath, "archive-" + packageName);
    return ok;
  }
  if (command === "tar") return existsSync(args[1]) ? ok : { ...ok, status: 2 };
  if (command !== "cargo") return { ...ok, status: 99 };
  if (args[0] === "metadata") return { ...ok, stdout: JSON.stringify({
    target_directory: ${JSON.stringify(directory)},
    packages: ${JSON.stringify(metadataPackages)},
  }) };
  if (args[0] === "publish" && args.includes("--dry-run")) {
    if (!args.includes("--workspace") || scenario === "failed-workspace-dry-run") {
      return { ...ok, status: 101 };
    }
    return ok;
  }
  if (args[0] === "package") {
    if (args.includes("--workspace")) {
      const packageDirectory = join(${JSON.stringify(directory)}, "package");
      mkdirSync(packageDirectory, { recursive: true });
      for (const name of packageNames) {
        writeFileSync(join(packageDirectory, name + "-${version}.crate"), "archive-" + name);
      }
      return ok;
    }
    if (args.includes("--list")) return ok;
    const packageName = args[args.indexOf("-p") + 1];
    if (
      packageName === "reallyme-openid4vp-types" &&
      (!registry.has("reallyme-openid4vp-dcql") || delayedIndexChecks > 0)
    ) {
      if (delayedIndexChecks > 0) delayedIndexChecks -= 1;
      return {
        ...ok,
        status: 101,
        stderr:
          "no matching package named " +
          String.fromCharCode(96) +
          "reallyme-openid4vp-dcql" +
          String.fromCharCode(96) +
          " found",
      };
    }
    mkdirSync(join(${JSON.stringify(directory)}, "package"), { recursive: true });
    writeFileSync(
      join(${JSON.stringify(directory)}, "package", packageName + "-${version}.crate"),
      "archive-" + packageName,
    );
    return ok;
  }
  if (["fetch", "check", "test"].includes(args[0])) {
    const manifest = args[args.indexOf("--manifest-path") + 1];
    const verifierManifest = join("reallyme-openid4vp-verifier-${version}", "Cargo.toml");
    if (args[0] === "test" && scenario === "failed-archive-tests" && manifest.endsWith(verifierManifest)) {
      return { ...ok, status: 101 };
    }
    return ok;
  }
  if (args[0] !== "publish") return { ...ok, status: 99 };
  const packageName = args[args.indexOf("-p") + 1];
  if (registry.has(packageName)) {
    return { ...ok, status: 101, stderr: "crate version already exists" };
  }
  if (
    scenario === "publish-index-lag" &&
    packageName === "reallyme-openid4vp-types" &&
    delayedPublishIndexChecks > 0
  ) {
    delayedPublishIndexChecks -= 1;
    return {
      ...ok,
      status: 101,
      stderr: "failed to select a version for the requirement " +
        String.fromCharCode(96) + "reallyme-openid4vp-dcql = ${requirement}" +
        String.fromCharCode(96),
    };
  }
  attempts += 1;
  if (scenario === "exhausted" || (scenario === "retry" && attempts === 1)) {
    if (scenario === "retry") {
      // The archive is unchanged for an ordinary retry.
    }
    return { ...ok, status: 101, stderr: "too many requests" };
  }
  if (scenario === "tamper-retry" && attempts === 1) {
    writeFileSync(
      join(${JSON.stringify(directory)}, "package", packageName + "-${version}.crate"),
      "tampered-archive",
    );
    return { ...ok, status: 101, stderr: "too many requests" };
  }
  if (scenario === "failure") return { ...ok, status: 101, stderr: "package verification failed" };
  registry.add(packageName);
  return ok;
};
syncBuiltinESMExports();
`);
    const result = spawnSync(process.execPath, ["--import", pathToFileURL(preload).href, script, mode], {
      cwd: directory,
      encoding: "utf8",
      timeout: FIXTURE_TIMEOUT_MS,
      env: {
        ...process.env,
        GITHUB_REPOSITORY: "reallyme/openid4vp",
        PREFLIGHT_RUN_ID: "123",
        PUBLICATION_LEDGER_PATH: ledgerPath,
        RELEASE_ATTESTATION_PATH: attestationPath,
        RELEASE_SHA: "a".repeat(40),
        RELEASE_VERSION: version,
        REVIEWED_CRATE_DIRECTORY: reviewedDirectory,
        CARGO_REGISTRY_TOKEN: registryToken,
      },
    });
    assert.equal(result.error, undefined);
    const ledger = existsSync(ledgerPath)
      ? JSON.parse(readFileSync(ledgerPath, "utf8"))
      : null;
    return { ...result, calls: JSON.parse(readFileSync(callsPath, "utf8")), ledger };
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
}

test("inspection verifies the approved cohort with one locked workspace dry run", () => {
  const result = runFixture({ mode: "inspect", registryToken: "" });
  assert.equal(result.status, 0, result.stderr);
  assert.deepEqual(result.calls.filter((call) => call[1] === "publish"), [[
    "cargo", "publish", "--workspace", "--dry-run", "--locked",
    "--exclude", "reallyme-openid4vp-conformance",
  ]]);
  assert.deepEqual(result.calls.slice(2, 3), [[
    "cargo", "package", "--workspace", "--no-verify", "--locked",
    "--exclude", "reallyme-openid4vp-conformance",
  ]]);
  assert.equal(result.calls.filter((call) => call[0] === "tar").length, packageNames.length);
  const testCalls = result.calls.filter((call) => call[1] === "test");
  assert.equal(testCalls.length, packageNames.length);
  for (const call of testCalls) {
    assert.ok(["--all-features", "--offline", "--locked", "--no-run"].every((flag) => call.includes(flag)));
  }
  const verifier = testCalls.find((call) =>
    call[3].endsWith(join(`reallyme-openid4vp-verifier-${releaseVersion}`, "Cargo.toml"))
  );
  assert.ok(verifier?.some((arg) =>
    arg.startsWith("patch.crates-io.'reallyme-openid4vp-formats'.path=") &&
    arg.includes(join("release-preflight", `reallyme-openid4vp-formats-${releaseVersion}`))
  ));
});

test("inspection stops before extraction when the workspace dry run fails", () => {
  const result = runFixture({ mode: "inspect", scenario: "failed-workspace-dry-run" });
  assert.equal(result.status, 101);
  assert.deepEqual(result.calls.map((call) => call[1]), ["metadata", "publish"]);
});

test("inspection still requires tests to compile from the normalized archives", () => {
  const result = runFixture({ mode: "inspect", scenario: "failed-archive-tests" });
  assert.equal(result.status, 101);
  const failedCommand = result.calls.at(-1);
  assert.equal(failedCommand[1], "test");
  assert.ok(failedCommand[3].endsWith(join(`reallyme-openid4vp-verifier-${releaseVersion}`, "Cargo.toml")));
});

test("successful publication respects dependency order", () => {
  const result = runFixture();
  assert.equal(result.status, 0, result.stderr);
  assert.deepEqual(result.calls.filter((call) => call[1] === "publish").map((call) => call[3]),
    packageNames);
  assert.ok(
    result.calls
      .filter((call) => call[1] === "publish")
      .every((call) => call.includes("--no-verify")),
  );
  assert.equal(result.calls.filter((call) => call[0] === "curl").length, packageNames.length);
  assert.deepEqual(
    result.calls
      .filter((call) => call[0] === "cargo" && ["package", "publish"].includes(call[1]))
      .map((call) => [call[1], call[3]]),
    packageNames.flatMap((name) => [["package", name], ["publish", name]]),
  );
  assert.equal(result.ledger.schema, "reallyme.openid4vp.crates-publication-ledger.v1");
  assert.equal(result.ledger.state, "completed");
  assert.deepEqual(
    result.ledger.crates.map((entry) => entry.state),
    packageNames.map(() => "published"),
  );
  assert.ok(result.ledger.crates.every((entry) => /^[0-9a-f]{64}$/u.test(entry.archive_sha256)));
});

test("rate-limit exhaustion fails without publishing dependent crates", () => {
  const result = runFixture({ scenario: "exhausted" });
  assert.equal(result.status, 101);
  const publishes = result.calls.filter((call) => call[1] === "publish");
  assert.equal(publishes.length, 12);
  assert.ok(publishes.every((call) => call[3] === "reallyme-openid4vp-proto"));
  assert.equal(result.calls.filter((call) => call[0] === "wait").length, 11);
  assert.equal(result.ledger.state, "in_progress");
  assert.equal(result.ledger.crates[0].state, "attempting");
});

test("transient rate limits retry before publishing dependent crates", () => {
  const result = runFixture({ scenario: "retry" });
  assert.equal(result.status, 0, result.stderr);
  assert.deepEqual(result.calls.filter((call) => call[0] === "wait"), [["wait", 60000]]);
});

test("index visibility advances only after the dependency publication step", () => {
  const result = runFixture({ scenario: "index-lag" });
  assert.equal(result.status, 0, result.stderr);
  const typePackages = result.calls.filter(
    (call) => call[1] === "package" && call[3] === "reallyme-openid4vp-types",
  );
  assert.equal(typePackages.length, 2);
  assert.ok(
    result.calls.findIndex(
      (call) => call[1] === "publish" && call[3] === "reallyme-openid4vp-dcql",
    ) < result.calls.indexOf(typePackages[0]),
  );
  assert.deepEqual(result.calls.filter((call) => call[0] === "wait"), [["wait", 15000]]);
});

test("publication retries when crates.io dependency resolution is briefly stale", () => {
  const result = runFixture({ scenario: "publish-index-lag" });
  assert.equal(result.status, 0, result.stderr);
  assert.equal(
    result.calls.filter(
      (call) => call[1] === "publish" && call[3] === "reallyme-openid4vp-types",
    ).length,
    2,
  );
  assert.deepEqual(result.calls.filter((call) => call[0] === "wait"), [["wait", 15000]]);
});

test("partial publication recovery verifies existing bytes before continuing", () => {
  const result = runFixture({ scenario: "partial" });
  assert.equal(result.status, 0, result.stderr);
  assert.equal(result.calls.filter((call) => call[0] === "curl").length, packageNames.length);
  assert.deepEqual(
    result.calls.filter((call) => call[1] === "publish").map((call) => call[3]),
    packageNames,
  );
  assert.deepEqual(
    result.ledger.crates.map((entry) => entry.state),
    packageNames.map((_name, index) => index < 2 ? "verified_existing" : "published"),
  );
});

test("archive drift between retries fails before a second upload", () => {
  const result = runFixture({ scenario: "tamper-retry" });
  assert.equal(result.status, 1);
  assert.match(result.stderr, /does not match the reviewed package archive/u);
  assert.equal(result.calls.filter((call) => call[1] === "publish").length, 1);
});

test("non-retryable publication errors fail immediately", () => {
  const result = runFixture({ scenario: "failure" });
  assert.equal(result.status, 101);
  assert.equal(result.calls.filter((call) => call[1] === "publish").length, 1);
  assert.equal(result.calls.filter((call) => call[0] === "wait").length, 0);
});

test("archive hash mismatch fails before the first upload", () => {
  const result = runFixture({ corruptChecksum: true });
  assert.equal(result.status, 1);
  assert.equal(result.calls.filter((call) => call[1] === "publish").length, 0);
});

test("publication fails before packaging when the registry credential is absent", () => {
  const result = runFixture({ registryToken: "" });
  assert.equal(result.status, 2);
  assert.match(result.stderr, /registry credential/u);
  assert.ok(result.calls.every((call) => call[1] === "metadata"));
});

test("unapproved publishable crates fail before publication", () => {
  const result = runFixture({ extraPublishable: true });
  assert.equal(result.status, 1);
  assert.match(result.stderr, /not in the approved publish set/u);
  assert.equal(result.calls.filter((call) => call[1] === "publish").length, 0);
});

test("approved crate versions and MSRV fail closed", () => {
  for (const fixture of [
    { version: "0.2.2" },
    { rustVersion: "1.97" },
  ]) {
    const result = runFixture({ mode: "order", ...fixture });
    assert.equal(result.status, 1);
    assert.match(result.stderr, /approved crates\.io publish set validation failed/u);
  }
});

test("metadata enumeration cannot change the approved publish sequence", () => {
  const result = runFixture({ reorderIndependent: true });
  assert.equal(result.status, 0, result.stderr);
  assert.deepEqual(result.calls.filter((call) => call[1] === "publish").map((call) => call[3]),
    packageNames);
});

test("zero-major caret requirements match Cargo compatibility boundaries", () => {
  const [major, minor, patch] = releaseVersion.split(".").map(Number);
  const nextPatch = `${major}.${minor}.${patch + 1}`;
  for (const [requirement, accepted] of [
    ["^0.4.0", true],
    ["^0.4.1", true],
    [`^${releaseVersion}`, true],
    [`=${releaseVersion}`, true],
    [releaseVersion, true],
    ["=0.4.0", false],
    ["=0.4.1", false],
    ["^0.2.0", false],
    ["=0.2.1", false],
    ["0.2.1", false],
    ["^0.1.2", false],
    ["=0.1.2", false],
    ["0.1.2", false],
    ["^0.1.0", false],
    ["^0.1.1", false],
    ["=0.1.1", false],
    ["=0.1.0", false],
    ["0.1.0", false],
    ["^0.0.1", false],
    ["^0.2.2", false],
    [`^${nextPatch}`, false],
    ["^0.5.0", false],
    ["^0.1.0junk", false],
  ]) {
    const result = runFixture({ mode: "order", requirement });
    assert.equal(result.status === 0, accepted, requirement);
    assert.ok(result.calls.every((call) => call[1] === "metadata"));
  }
});
