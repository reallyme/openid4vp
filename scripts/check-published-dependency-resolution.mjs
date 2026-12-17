#!/usr/bin/env node
// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";

const root = resolve(fileURLToPath(new URL("..", import.meta.url)));
const cratesIoSource = "registry+https://github.com/rust-lang/crates.io-index";
// The lockfiles select the exact runtime and types used by the generator.
const generatorBoundPackages = new Set(["reallyme-buffa", "reallyme-buffa-types"]);
const ssiVersion = "0.9.3";
const joseVersion = "0.9.0";
const cryptoVersion = "0.5.5";
const ssiReleasePackages = new Set([
  "reallyme-openid4vc-profiles",
  "reallyme-ssi-proto",
  "reallyme-credential-status",
  "reallyme-mdoc",
  "reallyme-sd-jwt",
  "reallyme-ssi-core",
  "reallyme-trust-x509",
]);
const singleVersionPackages = new Set([
  ...ssiReleasePackages,
  "reallyme-jose",
  "reallyme-jose-proto",
]);
const manifestDependencies = [
  { manifest: "Cargo.toml", name: "buffa", package: "reallyme-buffa", version: "0.1.3" },
  { manifest: "Cargo.toml", name: "buffa-types", package: "reallyme-buffa-types", version: "0.1.3" },
  { manifest: "Cargo.toml", name: "reallyme-crypto-proto", version: cryptoVersion },
  { manifest: "fuzz/Cargo.toml", name: "buffa", package: "reallyme-buffa", version: "0.1.3" },
  { manifest: "Cargo.toml", name: "reallyme-jose", version: joseVersion },
  { manifest: "Cargo.toml", name: "reallyme-codec", version: "0.4.7" },
  { manifest: "Cargo.toml", name: "reallyme-cose", version: "0.5.2" },
  { manifest: "Cargo.toml", name: "reallyme-crypto", version: cryptoVersion },
  {
    manifest: "Cargo.toml",
    name: "reallyme-crypto-p256",
    version: cryptoVersion,
  },
  {
    manifest: "Cargo.toml",
    name: "reallyme-openid4vc-profiles",
    version: ssiVersion,
  },
  {
    manifest: "Cargo.toml",
    name: "reallyme-ssi-proto",
    version: ssiVersion,
  },
  {
    manifest: "Cargo.toml",
    name: "reallyme-credential-status",
    version: ssiVersion,
  },
  {
    manifest: "crates/formats/Cargo.toml",
    name: "reallyme-mdoc",
    version: ssiVersion,
  },
  { manifest: "conformance/Cargo.toml", name: "reallyme-mdoc", version: ssiVersion },
  {
    manifest: "Cargo.toml",
    name: "reallyme-sd-jwt",
    version: ssiVersion,
  },
  {
    manifest: "crates/wallet/Cargo.toml",
    name: "reallyme-zk-api",
    version: "0.4.2",
  },
  {
    manifest: "crates/verifier/Cargo.toml",
    name: "reallyme-zk-api",
    version: "0.4.2",
  },
  { manifest: "fuzz/Cargo.toml", name: "reallyme-codec", version: "0.4.7" },
  { manifest: "fuzz/Cargo.toml", name: "reallyme-crypto", version: cryptoVersion },
  { manifest: "fuzz/Cargo.toml", name: "reallyme-jose", version: joseVersion },
];
const rootLockedDependencies = [
  { name: "reallyme-buffa", version: "0.1.3" },
  { name: "reallyme-buffa-types", version: "0.1.3" },
  { name: "reallyme-crypto-proto", version: cryptoVersion },
  { name: "reallyme-jose", version: joseVersion },
  { name: "reallyme-codec", version: "0.4.7" },
  { name: "reallyme-cose", version: "0.5.2" },
  { name: "reallyme-crypto", version: cryptoVersion },
  { name: "reallyme-crypto-p256", version: cryptoVersion },
  ...Array.from(ssiReleasePackages, (name) => ({ name, version: ssiVersion })),
  { name: "reallyme-cose-proto", version: "0.5.2" },
  { name: "reallyme-jose-proto", version: joseVersion },
  { name: "reallyme-zk-api", version: "0.4.2" },
];
const fuzzLockedDependencies = rootLockedDependencies.filter(
  // The shared profile facade is not reached by the fuzz targets.
  ({ name }) => name !== "reallyme-openid4vc-profiles",
);

function fail(message) {
  console.error(`published dependency resolution check failed: ${message}`);
  process.exit(1);
}

function escapeRegExp(value) {
  return value.replace(/[.*+?^${}()|[\]\\]/gu, "\\$&");
}

function matchesLockedVersion({ name, version: minimum }, actual) {
  if (generatorBoundPackages.has(name)) return actual === minimum;
  if (typeof actual !== "string") return false;
  const stable = /^0[.](0|[1-9][0-9]*)[.](0|[1-9][0-9]*)$/u;
  const floor = stable.exec(minimum);
  const candidate = stable.exec(actual);
  if (floor === null || candidate === null || floor[1] !== candidate[1]) return false;
  // Cargo uses the first nonzero component as the upper compatibility bound.
  if (floor[1] === "0") return actual === minimum;
  // Decimal comparison preserves correctness without narrowing Cargo versions.
  return candidate[2].length > floor[2].length ||
    (candidate[2].length === floor[2].length && candidate[2] >= floor[2]);
}

for (const { manifest, name, version, package: registryPackage } of manifestDependencies) {
  const manifestContents = readFileSync(resolve(root, manifest), "utf8");
  const dependencyPattern = new RegExp(
    `^${escapeRegExp(name)}\\s*=\\s*\\{([^}]+)\\}$`,
    "gmu",
  );
  const matches = [...manifestContents.matchAll(dependencyPattern)];
  if (matches.length !== 1 || matches[0][1] === undefined) {
    fail(`${manifest} must declare ${name} exactly once`);
  }

  const declaration = matches[0][1];
  const versionPattern = new RegExp(
    `version\\s*=\\s*"\\^${escapeRegExp(version)}"`,
    "u",
  );
  if (!versionPattern.test(declaration)) {
    fail(`${name} must declare ^${version}`);
  }
  if (registryPackage !== undefined) {
    const packageAlias = new RegExp(`package\\s*=\\s*"${escapeRegExp(registryPackage)}"`, "u");
    if (!packageAlias.test(declaration)) {
      fail(`${manifest} must select ${registryPackage} as ${name}`);
    }
  }
  if (/\b(?:git|path)\s*=/u.test(declaration)) {
    fail(`${name} must resolve from crates.io`);
  }
}

function readLockedPackages(lockfile) {
  return readFileSync(resolve(root, lockfile), "utf8")
    // Cargo records unused patches in separate tables. Their sources and
    // checksums do not describe packages selected by the resolver.
    .split(/^(?=\[)/mu)
    .filter((block) => /^\[\[package\]\]\r?\n/u.test(block))
    .map((block) => ({
      name: block.match(/^name = "([^"]+)"$/mu)?.[1],
      version: block.match(/^version = "([^"]+)"$/mu)?.[1],
      source: block.match(/^source = "([^"]+)"$/mu)?.[1],
      checksum: block.match(/^checksum = "([0-9a-f]{64})"$/mu)?.[1],
    }));
}

function validateLockedPackage(lockfile, packages, expected) {
  const candidates = packages.filter(({ name }) => name === expected.name);
  // Distinct JOSE or SSI package IDs split the types shared across protocol boundaries.
  if (singleVersionPackages.has(expected.name) && candidates.length > 1) {
    fail(`${lockfile} must resolve a single version of ${expected.name}`);
  }
  // Manifests define the supported ranges. Each lockfile must identify the
  // exact crates.io artifact selected within those ranges.
  const matches = candidates.filter(({ version }) => matchesLockedVersion(expected, version));
  if (matches.length !== 1) {
    const requirement = `${generatorBoundPackages.has(expected.name) ? "=" : "^"}${expected.version}`;
    fail(`${lockfile} must contain exactly one ${expected.name} package matching ${requirement}`);
  }

  const [cargoPackage] = matches;
  if (cargoPackage.source !== cratesIoSource) {
    fail(
      `${lockfile} must resolve ${expected.name} ${expected.version} from crates.io`,
    );
  }
  if (cargoPackage.checksum === undefined) {
    fail(`${lockfile} must lock the crates.io checksum for ${expected.name}`);
  }
}

const rootPackages = readLockedPackages("Cargo.lock");
for (const expected of rootLockedDependencies) {
  validateLockedPackage("Cargo.lock", rootPackages, expected);
}

const fuzzPackages = readLockedPackages("fuzz/Cargo.lock");
for (const expected of fuzzLockedDependencies) {
  validateLockedPackage("fuzz/Cargo.lock", fuzzPackages, expected);
}

console.log(
  `published dependency resolution check passed for ${rootLockedDependencies.length} locked crates`,
);
