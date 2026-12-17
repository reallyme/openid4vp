// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { copyFileSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import test from "node:test";

const root = fileURLToPath(new URL("..", import.meta.url));
const script = "scripts/check-published-dependency-resolution.mjs";
const inputs = [script, "Cargo.toml", "Cargo.lock", "crates/formats/Cargo.toml",
  "crates/wallet/Cargo.toml", "crates/verifier/Cargo.toml", "conformance/Cargo.toml",
  "fuzz/Cargo.toml", "fuzz/Cargo.lock"];

const fixturePackages = [
  ["reallyme-buffa", "0.1.3"], ["reallyme-buffa-types", "0.1.3"],
  ["reallyme-crypto-proto", "0.5.5"], ["reallyme-crypto-p256", "0.5.5"],
  ["reallyme-crypto", "0.5.5"], ["reallyme-codec", "0.4.7"],
  ["reallyme-cose", "0.5.2"], ["reallyme-jose", "0.9.0"],
  ["reallyme-openid4vc-profiles", "0.9.2"], ["reallyme-ssi-proto", "0.9.2"],
  ["reallyme-credential-status", "0.9.2"], ["reallyme-mdoc", "0.9.2"],
  ["reallyme-sd-jwt", "0.9.2"], ["reallyme-zk-api", "0.4.2"],
  ["reallyme-cose-proto", "0.5.2"],
  ["reallyme-jose-proto", "0.9.0"],
  ["reallyme-ssi-core", "0.9.2"],
  ["reallyme-trust-x509", "0.9.2"],
];
const fixtureLock = fixturePackages.map(([name, version]) =>
  `[[package]]\nname = "${name}"\nversion = "${version}"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\nchecksum = "${"0".repeat(64)}"\n`,
).join("\n");

function check(mutate = () => {}) {
  const fixture = mkdtempSync(join(tmpdir(), "openid4vp-dependency-check-"));
  try {
    for (const input of inputs) {
      const target = join(fixture, input);
      mkdirSync(dirname(target), { recursive: true });
      copyFileSync(join(root, input), target);
    }
    // Publication-policy cases use synthetic registry records, independently
    // of local source availability in the development checkout.
    for (const manifest of inputs.filter((input) => input.endsWith("Cargo.toml"))) {
      const path = join(fixture, manifest);
      writeFileSync(path, readFileSync(path, "utf8").replace(
        /\bpath\s*=\s*"(?:\.\.\/)+(?:ssi|zk)\/[^"]*",\s*/gu,
        "",
      ));
    }
    for (const lockfile of ["Cargo.lock", "fuzz/Cargo.lock"]) {
      writeFileSync(join(fixture, lockfile), fixtureLock);
    }
    mutate(fixture);
    return spawnSync(process.execPath, [join(fixture, script)], { encoding: "utf8" });
  } finally {
    rmSync(fixture, { recursive: true, force: true });
  }
}

test("synthetic registry records satisfy the published dependency requirements", () => {
  const result = check();
  assert.equal(result.status, 0, result.stderr);
});

test("registry checks reject missing direct versions, foreign sources and missing checksums", () => {
  for (const mutate of [
    (block) => block.replace(/^version = "[^"]+"/mu, 'version = "0.0.0"'),
    (block) => block.replace(/^source = "[^"]+"/mu, 'source = "registry+https://example.invalid/index"'),
    (block) => block.replace(/^checksum = "[^"]+"\n/mu, ""),
  ]) {
    const result = check((fixture) => {
      const lock = join(fixture, "Cargo.lock");
      const manifest = readFileSync(join(fixture, "Cargo.toml"), "utf8");
      const version = /^reallyme-crypto = \{ version = "(?:\^)?([^"]+)"/mu.exec(manifest)?.[1];
      assert.ok(version);
      const blocks = readFileSync(lock, "utf8").split("[[package]]");
      let changed = false;
      writeFileSync(lock, blocks.map((block) => {
        if (block.includes('name = "reallyme-crypto"\n') && block.includes(`version = "${version}"\n`)) {
          changed = true;
          return mutate(block);
        }
        return block;
      }).join("[[package]]"));
      assert.ok(changed);
    });
    assert.equal(result.status, 1);
    assert.match(result.stderr, /published dependency resolution check failed/u);
  }
});

test("both lockfiles reject local SSI even when an unused patch has registry metadata", () => {
  for (const lockfile of ["Cargo.lock", "fuzz/Cargo.lock"]) {
    const result = check((fixture) => {
      const path = join(fixture, lockfile);
      const packages = readFileSync(path, "utf8").split("[[package]]");
      const index = packages.findIndex((block) => block.includes('name = "reallyme-ssi-proto"\n'));
      assert.ok(index > 0);
      const [registryPackage] = packages.splice(index, 1);
      const localPackage = registryPackage.replace(/^(?:source|checksum) = [^\n]+\n/gmu, "");
      writeFileSync(path, [
        packages.join("[[package]]"),
        `[[package]]${localPackage}`,
        `[[patch.unused]]${registryPackage}`,
      ].join("\n"));
    });
    assert.equal(result.status, 1);
    assert.ok(result.stderr.includes(`${lockfile} must resolve reallyme-ssi-proto 0.9.2 from crates.io`));
  }
});

test("both lockfiles reject a second SSI or JOSE package outside the reviewed range", () => {
  for (const lockfile of ["Cargo.lock", "fuzz/Cargo.lock"]) {
    for (const name of [
      "reallyme-ssi-proto", "reallyme-mdoc", "reallyme-ssi-core", "reallyme-jose", "reallyme-jose-proto",
    ]) {
      const result = check((fixture) => {
        const path = join(fixture, lockfile);
        const selected = fixtureLock.split("\n\n").find((record) => record.includes(`name = "${name}"\n`));
        assert.ok(selected);
        const duplicate = selected.replace(/^version = "[^"]+"$/mu, 'version = "0.8.3"');
        writeFileSync(path, `${readFileSync(path, "utf8")}\n${duplicate}\n`);
      });
      assert.equal(result.status, 1);
      assert.ok(result.stderr.includes(`${lockfile} must resolve a single version of ${name}`));
    }
  }
});

test("a compatible patch range never authorizes a local path override", () => {
  const result = check((fixture) => {
    const manifest = join(fixture, "Cargo.toml");
    writeFileSync(manifest, readFileSync(manifest, "utf8").replace(
      /^(reallyme-crypto = \{[^}]+)\}/mu, '$1, path = "../unreviewed" }',
    ));
  });
  assert.equal(result.status, 1);
  assert.match(result.stderr, /must resolve from crates.io/u);
});

test("both workspaces require the ReallyMe runtime alias", () => {
  for (const file of ["Cargo.toml", "fuzz/Cargo.toml"]) {
    const result = check((fixture) => {
      const manifest = join(fixture, file);
      writeFileSync(manifest, readFileSync(manifest, "utf8").replace(
        'package = "reallyme-buffa"', 'package = "buffa"',
      ));
    });
    assert.equal(result.status, 1);
    assert.match(result.stderr, /must select reallyme-buffa as buffa/u);
  }
});

for (const [name, patch, rejectedVersions] of [
  ["reallyme-codec", "0.4.8", ["0.4.6", "0.5.0", "0.4.8-rc.1"]],
  ["reallyme-crypto", "0.5.6", ["0.5.4", "0.6.0", "0.5.6-rc.1"]],
  ["reallyme-crypto-p256", "0.5.6", ["0.5.4", "0.6.0", "0.5.6-rc.1"]],
  ["reallyme-crypto-proto", "0.5.6", ["0.5.4", "0.6.0", "0.5.6-rc.1"]],
  ["reallyme-cose", "0.5.3", ["0.5.1", "0.6.0", "0.5.3-rc.1"]],
  ["reallyme-jose", "0.9.1", ["0.8.3", "0.10.0", "0.9.1-rc.1"]],
  ["reallyme-ssi-proto", "0.9.3", ["0.9.1", "0.10.0", "0.9.3-rc.1"]],
  ["reallyme-mdoc", "0.9.3", ["0.9.1", "0.10.0", "0.9.3-rc.1"]],
  ["reallyme-sd-jwt", "0.9.3", ["0.9.1", "0.10.0", "0.9.3-rc.1"]],
  ["reallyme-openid4vc-profiles", "0.9.3", ["0.9.1", "0.10.0", "0.9.3-rc.1"]],
  ["reallyme-credential-status", "0.9.3", ["0.9.1", "0.10.0", "0.9.3-rc.1"]],
  ["reallyme-zk-api", "0.4.3", ["0.4.1", "0.5.0", "0.4.3-rc.1"]],
]) {
  test(`${name} admits later patches and rejects incompatible lock versions`, () => {
    for (const version of [patch, ...rejectedVersions]) {
      const result = check((fixture) => {
        for (const lockfile of ["Cargo.lock", "fuzz/Cargo.lock"]) {
          const path = join(fixture, lockfile);
          writeFileSync(path, readFileSync(path, "utf8").split("[[package]]").map((block) =>
            block.includes(`name = "${name}"\n`)
              ? block.replace(/^version = "[^"]+"/mu, `version = "${version}"`) : block,
          ).join("[[package]]"));
        }
      });
      assert.equal(result.status, version === patch ? 0 : 1, result.stderr);
    }
  });
}

test("SSI manifest requirements allow compatible patches within the reviewed minor", () => {
  for (const [requirement, expected] of [["^0.9.2", 0], ["0.9.2", 1], ["^0.9.1", 1], ["=0.9.2", 1], [">=0.9.2", 1]]) {
    const result = check((fixture) => {
      const manifest = join(fixture, "Cargo.toml");
      const contents = readFileSync(manifest, "utf8");
      const declaration = 'reallyme-ssi-proto = { version = "^0.9.2"';
      assert.ok(contents.includes(declaration));
      writeFileSync(manifest, contents.replace(declaration,
        `reallyme-ssi-proto = { version = "${requirement}"`));
    });
    assert.equal(result.status, expected, result.stderr);
  }
});

test("Buffa manifests use a caret while both lockfiles match the exact generator release", () => {
  const valid = check();
  assert.equal(valid.status, 0, valid.stderr);
  for (const [manifest, lockfile] of [["Cargo.toml", "Cargo.lock"], ["fuzz/Cargo.toml", "fuzz/Cargo.lock"]]) {
    const exact = check((fixture) => {
      const path = join(fixture, manifest);
      const caret = 'package = "reallyme-buffa", version = "^0.1.3"';
      const contents = readFileSync(path, "utf8");
      assert.ok(contents.includes(caret));
      writeFileSync(path, contents.replace(caret, caret.replace("^", "=")));
    });
    assert.equal(exact.status, 1);
    assert.match(exact.stderr, /buffa must declare \^0\.1\.3/u);

    for (const name of ["reallyme-buffa", "reallyme-buffa-types"]) {
      const result = check((fixture) => {
        const lock = join(fixture, lockfile);
        const contents = readFileSync(lock, "utf8");
        const entry = `name = "${name}"\nversion = `;
        assert.ok(contents.includes(`${entry}"0.1.3"`));
        writeFileSync(lock, contents.replace(`${entry}"0.1.3"`, `${entry}"0.1.4"`));
      });
      assert.equal(result.status, 1);
      assert.ok(result.stderr.includes(`${name} package matching =0.1.3`));
    }
  }
});
