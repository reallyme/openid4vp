# Protocol Vectors

This directory owns reusable, implementation-independent OpenID4VP vectors:

- `vectors/protojson/` contains canonical generated ProtoJSON examples and malicious
  boundary inputs.
- `vectors/protobuf/` contains the matching protobuf bytes as reviewable lowercase
  hexadecimal text.
- `vectors/dc-api/` and `vectors/mdoc/` contain reusable protocol-flow examples.
- `openid4vp-malicious-json.json` contains parser accept/reject cases shared by
  the conformance harness.
- `openid4vp-x509-request-binding.json` contains cross-implementation vectors
  for OpenID4VP 1.0 Final Section 5.9.3, RFC 7515 Section 4.1.6, RFC 8399
  Section 2.3, and the repository's strict endpoint-authority policy.

OIDF runner configuration and standards-suite-specific interoperability
fixtures remain under `conformance/`.

The Rust runtime and the Python conformance driver share the verifier launch
and evidence fixtures in `crates/runtime/tests/fixtures/protojson/`. The
runtime crate includes them so its packaged tests can run from the archive.

Regenerate the Rust fixtures with the workspace toolchain. Signed fixtures
are reproducible. The encrypted response examples use fresh JOSE randomness
when written and are authenticated against the generated payload during checks.

```sh
OPENID4VP_WRITE_FIXTURES=1 cargo test --locked -p reallyme-openid4vp-conformance --all-features --test fixture_generation
```

Run the Python generator with the conformance runner requirements installed.
Omit `--write` to check the shared verifier and Wallet fixtures.

```sh
python3 conformance/scripts/generate_control_fixtures.py --write
```
