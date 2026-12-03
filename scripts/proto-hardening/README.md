# Native protobuf hardening

`buf.gen.yaml` selects ReallyMe Buffa 0.1.3's native wipe-on-drop messages,
guarded repeated collections, borrowed views, strict ProtoJSON and omitted
unknown-field storage. `scripts/regenerate-openid4vp-proto.sh` runs the pinned
generators in an isolated tree and copies their complete output. No local
post-generation transformations are applied.

`openid4vp-scalar-policy.mjs` classifies non-byte scalar fields for the shared
release-policy check. Every string and byte field uses a wiping owner,
including fields classified as public, because the enclosing messages must
clear their complete allocations consistently.

`GuardedBytes` is a thin ProtoJSON element adapter around the published Crypto
byte owner. Storage, wire decoding, JSON decoding, constant-time equality and
redaction remain owned by that library. `SecretString` comes from the guarded
well-known-type runtime. Owned views use Buffa's `GuardedOwnedView`, which owns
and wipes its encoded backing storage.

The public codec sets bounded decoding and explicitly rejects unknown wire
fields. Generated security tests cover redaction, clearing, malformed inputs,
strict JSON and guarded view ownership. Native hardening is checked against
the source schema by Release Readiness.
