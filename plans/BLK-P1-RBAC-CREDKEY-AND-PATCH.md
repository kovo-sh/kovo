# BLK-P1: intra-tenant RBAC credential identity and structural PATCH parity (audit ID ledger)

- Date: 2026-12-10
- Scope: `src/server/kernel/oracles/{intra-tenant-rbac,intra-tenant-rbac-helpers,field-scope-rls}.ts`,
  `src/server/verify/inline/live-tenancy-baseline-helpers.ts`.
- Framing: defensive verification-kernel QA. Tightening only: no previously rejected input can now confirm.
- Pins: `tests/kernel-intra-tenant-rbac.test.ts` (each FP shape rejects, each clean twin confirms; every FP shape
  confirmed on the base tree).

## Audit IDs

- `BLK-P1-CREDKEY`: K3 session checks (superior-target readback, same-actor capability unlock, enum-role readback,
  GraphQL null-delete) compared only `authorization` / `cookie`. API-key or attested-header sessions read as "no
  credential", so two different keys passed as one session and a target session was never proven distinct from the
  actor. Guard: `credIdentity` / `credParity` over `credentialHeaderEntries` (canonical + attested). `same` / `distinct`
  need both sides keyed. A masked or one-sided credential is `unknown` and proves neither. `credKey` stays as the
  premises shim until C50/C51.
- `BLK-P1-MASKED-CRED`: a broker-masked placeholder (`[redacted]`, `***`) is identical for any two sessions, yet it bound
  K3 sessions and `field-scope-rls` witness sessions. Guard: masked material is never a credential. `field-scope-rls`
  keeps the two-header `credPair` until the serialized manifest wave can let it reach the attested identity, but masked
  `credPair` material now has `hasCred` false and fails the alias check closed.
- `BLK-P1-PATCH-PARITY`: benign PATCH readbacks were classified by privilege key/value wordlists. Non-string writes,
  un-echoed writes, and unlisted request headers confirmed. Guard: structural parity. A readback PATCH must be
  query-free, with string field writes echoed by its own response. Those writes must be disjoint from the probe's
  written keys, value tokens, and the readback field. They must edit fields already observed as strings on the probe
  or peer readback. Every non-protocol header it sends must also be sent by the probe with the same value.
- `BLK-P1-R305-PRIV-FLOOR` (R3-05 review): structural parity alone accepted a readback PATCH that writes an
  already-observed privilege-alias string field, which is neither the readback field nor a probe key or value. On a
  clean twin that write, not the soft-200 probe, flips the role readback. Guard: main's privilege key/value floor
  (`FORBIDDEN_PATCH_KEY_RE` / `PRIV_WORD_RE` / rank >= 3) stays under the structural checks for body writes and
  probe-parity headers. Pin: `v10-intra-tenant-rbac-r305-blk-p1-priv-alias-readback-patch-fp`.
- `BLK-P1-SEQ`: `seqOrdered` treated a missing `seq` as ordered. Guard: both numeric and strictly increasing, or fail
  closed.

## Residual

- `field-scope-rls` attested identity: gated on a `kernel-manifest.json` `reachableFrom` regen (manifest wave).
- `REDACTED_RE` in `field-scope-rls` is live and pinned by the `[REDACTED]` mask TP in
  `tests/kernel-k2a-field-scope-rls.test.ts`. Retiring it changes a TP verdict, so it needs its own reviewed stream.
