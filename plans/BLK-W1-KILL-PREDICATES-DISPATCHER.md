# BLK-W1: kill the dead fact-graph predicate dispatcher (audit ID ledger)

- Framing: defensive verification-kernel QA (BL-AUDIT-KERNEL Wave 1, `blk-w1-kill-predicates-dispatcher`, R3-05 lane).
- Scope: `src/server/kernel/fact-graph/{predicates,text-codecs,types}.ts`, `scripts/gen-kernel-manifest.ts`,
  `scripts/kernel-manifest.json`.

## Audit IDs

| ID       | Surface                            | Defect                                                                                                                                                                                                                                                | Guard                                                                                                                                                                                                                                                                                           |
| -------- | ---------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| BLK-W1-1 | kernel manifest seed               | `gen-kernel-manifest.ts` seeded `predicates.ts` from `evaluateFactGraphPredicate`, a dispatcher with zero production callers; its clause cluster (`hasInterveningStateGrant`, `verifyControlBeforeProbe`, `verifyTargetBoundReadback`) was test-only. | The seed is the live `hasPublicAccessVeto` (all protocol codec files and `operation-ir.ts` stay manifest-covered; file set unchanged at 119); the dispatcher, its clause cluster, and its four query types are deleted.                                                                         |
| BLK-W1-2 | fact-graph request reflection      | `hasReflectionInRequest` canonicalized only the first 64 KiB of each request part, checked at most 512 sliding windows, and dropped request-JSON leaves past its walk ceilings, so an encoded or split needle past a ceiling escaped.                 | Every part is canonicalized whole, every sliding window is checked (one linear set scan for long needles), a clipped request-JSON walk appends the full serialization, and an unserializable clipped tree fails closed as reflected.                                                            |
| BLK-W1-3 | fact-graph request reflection      | Transport-plane request header values (`user-agent`, `host`, `accept`, ...) were never scanned, so a needle echoed only through one of them read as unreflected.                                                                                      | Every request header key and value is a reflection part; pinned by `v10-tenancy-canary-transport-header-reflection-fp` (defense-in-depth: tenancy_canary's raw request-text scan also rejects it).                                                                                              |
| BLK-W1-4 | fact-graph percent/base64 decoding | Percent-escape runs and base64 payloads were decoded byte-wise as Latin-1, so a UTF-8-encoded non-ASCII needle never matched its decoded form.                                                                                                        | Byte runs decode as strict UTF-8 (invalid UTF-8 keeps Latin-1), and `hasReflectionInRequest` also scans the legacy Latin-1 reading in a parallel part list, so the reflected set stays a superset of main's (R3-05 review; pinned by `v10-tenancy-canary-utf8-zero-width-split-reflection-fp`). |

## Residuals

- `hasReflectionInRequest` is also a positive requirement (mint carries the canary / callback carries state) in
  `field-scope-rls.ts`, `identity-binding.ts`, and `dual-principal-binding.ts`. The one fail-closed path (unserializable
  clipped request JSON) answers "reflected", which is the conservative answer only for echo vetoes; JSON-parsed request
  trees are always serializable, so the path is unreachable from wire evidence, but a polarity-aware result type would
  remove the asymmetry.
- `graph.interveningMutations` stays live (`field-scope-rls`, `intra-tenant-rbac`, `intra-tenant-rbac-premises`); only the
  dead dispatcher's consumer was removed.
- `victim-setup-idor.ts` decodes Basic credentials with `decodeBase64Ascii` (now UTF-8 first) into a veto digest set; a
  non-ASCII credential whose Latin-1 mojibake (not its UTF-8 reading) appears as a setup response leaf would no longer
  match. Passing both readings there is a follow-up outside this lease.
