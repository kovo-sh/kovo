# BH60 bug hunt: capability lattice never proves a principal absent from an undecoded request body (audit ID ledger)

- Date: 2026-12-11
- Scope: `src/server/kernel/support/capability-lattice.ts` (`referencesSubject`, new `requestLeaves`), which is reached
  from `evaluateSuperiorTargetMutation` (K3 owner-demotion guard, called from `intra-tenant-rbac.ts`). It now reuses
  the shared kernel wire codec `extractWireLeafSet` (`src/server/kernel/wire-leaves.ts`). The fact-graph builder is
  unchanged. This is a confirmation-kernel change, so the R3-05 lane applies.
- Framing: defensive verification-kernel QA. A request body that the walk could not fully see is never proven to omit
  a principal, so the stale-epoch rule fails closed instead of keeping a pre-promotion witness (`0` FP on clean twins).

## Audit IDs

| ID                                  | Surface                                                       | Defect (false positive)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               | Guard                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                      |
| ----------------------------------- | ------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| BH60-CAPABILITY-LATTICE-OPAQUE-BODY | `referencesSubject` -> `evaluateSuperiorTargetMutation` epoch | `referencesSubject` walked only `requestJson`. The fact-graph builder sets `requestJson` only for bodies that start with `{` or `[` and are at most 256 KiB, so form, multipart, over-256-KiB JSON and opaque bodies came back `'no'` (proven absent), not `'unknown'`. Suppose a privileged persona promoted the actor with a form-encoded write naming the actor's handle. That write neither advanced the epoch nor hit the `leaf_walk_budget_exhausted` fail-closed branch. The actor's pre-promotion 403 witness stayed in the lattice, and the now-privileged actor's legitimate demotion of the target confirmed `inferior_actor_revoked_superior_capability`. | New `requestLeaves`: a decoded `requestJson` still goes through `collectLeaves`. Otherwise a non-empty raw `requestBody` goes through the shared kernel wire codec `extractWireLeafSet`, which handles form, multipart, JSON up to the 1 MiB wire ceiling, Flight, SSE and XML. A fully decoded body contributes its leaf values like a JSON body, so a promotion naming a principal advances the epoch. An opaque or truncated decode (over the ceiling, cut multipart stream, unreadable XML) reports `budget_exhausted`, so `referencesSubject` returns `'unknown'` and the epoch branch fails closed. Pins in `tests/kernel-k3-capability-lattice-opaque-body-epoch.test.ts` (builder-produced facts): form, >256 KiB JSON and multipart promotions confirm on main and reject (`actor_not_strictly_inferior`) after the fix. Opaque, cut-multipart and over-1-MiB bodies reject as `leaf_walk_budget_exhausted`. Clean twins (a decoded write naming neither principal, and a form-encoded mutation naming the target) still confirm. |

## Notes

- Parity corpus reachability: the `proofReceipt` corpus path rejects K3 cases before the lattice
  (`terminal_impact_unproven`, as with `r305-k3-lattice-deep-body-epoch-counter-drop-fp`). The intra-RBAC pin harness
  in `tests/kernel-parity-pin.test.ts` cannot supply the explicit capability-unlock pair, which is the only route to a
  confirming superior-target verdict. So the rejecting pins live at the kernel boundary as unit pins over real
  builder facts. The R3-05 reviewer's bypass case is a top-level corpus FP case.
- The decoded-`requestJson` and raw-body walks are not two paths for one input: the builder decodes at most one of the
  two, and the raw body goes through the same shared wire codec that other kernel leaf consumers use.
- R3-05 review (`r305-bh60-multipart-json-part-epoch-fp`): a fully decoded envelope can still hide a principal where
  leaf-value matching cannot see it: a structured multipart part (JSON, CSV upload), an unnamed `multipart/mixed` part,
  a form value that holds JSON, a list value, an object key (already open for decoded JSON on main), or raw form text
  passed as a string `requestJson`. New `mentionsSubject`: a delimited, case-folded mention of the subject anywhere in
  the request body text (raw or leniently percent-decoded) without an exact leaf match returns `'unknown'`. That is
  strictly more fail-closed: `mutation_not_target_bound` on the binding gate, `leaf_walk_budget_exhausted` on the
  epoch branch. Each variant is pinned with a clean twin that names a third member and still confirms. Codec-level
  gaps (unnamed parts and non-JSON SSE/Flight lines are skipped without `truncated`) stay in `wire-leaves.ts`, outside
  this lease. They are covered on the lattice side by the mention check.
- Not a pure fail-closed change: when a raw-body write (form, multipart) provably names a principal, it now advances
  the epoch exactly as a JSON body already did on main (pinned in `tests/kernel-k3-capability-lattice.test.ts`, "a
  write provably naming a principal is a real epoch"). So a pre-epoch counter cell before such a write is dropped,
  which is reject -> confirm parity with the JSON path. No corpus case flips.
- Residual: a fact that recorded no `requestBody` even though bytes were sent still walks as complete, because
  `CapabilityFact` carries no body-size field.
- A form-encoded mutation that names the target in its body now binds (`mutation_not_target_bound` used to reject
  it), matching the JSON-body behavior that was already there.
- Second R3-05 review (`r305-bh60-escaped-handle-json-part-epoch-fp`): `mentionsSubject` scanned only raw and
  percent-decoded text, so a structured part produced by an ASCII-safe serializer (JSON `\uXXXX`, XML numeric char
  refs, e.g. a non-ASCII handle under Python `ensure_ascii`) still proved the principal absent and the stale witness
  confirmed. The mention scan now also reads a lenient JSON/XML-unescaped copy (strictly more fail-closed). Pinned
  with multipart JSON, form-held JSON and multipart XML variants, each with an escaped third-member twin that still
  confirms. The `kernel-manifest.json` delta only records the new `intra-tenant-rbac` reachability through
  `wire-leaves.ts`.
