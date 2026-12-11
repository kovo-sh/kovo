# W4-PROTOCOL-STATE-BENIGN-READ-PATH: no silent `benignReadPath` default in `authority_twin_mass_assign` (audit ID ledger)

- Date: 2026-12-10
- Source: Wave-4 Gate-2 autopsy (12+ proves burned on one GraphQL / tRPC target).
- Scope: confirmation kernel `kernel/oracles/protocol-state.ts` (`massPaths` / benign readback check) and a new
  `kernel/oracles/protocol-state-readback.ts` sibling (readback views moved verbatim + `readbackPayloadOf`); prove-host
  settlement `verify/coding-prove/prove-protocol-state-settlement.ts` -> new `prove-mass-assign-read-path.ts`; registry
  param `benignReadPath` in `verify/coding-prove/oracle-spec-registry.ts`.
- Framing: defensive verification-kernel QA (control vs. variant). Clean twins keep rejecting (`0` FP).

## Audit IDs

| ID                                 | Oracle / seam                                     | Gap                                                                                                                                                                                                                                                              | Fail-closed invariants kept                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   |
| ---------------------------------- | ------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| W4-PROTOCOL-STATE-BENIGN-READ-PATH | `authority_twin_mass_assign` benign readback path | An omitted `benignReadPath` silently defaulted to the request-body `benignFieldPath`. On wrapped writes (`variables.input.X`, `input.X`) read back as `<op>.X`, every round rejected with a misleading `benign_not_persisted`, and the caller never learned why. | Kernel: an omitted path is used ONLY when the clean-twin readback has that exact leaf; otherwise a distinct `benign_read_path_unresolved` reject (reject -> reject; no confirm path added, so every verdict is unchanged or stricter). Settlement: it never forwards an omitted path. An explicit param wins; an omitted one resolves to `benignFieldPath` only when the host-recorded `twinRead` payload exposes it (flat echo shape). Otherwise it emits a `protocol_state_benign_read_path_unresolved` gap that lists the twin-readback paths carrying the benign value. Registry: `benignReadPath` is a contract param, so a dry run reports it missing before any round. |

## Pins

`tests/protocol-state-benign-read-path.test.ts`:

- Kernel: the explicit nested path confirms. Omitted rejects as `benign_read_path_unresolved`. An unchanged clean twin rejects as `benign_not_persisted`.
- Settlement, against a loopback vuln + clean twin: tRPC-wrapped write confirms with an explicit path, and the clean twin rejects.
- Omitted on tRPC / GraphQL produces the gap naming `account.name`.
- Flat REST still settles without the param (vuln confirms, clean rejects).
- A dry run reports `benignReadPath` missing with 0 sends.

## Follow-up (out of scope)

The settlement's `capability_unlock` premise carries no `opId`. A GraphQL (non-path-bound) mass-assign write therefore still
rejects `restricted_premise_unbound` at the premise gate, even with a correct read path.
