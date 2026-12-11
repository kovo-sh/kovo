# BH36 bug hunt: serial-twin race arms bound by full request identity (audit ID ledger)

- Date: 2026-12-10
- Scope: the `serial_twin_race` custody adapter (`verify/inline/non-authz-dispatch.ts` `protocolExchangeOf`), the
  prove race transcript (`coding-prove/prove-protocol-state-settlement.ts` `raceTranscriptOf` / `shapeSerialTwinRace`),
  and a new shared helper (`verify/inline/race-twin-request-identity.ts`). This is an adapter-only fix: no
  confirmation-kernel bytes change (`protocol-state.ts` / `protocol-state-helpers.ts` are untouched), so the R3-05
  lane does not apply.
- Framing: defensive verification-kernel QA. The serial twin must be the same request as the parallel burst, or the
  race verdict compares two different operations (`0` FP on clean twins).

## Audit IDs

| ID | Surface | Defect (false positive) | Guard |
|----|---------|-------------------------|-------|
| BH36-RACE-TWIN-REQUEST-BINDING | `protocolExchangeOf` -> kernel `twinSignature` / `sameTarget` | Race arms were forwarded without `requestJson`, and the prove race transcript never stored request bodies. `twinSignature` therefore hashed only `principal + canonicalJson(undefined)`, and `sameTarget` drops the query. A parallel burst of a repeatable operation and a serial twin of a once-only operation on one multiplexed path (GraphQL operation, RPC method, `?action=` parameter) passed `twin_request_mismatch` and confirmed `race_condition`. | Each arm's `requestJson` is now its host-custody request identity `{ query, mediaType, body }`. The query is canonical (pairs stably sorted by key, duplicate keys and their order kept). The body is decoded once: JSON, else url-encoded form via the shared `decodeFormBody` (also used by the CSRF `requestJsonOf`), else raw text, with a tag so encodings never collide. Only the twin's own host-attested fresh-state token (minted `mutationCanary` plaintext or `kovo.adopt` value, the new required `RaceTwinStateCustody.freshStateToken`) is abstracted, and only at whole JSON, form or query string values. Fail closed: a missing record, or a stored body whose SHA-256 differs from the recorded `bodySha256` (unreadable or truncated), forwards no path, so the kernel rejects with `missing_arm`. Pins in `tests/race-twin-request-identity.test.ts`: the body-dispatched and query-dispatched rejecting cases confirm on main and reject after the fix. Clean positives (identical requests apart from each twin's own token, and reordered query keys) still confirm. The end-to-end adopted-token race in `tests/prove-preflight-and-settlement-v2.test.ts` still confirms. |

## Notes

- Parity corpus cases feed kernel inputs directly. With an unchanged kernel they cannot tell main apart from this
  fix, so the pins live at the adapter boundary (adapter + `dispatchNonAuthzCustody`).
- Residual (out of scope): operations dispatched only by a request header (for example a method-override or
  RPC-target header) are still not bound. Twins legitimately differ in per-request headers (idempotency keys,
  request ids, CSRF tokens), and choosing which headers count as identity without a header wordlist (seam rule R2)
  needs host-attested dispatch facts. Ticket a follow-up if a target needs it.
