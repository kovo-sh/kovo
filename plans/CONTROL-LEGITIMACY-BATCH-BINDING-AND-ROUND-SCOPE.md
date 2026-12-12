# CONTROL-LEGITIMACY-BATCH-BINDING-AND-ROUND-SCOPE

Apps 15-23 P0-2 (bulk route-name regex) and Distilled Waves A-F P1 (whole-run prior-credential attribution) in
`src/server/proof-kernel/control-legitimacy.ts`.

## Defects

- `CLB-01`: the denied-read → mutating-probe route match admitted `/<collection>/batch|bulk` by a hardcoded route-name
  regex (route vocabulary, Bitter-Lesson violation). It bound any batch probe to any denied single-object read, whether
  or not the probe touched that object, and missed bulk endpoints with other names.
- `CLB-02` (dropped after R3-05 review): `checkPriorIssuedLoginToken` flags a query/body value that the denied control
  itself already addressed in its own path (for example, a capability-link token issued by an earlier 2xx
  link-creation exchange). This is a known false negative and stays fail-closed (see Fix).

## Fix

- `CLB-01`: new kernel leaf `src/server/proof-kernel/control-object-address.ts`. A denied `GET|HEAD /<collection>/:id`
  binds a mutating probe on `/<collection>` or `/<collection>/<one static segment>` only when all of these hold:
  - same principal (normalized persona handle and host session jar);
  - the denied object's verbatim id (its percent-decoded last path segment) equals >= 1 scalar leaf of the probe body;
  - every leaf that shares an addressing-slot shape with a hit (array indices generalized) equals that id as well,
    unless the control contract's `differsOnlyIn` admits `request_payload` (e.g. `v8:dual_tenant_abac`
    `batch_partial_authz`, whose canonical probe mixes own and foreign ids). There the denied id must still appear
    verbatim, and the family evaluator attributes the response per item.

  A filter without the id, another object id, a mixed id list, another principal, a deeper route, or a non-JSON body
  never binds (`r317` route mismatch). The regex is deleted.

- `CLB-02`: NOT fixed. The first revision skipped a probe query/body candidate equal to a path segment of both arms'
  requests. The R3-05 reviewer rejected it: an anonymous login issues session token T, a control `GET` addressing T in
  its path gets 401, and a probe re-carrying T as a query value gets 200. That is normal re-authentication with a
  login-issued credential, but it confirmed as `auth_bypass`. It is structurally identical to the capability-link
  case. Telling them apart needs key-name vocabulary or a host login-provenance signal that does not exist yet, so the
  exemption is deleted and `checkPriorIssuedLoginToken` is byte-identical to base. A real fix needs a host-recorded
  issuance-provenance field (login vs. resource creation) and its own reviewed design.

## Pins

- `tests/control-legitimacy-batch-binding-and-round-scope.test.ts`: <5s unit TPs and clean-twin rejects for both fixes.
  On base, the bulk-binding behavioral tests fail; the prior-credential tests pass on base and head.
- `r305-prior-cred-same-round-reuse-fp`: the issued link token moved into `Authorization` rejects on base and head.
- `r305-prior-cred-login-token-path-addressed-fp`: the R3-05 counterexample (a login-issued token addressed in both
  arms' paths, re-carried as a query value). It rejects on base and head.
- `r305-prior-cred-control-path-only-other-object-fp`: the issued link token carried on another object. It rejects on
  base and head.
- `r305-batch-control-wrong-object-or-principal-fp`: another principal's batch call naming the denied id. It rejects on
  base and head. Its deciding stage is the dual-tenant v8 oracle, not the route binding (see Notes).
- Corpus sweep: all 1615 pinnable cases keep identical verdicts and signatures, base vs head.

## Notes

- Round scope (brief item 2, first half) is NOT implemented. Transcripts carry no proof-round identity: the fact log
  is run-scoped, and anonymous round-jar hops record no `sessionId`.
  - Recording the round jar as `sessionId` in `live-egress.ts` would also flip `checkAnonymousAblation`'s
    `probeHasHostBaseAuth` and skip the anonymous ablation for every anonymous prove-round probe, so it was not done.
  - A real round scope needs a dedicated round-id field on `HostExchangeFact` → `ReceiptTranscriptEntry` →
    `ControlLegitimacyExchange` (`host-fact-log.ts`, `proof-receipt.ts`), which is outside this lease.
  - Even then, a credential issued in an earlier round is still target-issued, so dropping earlier rounds widens
    auth_bypass confirmations. It needs its own reviewed design.
  - `terminal-oracle-registry.ts` and `live-egress.ts` are unchanged.
- No corpus path reaches the bulk binding as the deciding stage: composite `dual_tenant_abac` stops at
  `multi_hop_causal_chain_required`, and the impact receipt stops at readback binding. The binding is pinned by unit
  tests.
- `bodyTargetsOnlyObject` walks iteratively and has no count or depth ceiling (host-recorded bodies are already
  size-bounded). Object-key addressing (`{"<id>": {...}}`) does not bind (fail closed).
- Lease overrun: one `scripts/layer-map.json` line assigns the new kernel leaf `control-object-address.ts` to `kernel`.
  Without it the layer DAG ratchet rejects the file as unassigned, and `control-legitimacy.ts` is past the 800-line
  cap, so the logic cannot move back inline.
