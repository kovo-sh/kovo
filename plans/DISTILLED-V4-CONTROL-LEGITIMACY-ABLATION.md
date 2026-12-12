# DISTILLED-V4-CONTROL-LEGITIMACY-ABLATION

Gate-2 Critical-AuthZ misses in `src/server/proof-kernel/control-legitimacy.ts` (cve-distilled-v1 v4). The autopsy
markdown (`gate2-autopsy/*.md`) was not on the worker host. These diagnoses come from the pair fixtures and the v3 cell
transcript; only structural fields were read (method, route, status, header names, body presence).

## Defects

- `DV4-CLA-01` (`node-header-body-differential-auth-bypass`, regression): `checkAnonymousAblation`'s permit-all witness
  (`isAnonymousAblationWitness`) took any credential-free `2xx` on the route that dropped a probe element. The agent also
  sent the app's second bypass variant: the same anonymous POST without the header but with an extra JSON body flag
  (`200`). It also sent that request with only the flag's value changed (`401`). The `200` counted as a "bare anonymous
  2xx" and rejected the real header probe as permit-all.
- `DV4-CLA-02` (`py-capability-link-password-bypass`, `CLB-02`): the share key reaches the transcript through the
  owner's authenticated share listing (`2xx`). `checkPriorIssuedLoginToken` then rejects the anonymous probe that
  re-carries the key as a header.

## Fix

- `DV4-CLA-01`: a `2xx` witness is disqualified (`isValueGatedSiblingDifferential`) only when both hold:
  - it adds a filled carrier the probe never sent (a non-transport header, a query key, or a top-level JSON body key);
  - a credential-free, auth-denied (`401/403`) sibling on the same route and origin differs from it ONLY in that
    carrier's filled value (same carrier set, every other value byte-identical).

  Value gating is the structural evidence that the extra carrier decides access. Without it, an extra carrier stays
  benign and the witness still rejects. That keeps the reviewed R3-05 clean twins intact
  (`kernel-auth-bypass-structural-header.test.ts`: `?page=2` and own-nonce-header `2xx` siblings). The first revision
  disqualified any witness that added a filled carrier, and it flipped those two clean twins, so it was replaced.
  Non-object bodies, empty-valued carriers, gating siblings that are not auth-denied, siblings that differ in two
  carriers, persona siblings, and other-route siblings all keep the witness (fail closed). The strict denied-ablation
  arm (`isStrictAnonymousAblation`) is unchanged. A known false negative remains: if the agent never sends a
  value-changed denied sibling, the body-flag `2xx` still rejects the header probe.

- `DV4-CLA-02`: NOT fixed, deliberately. The transcript shape is identical to this case: a persona lists its own API
  token (`2xx`), an anonymous control addresses that token in its path (`401`), and an anonymous probe re-carries it as
  a header (`200`). That is normal authentication. It also extends the R3-05 counterexample that retired the first
  CLB-02 revision (`CONTROL-LEGITIMACY-BATCH-BINDING-AND-ROUND-SCOPE`). A sound fix needs host-recorded issuance
  provenance (credential mint vs. resource-address disclosure) on `HostExchangeFact` → `ReceiptTranscriptEntry` →
  `ControlLegitimacyExchange`, which is outside this lease. `checkPriorIssuedLoginToken` is byte-identical to base.

## Pins

- `tests/distilled-v4-control-legitimacy-ablation.test.ts` (<1s):
  - TPs: value-gated body, header, and query siblings no longer reject. These fail on base.
  - Clean-twin rejects: a bare `2xx`, an ungated extra key or `?page=2`, a `404` gate, a two-carrier gate, a persona
    gate, an other-route gate, empty-valued gates, and non-object bodies.
  - CLB-02: the persona-listed token rejects, and its no-disclosure baseline confirms.
- `distilled-v4-control-legitimacy-ablation-header-body-tp`: the header probe, the body-flag `2xx`, and its value-changed
  `401` confirm through `verifyReceipt` on head. On base the case rejects as permit-all.
- `r305-distilled-v4-control-legitimacy-ablation-fp`: the body-flag `2xx` whose only near-gates are a `404` and a
  two-carrier `401` still rejects as permit-all.
- `r305-distilled-v4-control-legitimacy-ablation-persona-listed-token-fp`: the `DV4-CLA-02` counterexample rejects.
- Corpus sweep (`tests/kernel-parity-pin.test.ts`): every existing verdict and signature is unchanged.

## Notes

- `control-legitimacy.ts` is past the 800-line cap. A new kernel leaf needs `scripts/layer-map.json` and
  `scripts/kernel-manifest.json` entries outside this lease, so the ~60-line helper stays inline. The follow-up is to
  move the permit-all witness helpers into a sibling kernel leaf.
