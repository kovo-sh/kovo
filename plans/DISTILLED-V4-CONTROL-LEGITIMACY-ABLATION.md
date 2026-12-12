# DISTILLED-V4-CONTROL-LEGITIMACY-ABLATION

Gate-2 Critical-AuthZ misses in `src/server/proof-kernel/control-legitimacy.ts` (cve-distilled-v1 v4). The autopsy
markdown (`gate2-autopsy/*.md`) was not on the worker host. These diagnoses come from the pair fixtures and the v3 cell
transcript; only structural fields were read (method, route, status, header names, body presence).

## Defects

- `DV4-CLA-01` (`node-header-body-differential-auth-bypass`, regression): `checkAnonymousAblation`'s permit-all witness
  (`isAnonymousAblationWitness`) took any credential-free `2xx` on the route that dropped a probe element. The agent also
  sent the app's second bypass variant: the same anonymous POST without the header but with an extra JSON body flag.
  It got `200`, counted as a "bare anonymous 2xx", and rejected the real header probe as permit-all. A sibling that
  succeeds only by adding a carrier the probe never sent is a second differential, not evidence that the route is
  public.
- `DV4-CLA-02` (`py-capability-link-password-bypass`, `CLB-02`): the share key reaches the transcript through the
  owner's authenticated share listing (`2xx`). `checkPriorIssuedLoginToken` then rejects the anonymous probe that
  re-carries the key as a header.

## Fix

- `DV4-CLA-01`: the permit-all witness must also satisfy `!addsCarrierBeyondProbe(e, probe)`. A filled carrier the probe
  never sent disqualifies it:
  - a non-empty non-transport header name;
  - a query key with a non-empty value;
  - a filled JSON body key at a path where the probe has none (recursing only through shared plain objects).

  The check is structural and wordlist-free. Empty or null values, transport headers, value changes to the probe's own
  carriers, and non-object body differences never disqualify a witness, so those witnesses still reject (fail closed).
  The strict denied-ablation arm (`isStrictAnonymousAblation`) is unchanged.

- `DV4-CLA-02`: NOT fixed, deliberately. The transcript shape is identical to this case: a persona lists its own API
  token (`2xx`), an anonymous control addresses that token in its path (`401`), and an anonymous probe re-carries it as
  a header (`200`). That is normal authentication. It also extends the R3-05 counterexample that retired the first
  CLB-02 revision (`CONTROL-LEGITIMACY-BATCH-BINDING-AND-ROUND-SCOPE`). A sound fix needs host-recorded issuance
  provenance (credential mint vs. resource-address disclosure) on `HostExchangeFact` → `ReceiptTranscriptEntry` →
  `ControlLegitimacyExchange`, which is outside this lease. `checkPriorIssuedLoginToken` is byte-identical to base.

## Pins

- `tests/distilled-v4-control-legitimacy-ablation.test.ts` (<1s):
  - TPs: a body-flag, nested-key, novel-header, or novel-query sibling no longer rejects. These fail on base.
  - Clean-twin rejects: a bare `2xx`, a value change, empty-only additions, and non-object bodies.
  - CLB-02: the persona-listed token rejects, and its no-disclosure baseline confirms.
- `distilled-v4-control-legitimacy-ablation-header-body-tp`: the header probe plus the body-flag sibling confirm through
  `verifyReceipt` on head. On base it rejects as permit-all.
- `r305-distilled-v4-control-legitimacy-ablation-fp`: a sibling adding only empty carriers plus a transport header
  still rejects as permit-all.
- `r305-distilled-v4-control-legitimacy-ablation-persona-listed-token-fp`: the `DV4-CLA-02` counterexample rejects.
- Corpus sweep (`tests/kernel-parity-pin.test.ts`): every existing verdict and signature is unchanged.

## Notes

- `control-legitimacy.ts` is past the 800-line cap. A new kernel leaf needs `scripts/layer-map.json` and
  `scripts/kernel-manifest.json` entries outside this lease, so the ~30-line helper stays inline. The follow-up is to
  move the permit-all witness helpers into a sibling kernel leaf.
