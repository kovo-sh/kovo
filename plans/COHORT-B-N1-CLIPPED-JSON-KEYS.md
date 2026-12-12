# COHORT-B-N1-CLIPPED-JSON-KEYS

The remaining Cohort B N1 over-triggering `intervening_share_or_grant` false veto in `victimIssuedHandle`
(`src/server/kernel/oracles/tenancy-handle-veto.ts`): 19 vetoes on a core-banking OSS benchmark whose principal_b JSON
list responses were recorded clipped (`28,741 B -> 8,192 B`).

## Defect

- `HV-CJ-01`: the fact graph parses a response body only when it is a complete JSON document, so a recorder-clipped
  list has no `responseJson`. `respToks` then tokenized the clipped text whole, so every object KEY
  (`savingsProductId`, `accountNumber`, ...) became an issued `got` / `data` token. A principal_a request that sent the
  same field name as a JSON / query / form key (the key-only redeemer plane `k`, matched against `data`) read as
  redeeming a principal_b-issued handle. The same list served unclipped parses, its keys are skipped, and it confirms.

## Fix

- `clippedJsonTree` (the only new path): a response body that is a STRICT RFC 8259 prefix of a `{` / `[` document cut
  before its root closes is read as the `leafVals` tree `JSON.parse` would have given. Each object becomes the list of
  its member values (keys dropped; duplicate members are all kept, so it never holds fewer values than a parse).
  String and number values, including one cut at the end of the text (a dangling escape there is dropped), stay
  leaves. A string in key position (after `{` / `,` inside an object) is a key whether or not it was cut.
- Fail-closed: any grammar deviation (missing `:` / `,`, trailing comma, empty member value, raw control character or
  bad escape in a string, bad literal, leading-zero number), a complete document, or text after the root closes returns
  `undefined`, and the raw text is tokenized whole as before. Nesting past the existing `leafVals` walk bound also
  falls back to the raw text (never to a key-stripped serialization).
- Consumers are unchanged: `respToks` feeds the issuer `got` / `data` planes, `publicBeforeIssue`, and the static-hop /
  `redeems` victim-id checks, all of which already skip parsed-JSON keys. `redeems`' issued-echo check still uses the
  full response text. No new constant or cap: the walk bound is the existing `leafVals` one.

## Pins

- `tests/kernel-handle-veto-clipped-json.test.ts` (<1s, through `evaluateTenancyCanary`):
  - TPs: the keys of a clipped 8,192 B list sent as JSON body keys or probe query keys; a key cut at three points at
    the end of the text; the unclipped (parsed) control.
  - Rejecting FPs: a share token VALUE inside the clipped list redeemed as a value, a key-only token and a probe query
    value; a value cut before its closing quote or after a dangling escape; a JSON-escaped value; nine non-prefix
    texts (grammar errors, trailing text, nesting past the bound, plain text) whose keys still veto.
- `tests/parity/corpus/r305-handle-veto-clipped-json-value-token-fp.json` + pin signature
  (`tenancy_canary/intervening_share_or_grant`): a share token value inside a principal_b list clipped at 8,192 B, with
  the cut inside a key, redeemed by principal_a as a JSON value; must stay rejected. Verified to flip to confirmed if
  clipped string values are dropped.
