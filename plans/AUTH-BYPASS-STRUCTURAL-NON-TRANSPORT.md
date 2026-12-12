# AUTH-BYPASS-STRUCTURAL-NON-TRANSPORT: structural bare-anonymous ablation (audit ID ledger)

- Date: 2026-12-11
- Branch: `agents/fix-auth-bypass-structural-non-transport-header` (kernel lane, R3-05 review pending)
- Scope: confirmation-kernel `auth_bypass` anonymous-ablation stage
  (`isBareAnonymousAblationExchange` / `checkAnonymousAblation` in `src/server/proof-kernel/control-legitimacy.ts`).
- Framing: defensive verification-kernel QA. Surfaced by a benchmark differential probe in which a credential header
  outside the old name wordlist (`x-api-token`) made the bypass probe read as "bare anonymous". It was rejected 11
  times, although the same-round bare anonymous control was denied (`401`).

## Audit IDs

| ID                                   | Kernel surface                    | Defect                                                                                                                                                                                                                                                                                                                                                                                                                        | Fix                                         |
| ------------------------------------ | --------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------- |
| AUTH-BYPASS-STRUCTURAL-NON-TRANSPORT | `isBareAnonymousAblationExchange` | "Bare" was decided by the `AUTH_OR_BYPASS_HEADER_RE` / `AUTH_BYPASS_PARAM_KEY_RE` name wordlists. An unlisted credential header made the probe itself look bare: its own `2xx` then read as a permit-all witness (FN). An unlisted control-only header (for example `x-client-variant`) made a sabotaged control look like a denied bare ablation (FP: `r305-auth-bypass-structural-header-fp` confirms on the pre-fix tree). | Structural and wordlist-free (table below). |

The bare rule is structural, with no wordlist:

| Part               | Rule                                                                                                                                                                                                                                                                                                           |
| ------------------ | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Headers            | No request header outside `TRANSPORT_HEADERS` (now exported from `kernel/support/missing-authentication.ts`, the one allowlist the `missing_authentication` oracle uses) or the kernel's volatile trace headers (`isVolatileTransportHeader`). A header counts even when it is empty or shared with the probe. |
| Query and body     | Every query pair and the body must also be sent, byte-identical, by the probe.                                                                                                                                                                                                                                 |
| Denied ablation    | Must also drop at least one probe element: a non-transport header, a query pair or the body. So the probe replayed never counts as its own ablation.                                                                                                                                                           |
| Permit-all witness | Kept loose, because a `2xx` there can only reject. It is any credential-free same-route request that drops a probe element, or one that sends nothing beyond transport headers.                                                                                                                                |

## Pins

- `tests/kernel-auth-bypass-structural-header.test.ts` (`<5s`):
  - Vulnerable cases that confirm:
    - `x-api-token` probe with a bare `401`.
    - A query-carried element.
    - A shared `x-request-id`.
  - Clean twins that reject:
    - A bare anonymous `2xx`, with or without extra params.
    - A control-only non-transport header.
    - An extra query pair.
    - A probe identical to the control.
    - A wrong-value token control.
    - A shared custom header.
    - An empty-valued header.
- Parity corpus: `r305-auth-bypass-structural-header-fp`, signature `proof_receipt/auth_bypass:oracle_disagreement`. It confirms on the pre-fix tree and is rejected after the fix.

## All-caller cutover (stream 2, 2026-12-11)

`isNonTransportRequestHeader` is now the one structural credential or bypass carrier rule in the confirmation kernel.
It lives in `proof-kernel/reflection.ts`, a near-leaf module, and covers `TRANSPORT_HEADERS` (moved there from
`kernel/support/missing-authentication.ts`, which imports it back) plus `isVolatileTransportHeader`. The move keeps
`publicness.ts` from importing `missing-authentication.ts`, which already imports `publicness.ts` (`check-unwired`
cycle). No kernel caller reads a header-name or param-key wordlist any more.

| Caller                                               | Before                             | After                                                                                                                                                                                                                                                                                |
| ---------------------------------------------------- | ---------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `proof-receipt.ts` `authBypassRequestDifferential`   | Both wordlists                     | Header: the probe adds or mutates a non-empty non-cookie non-transport header. Query and body: strict probe additions only, so any control element the probe changes or drops (for example a `?id=` swap) is never a differential (`C-4`).                                           |
| `proof-receipt.ts` `canonicalRequestHeaderMap`       | Local volatile-header regex        | Keeps non-transport headers only. The local regex is deleted.                                                                                                                                                                                                                        |
| `publicness.ts` `stepCarriesAuthOrSignatureArtifact` | Header wordlist                    | A witness is not bare if it carries a principal credential (`isPrincipalCredentialHeader`, the host custody vocabulary) or replays a probe non-transport header value byte for byte. Witnesses carrying only their own nonce still dismiss (`c53-k3-r305-anon-write-publicness-fp`). |
| `control-legitimacy.ts` `checkPriorIssuedLoginToken` | Header wordlist                    | Every non-transport probe header is a candidate (rejection only).                                                                                                                                                                                                                    |
| `control-legitimacy.ts` `controlOmittedProbeHeaders` | Header wordlist and attested names | Exempts only principal credentials (`isPrincipalCredentialHeader` over the attested wire names). A control omitting any other probe header is self-sabotaged (rejection only).                                                                                                       |
| `control-legitimacy.ts` `checkControlSelfSabotage`   | Header wordlist                    | A control carrying any non-empty non-transport header absent from the probe is sabotaged (rejection only).                                                                                                                                                                           |
| `reflection.ts` `AUTH_BYPASS_PARAM_KEY_RE`           | Exported                           | Deleted (zero callers).                                                                                                                                                                                                                                                              |

Pins: `tests/kernel-auth-bypass-structural-header.test.ts` covers the following through `verifyReceipt`:

- `x-api-token`, `x-custom-secret` and `x-service-key` confirm end to end against a bare `401`.
- A probe-artifact replay is not a publicness witness. This was checked by reverting `publicness.ts` alone.
- Clean twins all reject: a sabotaged unlisted-header control, an anonymous nonce `2xx`, a query ID swap, an identical probe, and transport-only additions.

Other updates:

- The fuzzer FN ledger entry `auth_bypass:nonstandard_identity_header` is removed (ratchet win).
- The `micro-exercises-ref-proofs.test.ts` ex9 `/api/settings` vuln pin now expects `confirmed`.

## Residual (outside this lease)

- **`AUTH_OR_BYPASS_HEADER_RE` stays in `reflection.ts`, documented as host-side only.** Its remaining callers are the
  host coding-prove credential strippers: `verify/coding-prove/prove-host-dispatch.ts` (anonymous replay headers) and
  `prove-csrf-token-carrier.ts`. Moving them to `isNonTransportRequestHeader` needs those files and
  `tests/coding-prove-anon-control-twin.test.ts` leased.
- **ex9 `/admin/settings` 307 control:** this arm still yields `missing_anonymous_ablation`. It is not a wordlist gap; the same probe confirms against the `401` control.
- **Query and body strict additions are key-name free.** A strictly added query pair (for example `/items` `401` vs `/items?id=5` `200`) is accepted as a differential when a bare anonymous `401` ablation exists. This matches the stream-1 ablation rule. Publicness and the loose permit-all witness did not backstop a public-resource selector; see R3-05 review 2 below.

## Stream-1 residuals

The cutover above closes all four stream-1 residuals:

- the `proof-receipt.ts` differential gate;
- `publicness.ts`;
- the ex9 micro-exercise pin;
- `AUTH_BYPASS_PARAM_KEY_RE`.

`AUTH_OR_BYPASS_HEADER_RE` remains only as noted above.

## R3-05 independent review (2026-12-11)

- **FP found and fixed.** `authBypassRequestDifferential` now counts any added non-transport probe header, plus strict
  query/body additions with no key-name check. An operation-shaping element therefore read as a bypass. Examples are a
  method-override header, or a `_method` query/body value re-routing a denied `POST` to the public `GET` read, or an
  anti-forgery header satisfying a CSRF `403`. Each confirmed on the branch tip against a bare anonymous `401`; `main`
  rejected them through its old wordlists.
- **Fix:** a rejection-only stage, `probeOperationShapingAddition`, in `control-legitimacy.ts` `checkControlSelfSabotage`
  (auth / `denied_unauthenticated` branch). A probe element the control lacks is the control's own omission when it is
  either an anti-forgery header (canonical `ANTI_FORGERY_HEADER_NAMES`) or any value naming a different RFC 9110 method.
- **Pins:** parity corpus `r305-auth-bypass-shaping-header-override-fp`, signature
  `proof_receipt/auth_bypass:oracle_disagreement`. Unit pin in `tests/kernel-auth-bypass-structural-header.test.ts` covers
  all four carriers and the same-method-value TP.
- **Residual (not fixed here):** other request-shaping headers, for example framework action routing (`next-action`),
  can still re-shape the operation. They are kept as differentials because the shaping vocabulary also holds real bypass
  carriers (`x-forwarded-*`, `x-impersonate`, `x-role`).

## R3-05 independent review 2 (2026-12-11)

- **FP found and fixed.** A key-name-free strict query addition confirmed a clean twin. In it the bare collection route is
  login-gated (`401`), and the probe only adds a public-resource selector (`?slug=<published post>`). The response
  answers that selector. Neither publicness nor the permit-all witness fired. `main` rejected the case through its
  param-key wordlist.
- **Fix:** a rejection-only stage, `probeResourceSelectorAddition`, in `control-legitimacy.ts`, chained from
  `probeOperationShapingAddition`. A probe-added query pair or body leaf is rejected when the probe's own response returns
  its value as a JSON leaf: on the same leaf key, or on any leaf when the value is a token of at least 3 characters that is
  not a JSON literal. Headers are exempt, because identity echo is the canonical header-bypass TP.
- **Pins:**
  - Parity corpus `r305-auth-bypass-public-selector-query-fp`, signature `proof_receipt/auth_bypass:oracle_disagreement`.
  - Unit pin covering three query forms and one body form. The `?bypass=1` TP stays confirmed.
- **Residual:**
  - A selector the response does not echo (for example `?view=published` returning a list) is still accepted.
  - An echoed impersonation value (for example `?as_user=alice` returning `user: alice`) is now an FN.

## R3-05 independent review 4 (2026-12-11)

- **FP found and fixed.** In the authenticated header path, the control and probe carry the same session. The anonymous
  ablation never runs there, because the probe has host base auth. The header differential is now any non-transport
  header. So a `403` control plus a probe that only adds a non-credential scope selector (for example a workspace header
  naming the caller's own workspace) confirmed on the branch tip. `main` rejected it through its header wordlist.
- **Fix:** `verifyAuthBypassReceipt` now applies the existing query/body rule to headers via
  `authBypassControlPrincipal` (`control-legitimacy.ts`). Under an authenticated control, a header differential must add
  or change a non-cookie principal credential header. That means the canonical `CREDENTIAL_HEADERS` vocabulary or the
  control's attested custody names, with no wordlist. Any other added header is an ordinary request difference.
  Anonymous controls keep the structural rule plus the bare-ablation backstop.
- **Pins:**
  - Parity corpus `r305-auth-bypass-session-scope-selector-header-fp`, signature
    `proof_receipt/auth_bypass:oracle_disagreement`.
  - Unit pin covering the session-cookie and bearer clean twins. The vulnerable twin (the probe adds a principal
    credential header under the same session) still confirms.
- **Residual:**
  - Under an authenticated `403`, a probe adding a forwarding / proxy header (for example `x-forwarded-for`, an IP
    allowlist) is now rejected as `auth_bypass`. Authenticated-principal header escalation is an access-control finding,
    not authentication.
  - An anonymous selector header that the response does not echo is still the stream-2 residual.
