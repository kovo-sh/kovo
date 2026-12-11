# HEADER-CONTRACT-REFERER-FP: self-referential `Referer` / `Origin` redirect canary (audit ID ledger)

- Date: 2026-12-10
- Scope: confirmation-kernel `header_contract` oracle, `open_redirect` sub-rule
  (`src/server/kernel/oracles/header-contract.ts`).
- Authorization: `DECISION: HEADER-FP-AND-SHAS -> a` (rerun5 / rerun6 `FP_P0`).

## Observed clean-twin false positive

A clean app handler redirects "back" to the request's own `Referer` (a `back()` / `redirect_back` helper). The proof
script sent the host-minted redirect canary in `Referer` and also in a body parameter. The 3xx `Location` resolved to
the canary, and `requestCarries` attributed it to the body parameter. The handler never read that parameter, so the
oracle confirmed an open redirect that no attacker-controlled input causes.

## Audit IDs

| ID                         | Kernel surface         | Defect (false positive)                                                                                                                                                                      | Guard                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                      |
| -------------------------- | ---------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| HEADER-CONTRACT-REFERER-FP | `evaluateOpenRedirect` | The carrier check covered only path and body. A canary also present in an echoable request header (`Referer`, `Origin`) left the redirect source ambiguous, but the verdict still confirmed. | After the variant-supplied check, reject with `redirect_canary_in_self_referential_header` when any `Referer` / `Origin` value normalizes to the canary origin or names the canary host (raw or percent-decoded), or when the request header set is malformed (an echoed header cannot be excluded). `X-Forwarded-Host` stays unsupplied (`redirect_canary_not_supplied_by_variant`). Pins: `tests/header-contract-referer-echo.test.ts` (Referer-only, Referer + body, Origin + body, percent-encoded Referer query, query canary + same-origin Referer confirms, `X-Forwarded-Host`-only) and fuzzer mutation `fp_canary_in_referer` (`tests/kernel-property-fn-fp-fuzzer.test.ts`). Prompt: the `open_redirect` registry note now asks for a query / body carrier only. |

## R3-05 review widening

The `Referer` / `Origin` allow-list still confirmed when an app built its absolute redirect from another echoed
header while a query parameter also carried the canary: `X-Forwarded-Host`, RFC 7239 `Forwarded`, a return-to cookie,
or a `Referer` whose canary host only resolves after URL host parsing (IDNA ideographic dot / soft hyphen). The guard
now covers every request header, raw substring plus URL / bare-host hostname resolution. Pin:
`tests/parity/corpus/r305-c23-fp-redirect-forwarded-host-echo.json`.
