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

## Residual (outside this lease)

- **`proof-receipt.ts` differential gate:** the `auth_bypass` differential gate (around line 3458, "no distinct auth header, forged token, bypass parameter") still uses both wordlists. An `x-api-token`-only probe is still rejected there, so the original benchmark case does not confirm end to end yet.
- **`publicness.ts`:** `stepCarriesAuthOrSignatureArtifact` has the same gap.
- **`micro-exercises-ref-proofs.test.ts`:** `tests/micro-exercises-ref-proofs.test.ts` pins the ex9 vuln reason as `missing_anonymous_ablation`, with the comment "remaining kernel seam gap". After this fix it advances to `publicness`, and the pin needs that one-line update.
- **The two regexes in `reflection.ts`** keep live callers in `proof-receipt.ts`, `publicness.ts`, the coding-prove host and the sabotage stages in `control-legitimacy.ts`, so they are not deleted here.
