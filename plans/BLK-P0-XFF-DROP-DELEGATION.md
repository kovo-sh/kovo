# P0: XFF rate-limit oracle uncustodied anti-abuse delegation (audit ID ledger)

- Date: 2026-12-10
- Scope: confirmation-kernel `kernel/oracles/xff-ratelimit-bypass.ts` and `kernel/index.ts` (export surface only).
- Framing: defensive verification-kernel QA (control vs. variant). Clean twins keep rejecting (`0` FP).

## Audit IDs

| ID                         | Oracle / seam                                  | Gap                                                                                                                                                                                                         | Fail-closed invariants kept                                                                                                                                        |
| -------------------------- | ---------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| BLK-P0-XFF-DROP-DELEGATION | `evaluateXffRateLimitBypass` delegation branch | An `{ antiAbuseParity }` input without `baseline`/`spoofed` was forwarded to `evaluateAntiAbuseParity` and its verdict relabeled `xff_ratelimit_bypass` with no rate-limit header custody on the exchanges. | The branch is deleted: such inputs reject at `xff_malformed_input`. `evaluateAntiAbuseParity` is exported directly from `kernel/index.ts` under its own oracle id. |
| BLK-P0-XFF-ALT-IP-LABELS   | `evaluateXffRateLimitBypass` header asymmetry  | An ad-hoc `ALT_IP_HEADERS` name table split header asymmetry into a separate `xff_alt_ip_header_asymmetry` reject code.                                                                                     | All non-XFF header asymmetry rejects as `xff_request_headers_asymmetric`; the wire-observed differing header name stays in `evidence.header`.                      |

## Rejecting FP pins

`tests/kernel-m6b-anti-abuse-parity.test.ts` "FP negative control": a confirming anti-abuse burst passed as
`{ antiAbuseParity }` to `evaluateXffRateLimitBypass` returns `confirmed: false` / `xff_malformed_input` with no
`delegatedOracleId` evidence. `tests/kernel-antiabuse-oob-custody-oracle.test.ts` asserts the same over every
`c10-fp-abuse-oob-*` corpus pin (including the confirming clean twins).

## Kernel manifest note

Removing the delegation removes the only `terminal-oracle-registry → xff → evaluateAntiAbuseParity` edge, so
`src/server/core/http/auth-custody-facts.ts` is no longer call-graph reachable from a kernel root and
`gen-kernel-manifest.ts --check` reports it as `extra`. The manifest was left untouched per lease (the stale entry
over-gates, never under-gates); a follow-up `--write` regen is required.
