# BLFA-P0-2 — CSRF form-aware anti-forgery token scan

BL-Final-A P0-2 (kernel, R3-05 review lane).

| ID | Fix |
| --- | --- |
| `BLFA-P0-02` | `isCrossSiteSendableCsrfRequest` (proof-receipt) scanned `collectBodyEntries(step.requestJson)`, which saw a raw `application/x-www-form-urlencoded` body as one `$` string and missed synchronizer tokens, so a clean twin carrying a form token was reported cross-site sendable. The body scan now uses the form-aware `extractRequestParamMap(entry)`; a declared urlencoded body that does not decode as fields and every `multipart/form-data` body (parts are not decoded by the receipt kernel) fail closed because token absence cannot be proven. Pin: `tests/t2-receipt-kernel.test.ts` (`H-13 csrf form token scan`). |
| `BLFA-P0-02-EXP` | Prod-dead `safeRegexTest` cluster (`isSafeRegexPattern`, `MAX_REPLAY_REGEX_*`) deleted ahead of its 2026-12-12 unwired-baseline expiry. |

Residual: multipart CSRF true positives no longer confirm until the receipt kernel decodes multipart parts (the universal `kernel/wire-leaves.ts` codec can, but wiring it from `verifyReceipt` changes `kernel-manifest.json` reachability and needs a manifest-lease follow-up).
