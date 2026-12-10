# C51-W1: structural codec denial kind + header / Flight framing split (audit ID ledger)

- Date: 2026-12-10
- Branch: `agents/c51-w1-codecs`
- Scope: `protocol/codecs/rest.ts`, `protocol/operation-ir.ts`, `core/http/next-flight.ts`, new
  `core/http/header-read.ts`, new `core/http/flight-framing.ts`, `core/budgets/run-safety-budgets-transport.ts`.
- Framing: defensive verification-kernel QA (R3-05 lane; Council #51 Move 2 + BL-AUDIT-R2-C3 fold). No new verdict
  path; the 401/403 split becomes a table lookup instead of a prose token scan.

## Audit IDs

### C51-W1-CODEC-01 — structural unauthenticated-vs-forbidden denial kind

- **Surface:** `isUnauthenticatedDenialReason` (`operation-ir.ts`), read by `typed-outcome.ts` `foldOutcome` and
  `investigator-status.ts`.
- **Defect:** the 401/403 split re-scanned the codec reason as English tokens (`UNAUTH_TOKENS` unigrams incl. `LOGIN`,
  `UNAUTH_BIGRAMS`, any trailing `401` token), a second classifier beside the codec's own `DENIAL_CODES` table. Any
  reason containing a `LOGIN` token read `unauthenticated` even though no codec denial code says so. camelCase codes
  (`sessionExpired`) were classified `denied` via the normalized code but carried a raw upper-cased reason
  (`SESSIONEXPIRED`) that the token scan read as `forbidden`.
- **Fix:** `DENIAL_CODES` is derived from `DENIAL_CODE_KINDS` (each code partitioned `unauthenticated` | `forbidden`);
  `denialKindOfReason` (`rest.ts`) reads the codec reason grammar: `auth_redirect`, `http_|status_|code_<status>` via
  `httpAuthDenialKind` (`next-flight.ts`, the single 401/403 partition behind `isHttpAuthDeniedStatus`), and (tRPC-named)
  codes via exact table lookup. `classifyErrorObject` mints the normalized code as the reason. Everything else is
  `forbidden`.
- **Pin:** `tests/codec-structural-denial-kind.test.ts` (partition, status, clean twins incl. `auth.login` / `LOGIN`),
  `tests/typed-outcome.test.ts` (codec-reason parity; `auth.login` is the one prose-only reason that flips).

### C51-W1-CODEC-02 — JSON parse window registered

- **Fix:** `MAX_JSON_PARSE_CHARS` (`262_144`) carries `kovo-cap: physical:JSON_PARSE_DOS_GUARD` and is re-exported by
  `core/budgets/run-safety-budgets-transport.ts` (via `operation-ir.ts`; core never imports `protocol/codecs/*`).
- **Pin:** `tests/codec-structural-denial-kind.test.ts` (registry identity, bound / bound+1).

### C51-W1-CODEC-03 — next-flight.ts split (883 -> 750 LOC)

- **Fix:** `headerCI` / `hasMediaType` move to neutral `core/http/header-read.ts`; the NF-01/NF-02 row framer and the
  NF-03 ref resolver move verbatim to `core/http/flight-framing.ts` (`resolveFlightRefs` wraps the resolver state);
  `next-flight.ts` re-exports `headerCI` / `readFlightRows` for existing importers. `hasMalformedNextActionRequestBody`
  is module-private (no external caller).
- **Pin:** `tests/codec-structural-denial-kind.test.ts` (implementation identity, framer bound, private helper, header
  differential twins), `tests/flight-framer-parity.test.ts`.

## Residuals

- `IGNORED_DIFF_HEADERS` (`next-flight.ts`) stays a local set: sharing `core/http/hop-by-hop.ts` `HOP_BY_HOP_HEADERS`
  is an external value import into a kernel file (`check-kernel-purity --strict-verdict-core`), and `hop-by-hop.ts` is
  not call-graph reachable so the generator will not admit it to the manifest. Folding it needs either a kernel-side
  home for the transport-managed header set or a purity allowance (separate lease).
