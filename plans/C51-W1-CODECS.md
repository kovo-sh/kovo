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
- **Pin:** `tests/codec-structural-denial-kind.test.ts` (partition, status, clean twins; `auth.login` / `LOGIN` now pinned unauthenticated by C51-W1-R305-02),
  `tests/typed-outcome.test.ts` (codec-reason parity; the `auth.login` flip was reverted by C51-W1-R305-02).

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

### C51-W1-R305-01 — compound WS frame-type reasons read forbidden (independent R3-05 review)

- **Surface:** `denialKindOfReason` (`rest.ts`). The WS reply-frame codec (`jsonrpc-ws.ts` `decodeWsReplyFrame`) mints the
  frame `type` verbatim as the denial reason (`error:unauthorized`, `unauthorized_error`, `session.unauthorized`).
- **Defect:** the exact whole-reason table lookup read those dead-session reasons as `forbidden`. The retired token scan
  read them as `unauthenticated`. In the kernel a `forbidden` envelope fold is a refusal control (`outcomeIsRefusalControl`)
  and an effective 403 (`effectiveProtocolControlStatus`), and it skips the same-credential 401 guards (composite
  `ctrlValid401`). A dead-session 2xx WS reply could therefore stand in as an authorization-boundary control.
- **Fix:** the kind is read from the denial-table keys spelled by whole, adjacent `_` segments of the normalized reason.
  The span is derived from the table. `unauthenticated` wins over `forbidden`. No new wordlist: bare `LOGIN` prose
  stays `forbidden`, and such reasons are never classified `denied` in the first place.
- **Pin:** `tests/parity/corpus/r305-c51-ws-compound-frame-type-dead-session-control-fp.json`,
  `tests/codec-structural-denial-kind.test.ts` (compound reasons + 2xx WS `foldOutcome` never a refusal control; both
  fail on the pre-fix lookup).

### C51-W1-R305-02 — prose-classified compound WS frame types lost their 401 reading (second independent R3-05 review)

- **Surface:** `denialKindOfReason` (`rest.ts`), reached by `foldOutcome` / `semanticHttpStatus` for 2xx WS reply frames whose
  `type` is classified `denied` by `DENIAL_TEXT_RE` prose and minted verbatim as the reason.
- **Defect:** a 401 -> 403 loosening vs main. The retired token scan read `LOGIN` tokens, any non-leading `401` token,
  `AUTH REDIRECT` inside a compound reason, and whole raw tokens (`unAuthorized`, `LogIn`) as unauthenticated; the table-segment
  lookup read e.g. `login_forbidden`, `login:access_denied`, `error:401:forbidden` as `forbidden`, so a 2xx dead-session frame
  folded into a refusal control / effective 403. The clean-twin list and the `auth.login` Verdict-flip pinned that loosening.
- **Fix:** a reason is `unauthenticated` when its segments (camelCase-split OR raw upper-cased) spell an unauthenticated key,
  carry an unauthenticated-only key segment (derived from `DENIAL_CODE_KINDS`: segments of unauthenticated keys absent from every
  forbidden key), or carry a 401 status segment (`httpAuthDenialKind`). `rsc_auth_denial` stays `forbidden` explicitly (as on
  main). A 400k-reason differential against the retired scan shows zero 401 -> 403 loosenings. Every forbidden table key still
  reads `forbidden`. The `auth.login` flip is reverted (`tests/typed-outcome.test.ts` is back to main).
- **Pin:** `tests/parity/corpus/r305-c51-ws-login-compound-frame-dead-session-control-fp.json` (near-miss: WS twin of
  `composite-multihop-tp`, whose wire-403 control confirms), `tests/codec-structural-denial-kind.test.ts` (compound reasons +
  2xx WS `foldOutcome` for `login_forbidden` / `login:access_denied` / `error:401:forbidden`; fail on the pre-fix lookup).

## Residuals

- `IGNORED_DIFF_HEADERS` (`next-flight.ts`) stays a local set: sharing `core/http/hop-by-hop.ts` `HOP_BY_HOP_HEADERS`
  is an external value import into a kernel file (`check-kernel-purity --strict-verdict-core`), and `hop-by-hop.ts` is
  not call-graph reachable so the generator will not admit it to the manifest. Folding it needs either a kernel-side
  home for the transport-managed header set or a purity allowance (separate lease).
- Pre-existing (not a regression): GraphQL `extensions.classification` is upper-cased raw (`graphql.ts`), so a camelCase
  classification (`sessionExpired`) loses its segment boundary and reads `forbidden`. WS frame types classified `denied`
  only by `DENIAL_TEXT_RE` prose outside the table now read `unauthenticated` when they carry an unauthenticated-only segment
  (`session_invalid_error`, `sign_in_required_error`, closed by C51-W1-R305-02); `must_be_logged_in_error` still reads
  `forbidden`. Fixing the rest is a codec-side reason-minting change in
  `graphql.ts` / `jsonrpc-ws.ts` (separate lease).
