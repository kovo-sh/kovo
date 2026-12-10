/**
 * Phase-0 origin liveness probe (`discovery/providers/phase0/root-probe.ts`): one raw `GET /` per origin plus
 * calibration GETs on fresh nonce paths when the root does not answer 2xx on its own origin.
 *
 * `maxBodyBytes`: response bytes the broker retains per probe (the broker's `bodySha256` digests exactly this window;
 * a clipped body is reported as a `phase0.truncation` record, never silently). `defaultTimeoutMs` / `minTimeoutMs` /
 * `maxTimeoutMs` clamp the per-request wire deadline (`KOVO_PHASE0_REQUEST_TIMEOUT_MS`). `samplePaths` is the number of
 * distinct paths (root + nonce calibration paths) whose responses must agree before the dead-host or neutral edge-wall
 * fact is emitted.
 */
// kovo-cap: physical:PHASE0_ROOT_PROBE_BUDGETS (per-probe body window + wire deadline; clipped bodies reported)
export const PHASE0_ROOT_PROBE_BUDGETS = Object.freeze({
  maxBodyBytes: 256 * 1024,
  defaultTimeoutMs: 8_000,
  minTimeoutMs: 250,
  maxTimeoutMs: 30_000,
  samplePaths: 3,
} as const)

/**
 * Scan-runtime `kovo.ws` conversation envelope (`app/kovo-scan-runtime-ws.ts`), passed to
 * `RequestBroker.probeWebsocket` (which clamps it again to its own hard limits).
 * `maxFrames` bounds received frames per conversation; `maxBytes` bounds total frame bytes;
 * `defaultTimeoutMs` / `maxTimeoutMs` clamp the caller's wire deadline; `admissionGraceMs` is the extra
 * caller-signal headroom for broker admission (rate-limit lease) before the wire clock starts.
 * Never silent: a conversation that reaches `maxFrames` received frames (or GraphQL-over-WS
 * `frame_budget_exhausted`) bumps `broker.ws_frame_budget_reached`; reaching `maxBytes` (or
 * `byte_budget_exhausted`) bumps `broker.ws_byte_budget_reached`.
 */
// kovo-cap: physical:RUNTIME_PROVE_WS_BUDGETS (per-conversation wire bounds; frame + byte budget hits counted)
export const RUNTIME_PROVE_WS_BUDGETS = Object.freeze({
  maxFrames: 10,
  maxBytes: 64 * 1024,
  defaultTimeoutMs: 10_000,
  maxTimeoutMs: 20_000,
  admissionGraceMs: 2_000,
} as const)

/**
 * Scoped-browser `message` listener capture (`boundary/browser/scoped-browser-launch-guards.ts`): chars of raw handler
 * source kept per listener preview. Never silent: a clipped preview sets `previewTruncated` and keeps the full
 * `sourceChars`, so the advisory evidence always reports that it was cut.
 */
// kovo-cap: physical:BROWSER_MESSAGE_HANDLER_PREVIEW_BUDGETS (per-listener preview; clip flagged + full length kept)
export const BROWSER_MESSAGE_HANDLER_PREVIEW_BUDGETS = Object.freeze({
  maxSourceChars: 512,
} as const)

/**
 * Single GraphQL lexer + executable-document parser (`core/graphql/lexer.ts`): physical CPU/stack bounds on one
 * attacker-controlled document. `maxDocumentChars` bounds the source scanned (parity with the per-request GraphQL body
 * DoS guard), `maxTokens` the significant tokens lexed, `maxNestingDepth` the recursive-descent depth (selection sets,
 * input values, list types), and `maxFragmentExpansions` the root-selection visits while resolving fragment spreads.
 * Never silent: hitting any bound returns `{ ok: false, truncated: true }` so every caller fails closed.
 */
// kovo-cap: physical:GRAPHQL_DOCUMENT_PARSE_BUDGETS (per-document CPU/stack bounds; overflow fails closed truncated)
export const GRAPHQL_DOCUMENT_PARSE_BUDGETS = Object.freeze({
  maxDocumentChars: 64 * 1024,
  maxTokens: 8_192,
  maxNestingDepth: 24,
  maxFragmentExpansions: 8_192,
} as const)

/**
 * Broker CSRF harvest from HTML responses (`boundary/transport/broker-exchange-stages.ts`): `<meta>` / `<input>` tags
 * are scanned only inside the first `maxScanChars` of the body, and the tag regexes bound each interior to
 * 1,024 chars (`[^<>]{0,1024}`), so a hostile body (`'<meta '.repeat(170_000)`) stays linear. Never silent: a clipped scan emits one process warning
 * (`KOVO_CSRF_HTML_SCAN_TRUNCATED`) carrying the full body length.
 */
// kovo-cap: physical:CSRF_HTML_SCAN_BUDGETS (bounded HTML prefix + tag interior; clipped scans warn with full length)
export const CSRF_HTML_SCAN_BUDGETS = Object.freeze({
  maxScanChars: 64 * 1024,
} as const)
