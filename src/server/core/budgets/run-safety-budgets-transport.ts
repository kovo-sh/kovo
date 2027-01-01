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
 * Scan-runtime `kovo.ws` conversation envelope (`engine/live-egress.ts`), passed to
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
 * Per-jar custody ceiling (`boundary/transport/broker-jar.ts`): cookies, and CSRF slots per slot class, one session jar
 * holds. It matches the 256 cookies a persona's browser storage state imports, and bounds the redaction slots a target
 * minting uniquely named cookies can take. Never silent: expired cookies are pruned first, and each eviction of live
 * custody emits `broker.session_jar.custody_evicted`.
 */
// kovo-cap: physical:BROKER_SESSION_JAR_CUSTODY_BUDGETS (per-jar cookie + CSRF slots; evictions reported)
export const BROKER_SESSION_JAR_CUSTODY_BUDGETS = Object.freeze({
  maxEntriesPerJar: 256,
} as const)

/**
 * Retired jar credential digests (`boundary/transport/broker-retired-credentials.ts`): SHA-256 digests of every jar
 * cookie / CSRF value that left the run's redaction table (superseded, evicted or released), excluded from the
 * redeemed-token channel for the rest of the run. `maxDigestsPerRun` bounds the per-run set; a run that reaches it is
 * `saturated` (`broker.retired_credentials.saturated`) and its redeemed-token channel refuses every digest (fail closed).
 */
// kovo-cap: physical:RETIRED_CREDENTIAL_DIGEST_BUDGETS (per-run retired jar digests; saturation fails closed)
export const RETIRED_CREDENTIAL_DIGEST_BUDGETS = Object.freeze({
  maxDigestsPerRun: 8_192,
} as const)

/**
 * H-8 ephemeral caller-channel response scan (`boundary/transport/broker-ephemeral-tokens.ts`, retained run-scoped in
 * `broker.ts`): every scalar leaf of an in-scope response (each response header value, each JSON string leaf, each
 * compact JWS of a linear text scan) is a candidate — no key-name or header-name list. `maxJsonParseBytes` /
 * `maxTextScanBytes` bound one body parse / linear scan, `maxJsonDepth` / `maxJsonNodes` one JSON walk,
 * `maxCandidatesPerResponse` the digests one response contributes, and `maxRuns` / `maxTokensPerRun` the broker's
 * LRU digest retention. Never silent: a scan any bound clipped reports `truncated` and the broker emits
 * `broker.ephemeral_tokens.truncated`. The `minLeafChars` / `maxLeafChars` + RFC 7235 token68 leaf syntax bounds are
 * Residual Heuristic (Debt): delete once scan-time H-8 migrates to sealed `kovo.adopt` handles.
 */
// kovo-cap: physical:EPHEMERAL_TOKEN_SCAN_BUDGETS (per-response scan + per-run digest retention; clips reported)
export const EPHEMERAL_TOKEN_SCAN_BUDGETS = Object.freeze({
  maxJsonParseBytes: 256 * 1024,
  maxTextScanBytes: 64 * 1024,
  maxJsonDepth: 6,
  maxJsonNodes: 4_096,
  minLeafChars: 16,
  maxLeafChars: 8_192,
  maxCandidatesPerResponse: 128,
  maxRuns: 64,
  maxTokensPerRun: 2_048,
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
 * Single GraphQL lexer + executable-document parser bounds. Defined beside the parser (`core/graphql/lexer.ts` is
 * kernel-reachable and may not value-import this registry); re-exported here so the run-safety registry lists it.
 */
export { GRAPHQL_DOCUMENT_PARSE_BUDGETS } from '../graphql/lexer.ts'

/**
 * 64 KiB scope-policy body windows, defined beside their kernel-reachable classifiers and re-exported here so the
 * run-safety registry lists them. Both fail closed above the window (never truncate): method-override bodies past
 * `MAX_OVERRIDE_BODY_SCAN_CHARS` classify as override-risk; GraphQL bodies past `MAX_GRAPHQL_READONLY_BODY_CHARS`
 * are never treated as read-only.
 */
export { MAX_OVERRIDE_BODY_SCAN_CHARS } from '../scope/policy-method-override.ts'
export { MAX_GRAPHQL_READONLY_BODY_CHARS } from '../scope/policy-graphql.ts'

/**
 * Shared wire-codec bounds, defined in the kernel-reachable leaf `protocol/wire-payload.ts` (which may not import this
 * registry) and re-exported here so the run-safety registry lists them. `MAX_JSON_PARSE_CHARS` fails closed above the
 * window (never truncates): an oversized JSON-looking body decodes as `error` (never `ok`) and an oversized multipart
 * body has no field set. `PROTOCOL_DECODE_BUDGETS` bounds the per-message fan-out: a batch past `maxBatchItems` is an
 * `opaque` operation (`batch_overflow`) whose reply never credits.
 */
export { MAX_JSON_PARSE_CHARS, PROTOCOL_DECODE_BUDGETS } from '../../protocol/wire-payload.ts'

/**
 * Broker CSRF harvest from HTML responses (`boundary/transport/broker-exchange-stages.ts`): `<meta>` / `<input>` tags
 * are read only inside the first `maxScanChars` (1 MiB) of the body by the linear-time `htmlTokens` tokenizer, so a
 * hostile body (`'<meta '.repeat(170_000)`) stays linear. Never silent: a clipped scan emits one process warning
 * (`KOVO_CSRF_HTML_SCAN_TRUNCATED`) carrying the full body length.
 */
// kovo-cap: physical:CSRF_HTML_SCAN_BUDGETS (bounded HTML prefix; clipped scans warn with full length)
export const CSRF_HTML_SCAN_BUDGETS = Object.freeze({
  maxScanChars: 1024 * 1024,
} as const)

/**
 * Prove-host CSRF warm-up redirect walk (`verify/coding-prove/choreography/csrf-surface-custody.ts`): same-origin `3xx` hops the
 * credential-free `GET` warm-up of a round's control jar follows per warm-up target (each hop its own recorded send,
 * never broker-auto-followed), so a redirect chain that never settles terminates. Never silent: a walk stopped at the
 * bound emits `coding_prove.auto_armer.csrf_surface_redirect_walk_truncated`.
 */
// kovo-cap: physical:CSRF_SURFACE_WARM_BUDGETS (bounded same-origin redirect walk; truncation counted)
export const CSRF_SURFACE_WARM_BUDGETS = Object.freeze({
  maxRedirects: 3,
} as const)

/**
 * Prove-host start-page visit (`verify/coding-prove/choreography/public-page-twins.ts`): same-origin redirects followed from
 * `GET /` on a round's guest jar, so a chain that never settles terminates. Never silent: a walk stopped at the bound
 * leaves the claim unjudged and emits `coding_prove.anon_control.start_page_redirect_walk_truncated`.
 */
// kovo-cap: physical:START_PAGE_WALK_BUDGETS (bounded same-origin redirect walk; truncation counted, claim unjudged)
export const START_PAGE_WALK_BUDGETS = Object.freeze({
  maxRedirects: 5,
} as const)

/**
 * Canary-broker HTTP callback capture (`boundary/transport/canary-broker-egress-capture.ts`). `maxWireBytes`: request
 * body bytes retained per callback (later bytes are drained and counted, never buffered); `maxDecodedBytes`: output
 * ceiling of EACH `Content-Encoding` layer (zlib `maxOutputLength`, so a decompression bomb is rejected before it can
 * allocate); `maxBodyPreviewChars` / `maxPathChars` / `maxQueryChars` / `maxUserAgentChars` /
 * `maxHeaderValueChars` (each header value): redacted display windows kept on the stored hit. The served-secret echo scan runs pre-redaction over every retained byte, never only the
 * display windows. Never silent: every clipped wire body, clipped display field and rejected / failed decode is listed
 * on the hit's `capture` record and reported as a `canary.callback_capture_bounded` run event.
 */
// kovo-cap: physical:CANARY_CALLBACK_CAPTURE_BUDGETS (per-callback wire + decode + preview bounds; clips reported)
export const CANARY_CALLBACK_CAPTURE_BUDGETS = Object.freeze({
  maxWireBytes: 1024 * 1024,
  maxDecodedBytes: 1024 * 1024,
  maxBodyPreviewChars: 4 * 1024,
  maxPathChars: 512,
  maxQueryChars: 512,
  maxUserAgentChars: 200,
  maxHeaderValueChars: 1024,
} as const)

/**
 * Broker WebSocket capture ceilings (`boundary/transport/broker-ws.ts`, `transport-websocket.ts` `FrameLog`), the hard
 * clamp every caller envelope (e.g. `RUNTIME_PROVE_WS_BUDGETS`) is clamped to again. `defaultMaxFrames` / `maxFrames`:
 * received frames read per conversation (the frame log holds up to twice that, sent + received); `defaultMaxBytes` /
 * `minBytes`: total recorded frame body bytes (also the session's buffered-byte ceiling); `defaultTimeoutMs` /
 * `minTimeoutMs` / `maxTimeoutMs` clamp the wire deadline and `deadlineGraceMs` is the extra abort headroom past it;
 * `replyQuietMs` is the idle server-silence window that settles a raw probe once every sent frame drew a reply;
 * `closeReasonPreviewChars` bounds the recorded close-frame reason; `readTimeoutMs` is the `WebSocketSession` per-read
 * wait (`nextFrame` / `nextMessage` / `nextJson`) when a caller passes none. Never silent: a frame the log refuses (or a planned
 * frame past the frame budget, never sent) is counted in `truncatedFrames` / `truncatedBytes` and sets
 * `captureTruncated`, as does a clipped close reason; the run fact then carries the reserved `x-kovo-truncated` mark.
 */
// kovo-cap: physical:STREAM_CAPTURE_BUDGETS (per-conversation WS frame + SSE byte/idle/duration ceilings; cuts flagged)
export const STREAM_CAPTURE_BUDGETS = Object.freeze({
  ws: Object.freeze({
    defaultMaxFrames: 10,
    maxFrames: 25,
    defaultMaxBytes: 64 * 1024,
    minBytes: 1024,
    defaultTimeoutMs: 10_000,
    minTimeoutMs: 500,
    maxTimeoutMs: 20_000,
    deadlineGraceMs: 2_000,
    replyQuietMs: 800,
    closeReasonPreviewChars: 256,
    readTimeoutMs: 5_000,
  } as const),
  /**
   * Bounded `text/event-stream` capture (`boundary/egress/gateway-sse.ts`, every Layer-1 H1/H2 reader): `maxBytes`
   * decoded stream bytes (further clamped to the exchange body cap), `idleWindowMs` of wire silence once the first
   * unit arrived, and `durationWindowMs` from the first body read. A stream the server ends settles horizon
   * `complete_eof`; any budget cut settles a `linksTruncated` horizon and the exchange `bodyTruncated`.
   */
  sse: Object.freeze({
    maxBytes: 256 * 1024,
    idleWindowMs: 1_000,
    durationWindowMs: 8_000,
  } as const),
} as const)
