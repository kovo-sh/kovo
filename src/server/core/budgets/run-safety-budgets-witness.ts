/**
 * Witness ceilings (split from `run-safety-budgets.ts`).
 *
 * Every ceiling is a finite physical DoS/OOM bound. Hitting one emits secret-free truncation
 * telemetry and fails closed — never a silent clip.
 */

/**
 * Same-tenant live role-denial ledger (`src/server/engine/live-role-denial-ledger.ts`) run-scoped OOM ceilings:
 * recorded owner-vs-member differential pairs (`maxPairs`), indexed (origin, method, path, canonical body) keys and
 * per-principal alive-readback windows (`maxIndexedKeys`), classified exchange slots per key (`maxEntriesPerKey`), and
 * the JSON nesting walked to canonicalize a request body (`maxCanonicalBodyDepth`; deeper bodies key verbatim), and the
 * run's same-origin soft-denial veto transcript (`maxTranscriptExchanges`, `live-role-denial-transcript.ts`; a dropped
 * hop reads its origin `truncated`: no soft-200 verdict rests on it).
 * Hitting any drops the new record and emits `rbac.live_denial_ledger.truncated` — never a silent clip. At `maxPairs` the
 * oldest superseded re-witness window is dropped instead while there is one, so repeats never keep a new pair out.
 */
export const LIVE_ROLE_DENIAL_LEDGER_BUDGETS = Object.freeze({
  maxPairs: 512,
  maxIndexedKeys: 4_096,
  maxEntriesPerKey: 16,
  maxCanonicalBodyDepth: 64,
  // kovo-cap: physical:LIVE_ROLE_DENIAL_TRANSCRIPT (run-scoped recorded exchanges; overflow fails the origin closed)
  maxTranscriptExchanges: 8_192,
} as const)

/**
 * Host C-8 execution attestor (`src/server/boundary/browser/scoped-browser.ts`) per-visit OOM ceilings: distinct
 * attested sink tags (`maxSinkTags`) and verified `(frameUrl, runtimeOrigin)` callback tuples (`maxCallbackTuples`).
 * `callbackCount` keeps counting past the tuple ceiling and `sinkTagsOmitted` counts new tags dropped past the tag
 * ceiling; the grant projection (`scoped-browser-grant.ts`) emits them as `scoped_browser.attestation_callbacks_truncated`
 * and `scoped_browser.attestation_sink_tags_truncated` — never a silent clip. `maxLedgerNonces` bounds the
 * `ScopedBrowser` settled-nonce ledger (`scoped-browser-attestor.ts`): at the ceiling the oldest run is evicted whole
 * with a warning, and its nonces then read unknown (their calls count as rejected: fail closed).
 */
export const HOST_EXECUTION_ATTESTATION_BUDGETS = Object.freeze({
  maxSinkTags: 32,
  maxCallbackTuples: 32,
  // kovo-cap: physical:HOST_EXECUTION_ATTESTATION_LEDGER (armed nonces kept across runs; oldest run evicted)
  maxLedgerNonces: 4096,
} as const)

/**
 * Live-page C-8 witness seal deadline (ms) (`boundary/browser/scoped-browser-live-attest.ts`): the one bounded window
 * a `user.newPage()` lease's seal gives its in-flight frame-ancestry drain and the markup read (`page.content()`) on a
 * page that may be wedged. Fail closed, never silent: a seal that misses the deadline warns, counts no unsettled call and
 * records no markup (`domHtml = null`); the lease teardown proceeds either way.
 */
// kovo-cap: physical:LIVE_PAGE_SEAL_DEADLINE (wedged-page seal window; a missed seal fails closed, teardown proceeds)
export const LIVE_PAGE_SEAL_DEADLINE_MS = 10_000

/**
 * Longest a live page's planting write is held back while the host renders the viewers' pre-write clean twins
 * (`verify/coding-prove/prove-playwright-round-recorder.ts`): half of Playwright's 30s default action timeout, so the
 * script's own click or wait still has the other half for the write itself. Past it the write is sent with the twins
 * captured so far; each dropped render is counted (`prewrite_twin_dropped.<reason>`) and a missing twin fails closed. A
 * script hop's write waits no longer than this, or half its round if shorter, for pages that never settle.
 */
// kovo-cap: physical:PAUSED_PAGE_WRITE_CAPTURE (browser-slot wait of a held page write; counted, fails closed)
export const PAUSED_PAGE_WRITE_CAPTURE_MS = 15_000

/**
 * Mode 2 cross-site witness (`boundary/browser/witness-retention.ts`) OOM ceiling: bytes one recorder of a page keeps (its
 * request / response entities and headers, WebSocket frames, messages, or requests to the virtual origin). A record past it
 * is dropped, counted and warned about, and the recorder's log then reads incomplete: fail closed, never a silent clip.
 */
export const CROSS_SITE_WITNESS_BUDGET = Object.freeze({
  // kovo-cap: physical:CROSS_SITE_WITNESS_RETENTION (bytes kept per recorder; surplus counted, log fails closed)
  maxRetainedBytes: 128 * 1024 * 1024,
} as const)
