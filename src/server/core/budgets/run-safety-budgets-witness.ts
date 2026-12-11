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
 * the JSON nesting walked to canonicalize a request body (`maxCanonicalBodyDepth`; deeper bodies key verbatim).
 * Hitting any drops the new record and emits `rbac.live_denial_ledger.truncated` — never a silent clip.
 */
export const LIVE_ROLE_DENIAL_LEDGER_BUDGETS = Object.freeze({
  maxPairs: 512,
  maxIndexedKeys: 4_096,
  maxEntriesPerKey: 16,
  maxCanonicalBodyDepth: 64,
} as const)

/**
 * Host C-8 execution attestor (`src/server/boundary/browser/scoped-browser.ts`) per-visit OOM ceilings: distinct
 * attested sink tags (`maxSinkTags`) and verified `(frameUrl, runtimeOrigin)` callback tuples (`maxCallbackTuples`).
 * `callbackCount` keeps counting past the tuple ceiling and `sinkTagsOmitted` counts new tags dropped past the tag
 * ceiling; the grant projection (`scoped-browser-grant.ts`) emits them as `scoped_browser.attestation_callbacks_truncated`
 * and `scoped_browser.attestation_sink_tags_truncated` — never a silent clip.
 */
export const HOST_EXECUTION_ATTESTATION_BUDGETS = Object.freeze({
  maxSinkTags: 32,
  maxCallbackTuples: 32,
} as const)
