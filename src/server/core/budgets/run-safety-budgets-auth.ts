/** Run-bounded session verification evidence. Oversized observations cannot provide body evidence. */
export const SESSION_LIVENESS_BUDGET = Object.freeze({
  maxBodyChars: 262_144,
  maxVerifyPathChars: 512,
})

/**
 * Keep admitted templates until run disposal. The broker reports when new evidence cannot be admitted.
 * `corroborationWaveWidth`: the most death witnesses asked at once. It bounds open sockets only: the walk goes on, wave
 * after wave, until every witness was asked.
 */
export const PERSONA_SESSION_KEEPER_LIMITS = Object.freeze({
  maxTemplates: 4_096,
  corroborationWaveWidth: 32,
  minSoftRefreshIntervalMs: 5_000,
  consecutiveFailureThreshold: 3,
})

/**
 * One step of a scripted sign-in. `quietSettleMs`: a page with no request under way for this long has nothing more to
 * send (Playwright's own `networkidle` interval). `mailPollMs`: how often a sign-in by mail looks into the lab's catcher.
 * `formSettleMs`: the silence after which a page that shows controls but no form is taken not to render one by itself;
 * longer than a step's, because a client-rendered form may still wait for a timer.
 */
export const SIGN_IN_STEP_BUDGET = Object.freeze({
  quietSettleMs: 500,
  mailPollMs: 250,
  formSettleMs: 2_000,
})

/**
 * Generic credential discovery over a login response, and over each web-storage entry of a signed-in page (a clipped
 * storage walk reports `auth.storage_scan.truncated`). The JSON walk and replay ladder are bounded so a hostile
 * login body cannot amplify into unbounded traversal or credential-bearing probes; exceeding either bound
 * reports `truncated` and fails closed unless a replay already confirmed a candidate.
 */
export const PERSONA_TOKEN_DISCOVERY_BUDGET = Object.freeze({
  maxDepth: 12,
  maxNodes: 4_096,
  maxReplayCandidates: 8,
})

/**
 * Login-capture credential provenance. Capture records at most `maxExchanges` request/response pairs and
 * reads at most `maxResponseBodyChars` of each JSON response body; beyond either bound the custody manifest
 * reports `truncated` (an unrecorded minter is simply never allowlisted, so truncation fails closed);
 * reads still open at `settleDeadlineMs` after capture completion are abandoned the same way.
 * The JSON walk itself reuses `PERSONA_TOKEN_DISCOVERY_BUDGET`.
 */
export const CREDENTIAL_PROVENANCE_BUDGET = Object.freeze({
  maxExchanges: 2_048,
  maxResponseBodyChars: 262_144,
  /**
   * Capture completion waits at most this long for in-flight header/body reads (an open `x-ndjson` /
   * `multipart/mixed` stream never ends); unfinished reads keep their headers and mark the manifest `truncated`.
   */
  settleDeadlineMs: 1_000,
})

/**
 * Physical OOM ceiling on one persona session snapshot, as UTF-8 bytes of its normalized JSON (cookies, headers, web
 * storage and IndexedDB together). It stays well under Chromium's 100 MiB DevTools message, which closes the browser. A
 * snapshot past it is refused whole with `custody.snapshot.budget_exceeded`; no single entry is ever dropped for size.
 */
export const PERSONA_SESSION_SNAPSHOT_BUDGET = Object.freeze({
  maxSerializedBytes: 16 * 1024 * 1024,
})

/**
 * Interactive sign-in capture: live headed browsers at once, finished captures held in memory for pick-up, and the JPEG
 * quality of the operator's live view. A capture past either ceiling is refused or evicted by the escrow store.
 * `captureTtlMs` and `escrowTtlMs` are default and ceiling alike: a caller may only ask for less.
 */
export const INTERACTIVE_CAPTURE_BUDGET = Object.freeze({
  captureTtlMs: 5 * 60_000,
  escrowTtlMs: 5 * 60_000,
  viewport: Object.freeze({ width: 1280, height: 800 }),
  maxConcurrentCaptures: 4,
  maxEscrowEntries: 64,
  screencastJpegQuality: 75,
})

/**
 * One unattended `storageState` refresh: its navigation timeout, and the longest it waits for the app's own script to fall
 * silent (`SignInPageActivity.quiet`) after the page loaded. A caller may set either within the refresher's clamps.
 * `quietSettleMs`: the silence that ends the wait early. It is longer than a sign-in step's, because an SDK rotates its
 * tokens on a timer of its own after the load, and a rotation cut off half way leaves a spent refresh token in the vault.
 */
export const BROWSER_REFRESH_BUDGET = Object.freeze({
  navigationTimeoutMs: 20_000,
  settleDeadlineMs: 4_000,
  quietSettleMs: 2_000,
})
