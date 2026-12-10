/**
 * R2-04: Canonical shared retest-health assessor for the remaining retest engines
 * (compiled verify-fix predicate, patch-retest kernel, and agent-script proof engine).
 *
 * Truthfulness invariant:
 *   - `'claim_not_reproduced'` is the ONLY non-reproduction failure reason eligible to map
 *     to `'fixed'` (`'dismissed'`), and ONLY when baseline, probe-arm, and session health
 *     checks all pass.
 *   - `'receipt_unbuildable'`, `'composite_stage_rejected'`, `'session_drifted'`,
 *     `'probe_unhealthy'`, and `'baseline_unhealthy'` MUST ALWAYS map to `'inconclusive'`
 *     — NEVER `'dismissed'` or `'fixed'`.
 */
import { semanticHttpStatus } from './protocol/investigator-status.ts'
import { decodeProtocolResponse, type ProtocolRequestInput, type ProtocolTransport } from './protocol/operation-ir.ts'
import type { ScriptProofExchange } from './proof-receipt.ts'
import { resolveRetestClassBoundary } from './retest-class-boundary.ts'
import {
  isCompositeRejectedOracleCode,
  isPositiveRemediationOracleCode,
  isTypedOracleRemediationCode,
  isUnbuildableReceiptOracleCode,
  type OracleFailureCode,
} from './retry-governor.ts'

export type RetestFailureReason =
  | 'claim_not_reproduced'
  | 'receipt_unbuildable'
  | 'composite_stage_rejected'
  | 'session_drifted'
  | 'probe_unhealthy'
  | 'baseline_unhealthy'

export type RetestHealthCode =
  | 'healthy'
  | 'recipe_error'
  | 'step_budget'
  | 'control_require_failed'
  | 'harness_require_failed'
  | 'control_status_unhealthy'
  | 'probe_status_unhealthy'
  | 'no_healthy_probe'
  | 'missing_control_arm'
  | 'access_probe_not_denied'
  | 'oracle_disagreement'
  | 'receipt_unbuildable'
  | 'composite_stage_rejected'
  | 'session_drifted'
  | 'probe_unhealthy'
  | 'baseline_unhealthy'

export interface RetestHealthAssessment {
  healthy: boolean
  code: RetestHealthCode
  failureReason: RetestFailureReason
  reason: string | null
}

export interface RetestArmObservation {
  role: string
  status: number | null
  authenticated: boolean
  /** True when the arm is a denied control (e.g. `denied_control`) expecting 403/404 (or unauth 401). */
  expectDenied?: boolean
  /** True when a generic control arm may legitimately be either a 2xx entitled baseline or a 403/404 denied peer control. */
  allowDenied?: boolean
  /** True when a redirect (3xx) status is an expected/permitted probe response. */
  allowRedirect?: boolean
  /** Optional explicit expected status declared on a declarative step. */
  expectedStatus?: number | null
  /** Optional HTTP method (used to distinguish read vs mutating probes on access classes). */
  method?: string
  /** C8-S2: typed semantic outcome ({@link classifyRetestArmOutcome}); falls back to {@link retestOutcomeFromStatus}. */
  outcome?: RetestArmOutcome
  /** Normalized 3xx `Location` target (anon-control auth-redirect calibration). */
  redirectTarget?: string | null
}

export interface RetestBaselineInput {
  setupArms?: readonly RetestArmObservation[]
  controlArms: readonly RetestArmObservation[]
  requireControlArm?: boolean
  missingControlReason?: string
  controlPassed?: boolean
  deniedRequirePassed?: boolean
  accessBoundary?: boolean
  entitledControlPresent?: boolean
  entitledControlStatus?: number | null
  /** Semantic outcome of the entitled control (a `200` GraphQL/tRPC denial is NOT served). */
  entitledControlOutcome?: RetestArmOutcome
}

export interface RetestProbeArmsInput {
  arms: readonly RetestArmObservation[]
  requireProbeArm?: boolean
  missingProbeReason?: string
  allowRedirect?: boolean
  requireDefinitiveDenial?: boolean
  /** True for auth-boundary / CWE-287 retests where HTTP 404 indicates route drift rather than auth enforcement. */
  disallowNotFoundDenial?: boolean
  deterministicProofPassed?: boolean
  proofFailureReason?: string | null
}

export interface RetestSessionInput {
  confirmed?: boolean
  failureReason?: RetestFailureReason | null
  failureDetail?: string | null
  receiptUnbuildable?: boolean
  compositeRejectedStage?: string | null
  sessionDrifted?: boolean
  harnessFailed?: boolean
  harnessCode?: RetestHealthCode
}

export function isFixedEligibleFailureReason(reason: string | null | undefined): reason is 'claim_not_reproduced' {
  return reason === 'claim_not_reproduced'
}

/* ───────────────────── C8-S2: semantic protocol outcome of one retest arm ───────────────────── */

/**
 * Typed semantic outcome of one retest exchange. Raw HTTP status is only the fallback vocabulary: a `2xx`
 * GraphQL / tRPC / JSON-RPC / Next-action envelope denial decodes as `unauthenticated` / `forbidden`, a 3xx to a
 * login/auth target (codec-recognized, or calibrated against an anonymous control's redirect) as `auth_redirect`,
 * and a partial / unclassified protocol error envelope as `envelope_error` (never served, never a denial).
 */
const RETEST_ARM_OUTCOMES = [
  'served', 'redirect', 'auth_redirect', 'unauthenticated', 'forbidden', 'not_found', 'invalid', 'conflict',
  'client_error', 'envelope_error', 'throttled', 'server_error', 'transport_error',
] as const
export type RetestArmOutcome = (typeof RETEST_ARM_OUTCOMES)[number]

/** Outcomes that are a definitive refusal of the request (auth-class ones are session drift on an authenticated arm). */
const DENIAL_OUTCOMES: ReadonlySet<RetestArmOutcome> = new Set(['unauthenticated', 'auth_redirect', 'forbidden', 'not_found'])
const UNAUTH_OUTCOMES: ReadonlySet<RetestArmOutcome> = new Set(['unauthenticated', 'auth_redirect'])

export function isDeniedRetestOutcome(outcome: RetestArmOutcome): boolean { return DENIAL_OUTCOMES.has(outcome) }
export function isUnauthenticatedRetestOutcome(outcome: RetestArmOutcome): boolean { return UNAUTH_OUTCOMES.has(outcome) }
/** Outcomes a deleted / already-consumed target produces exactly like a fix (unlike a typed 401/403/auth-redirect refusal). */
const TARGET_GONE_OUTCOMES: ReadonlySet<RetestArmOutcome> = new Set(['not_found', 'conflict', 'invalid'])
export function isTargetGoneRetestOutcome(outcome: RetestArmOutcome): boolean { return TARGET_GONE_OUTCOMES.has(outcome) }

/** Status-only fallback (no response body / request context available). */
export function retestOutcomeFromStatus(status: number | null): RetestArmOutcome {
  if (status === null || status < 100) return 'transport_error'
  if (status === 429 || status === 408) return 'throttled'
  if (status >= 500) return 'server_error'
  if (status >= 200 && status < 300) return 'served'
  if (status >= 300 && status < 400) return 'redirect'
  if (status === 401) return 'unauthenticated'
  if (status === 403) return 'forbidden'
  if (status === 404 || status === 410) return 'not_found'
  if (status === 400 || status === 422) return 'invalid'
  if (status === 409) return 'conflict'
  return 'client_error'
}

/** Canonical status-code encoding of patched outcomes (persisted predicate vocabulary). */
const OUTCOME_STATUS_CODES: Readonly<Partial<Record<RetestArmOutcome, readonly number[]>>> = {
  unauthenticated: [401], forbidden: [403], not_found: [404], invalid: [400, 422], conflict: [409],
}
export function encodeRetestOutcomesAsStatuses(outcomes: readonly RetestArmOutcome[]): number[] {
  return [...new Set(outcomes.flatMap(o => OUTCOME_STATUS_CODES[o] ?? []))].sort((a, b) => a - b)
}
/** Decode a persisted status vocabulary into the outcome set it denotes (`401` also admits a login `auth_redirect`). */
export function decodeRetestStatusesAsOutcomes(statuses: readonly number[]): ReadonlySet<RetestArmOutcome> {
  const out = new Set<RetestArmOutcome>()
  for (const st of statuses) {
    const o = retestOutcomeFromStatus(st)
    if (o === 'served' || o === 'redirect') continue
    out.add(o)
    if (o === 'unauthenticated') out.add('auth_redirect')
  }
  return out
}

export interface RetestExchangeInput {
  status: number | null
  method?: string | null
  pathAndQuery?: string | null
  requestBody?: unknown
  requestHeaders?: Readonly<Record<string, string>> | null
  responseHeaders?: Readonly<Record<string, string>> | null
  body?: string | null
  json?: unknown
}

export interface RetestArmClassification {
  outcome: RetestArmOutcome
  redirectTarget: string | null
  transport: ProtocolTransport | null
  denialReason?: string
}

function headerValue(headers: Readonly<Record<string, string>> | null | undefined, name: string): string {
  for (const [k, v] of Object.entries(headers ?? {})) if (k.toLowerCase() === name && typeof v === 'string') return v
  return ''
}

/** Origin-insensitive `Location` target (`host` kept only for cross-origin IdPs; query/fragment stripped). */
export function normalizeRedirectTarget(location: string | null | undefined): string | null {
  const loc = (location ?? '').trim()
  if (!loc) return null
  try {
    const u = new URL(loc, 'http://kovo.invalid')
    return `${u.host === 'kovo.invalid' ? '' : u.host.toLowerCase()}${u.pathname.replace(/\/+$/, '') || '/'}`
  } catch { return null }
}

/** Same path, and the same host whenever both targets name one (a relative `Location` is origin-relative). */
export function redirectTargetsEquivalent(a: string, b: string): boolean {
  const split = (t: string): [string, string] => { const i = t.indexOf('/'); return i < 0 ? [t, '/'] : [t.slice(0, i), t.slice(i)] }
  const [hostA, pathA] = split(a), [hostB, pathB] = split(b)
  return pathA === pathB && (!hostA || !hostB || hostA === hostB)
}

/**
 * Classify one retest exchange through the protocol operation IR (`decodeProtocolResponse`). Non-`2xx` statuses
 * keep their status meaning; a REST `2xx` stays `served` (REST error envelopes are not a typed contract); a
 * multiplexed-protocol `2xx` maps its typed envelope outcome, failing closed to `envelope_error` on partial data.
 */
export function classifyRetestArmOutcome(ex: RetestExchangeInput): RetestArmClassification {
  const base = retestOutcomeFromStatus(ex.status)
  const status = ex.status ?? 0
  const responseHeaders = { ...(ex.responseHeaders ?? {}) }
  if (base === 'redirect') {
    const location = headerValue(responseHeaders, 'location')
    // A bare REST view lets the codec own auth-redirect target recognition (login / sso / oauth ... segments).
    const decoded = location ? decodeProtocolResponse({ path: '/' }, { status, headers: { location } }) : null
    return { outcome: decoded?.outcome === 'denied' ? 'auth_redirect' : 'redirect', redirectTarget: normalizeRedirectTarget(location), transport: 'rest' }
  }
  if (base !== 'served' || !ex.pathAndQuery) return { outcome: base, redirectTarget: null, transport: null }
  const request: ProtocolRequestInput = {
    method: ex.method ?? 'GET', path: ex.pathAndQuery, ...(ex.requestHeaders ? { headers: { ...ex.requestHeaders } } : {}),
    ...(ex.requestBody !== undefined && ex.requestBody !== null ? { body: ex.requestBody } : {}),
  }
  const decoded = decodeProtocolResponse(request, {
    status, headers: responseHeaders, ...(typeof ex.body === 'string' ? { body: ex.body } : {}), ...(ex.json !== undefined && ex.json !== null ? { json: ex.json } : {}),
  })
  const reason = decoded.denialReason ? { denialReason: decoded.denialReason } : {}
  if (decoded.transport === 'rest' || decoded.outcome === 'ok') return { outcome: 'served', redirectTarget: null, transport: decoded.transport }
  if (decoded.hasSubstantiveData) return { outcome: 'envelope_error', redirectTarget: null, transport: decoded.transport, ...reason }
  const outcome: RetestArmOutcome = decoded.outcome === 'denied' ? (semanticHttpStatus(status, decoded) === 401 ? 'unauthenticated' : 'forbidden')
    : decoded.outcome === 'not_found' ? 'not_found' : decoded.outcome === 'invalid' ? 'invalid' : 'envelope_error'
  return { outcome, redirectTarget: null, transport: decoded.transport, ...reason }
}

/** Attach the semantic outcome of `ex` to a retest arm observation. */
export function observeRetestArm(arm: Omit<RetestArmObservation, 'status' | 'outcome' | 'redirectTarget'>, ex: RetestExchangeInput): RetestArmObservation {
  const c = classifyRetestArmOutcome(ex)
  return { ...arm, status: ex.status, outcome: c.outcome, ...(c.redirectTarget ? { redirectTarget: c.redirectTarget } : {}) }
}

export function retestArmOutcome(arm: Pick<RetestArmObservation, 'status' | 'outcome'>): RetestArmOutcome {
  return arm.outcome ?? retestOutcomeFromStatus(arm.status)
}

/**
 * Calibrated anon-control redirect equivalence: a 3xx whose target equals the redirect an UNAUTHENTICATED control
 * arm received in the same retest is the app's auth redirect, even when the target path is not login-shaped.
 */
export function calibrateAnonRedirects(controls: readonly RetestArmObservation[], arms: readonly RetestArmObservation[]): RetestArmObservation[] {
  const sources = controls.filter(c => !c.authenticated && c.redirectTarget && (retestArmOutcome(c) === 'redirect' || retestArmOutcome(c) === 'auth_redirect'))
  if (!sources.length) return [...arms]
  const self = new Set(sources)
  const matches = (target: string): boolean => sources.some(c => redirectTargetsEquivalent(c.redirectTarget!, target))
  // A source arm never calibrates itself (that would make any anon redirect self-justifying as a denial).
  return arms.map(a => !self.has(a) && retestArmOutcome(a) === 'redirect' && a.redirectTarget && matches(a.redirectTarget) ? { ...a, outcome: 'auth_redirect' as const } : a)
}

function describeArm(arm: RetestArmObservation): string {
  const outcome = retestArmOutcome(arm)
  return outcome === retestOutcomeFromStatus(arm.status) ? `HTTP ${arm.status ?? 'none'}` : `HTTP ${arm.status ?? 'none'} (${outcome})`
}

function isUnhealthyOutcome(outcome: RetestArmOutcome): boolean {
  return outcome === 'transport_error' || outcome === 'server_error' || outcome === 'throttled'
}

/** An authenticated arm refused as unauthenticated (401, protocol UNAUTHENTICATED, login redirect) means session drift. */
function isDriftedArm(arm: RetestArmObservation): boolean {
  return arm.authenticated && isUnauthenticatedRetestOutcome(retestArmOutcome(arm))
}

function isDeniedArm(arm: RetestArmObservation, allowNotFound = true): boolean {
  const o = retestArmOutcome(arm)
  if (o === 'not_found') return allowNotFound
  return o === 'forbidden' || (!arm.authenticated && isUnauthenticatedRetestOutcome(o))
}

function isControlStatusAllowed(arm: RetestArmObservation, deniedRequirePassed: boolean): boolean {
  const { role, status } = arm
  const o = retestArmOutcome(arm)
  if (isUnhealthyOutcome(o) || isDriftedArm(arm)) return false
  if (typeof arm.expectedStatus === 'number' && status !== arm.expectedStatus) return false
  // An unauthenticated denial-baseline control that redirects IS the app's anonymous-refusal shape (and becomes the
  // calibration target for probe redirects via `calibrateAnonRedirects`).
  const anonRefusal = !arm.authenticated && o === 'redirect' && Boolean(arm.redirectTarget)
  if (arm.expectDenied || /denied/i.test(role)) return isDeniedArm(arm) || anonRefusal || (deniedRequirePassed && o === 'served')
  if (arm.allowDenied) return o === 'served' || isDeniedArm(arm) || anonRefusal
  if (role === 'same_origin_control') return o === 'served' || o === 'redirect' || o === 'auth_redirect'
  if (role === 'post_mutation_read') return o === 'served' || o === 'not_found'
  if (role === 'serial_control_1') return o === 'served' || o === 'invalid' || o === 'conflict'
  if (role === 'benign_control') return o === 'served' || o === 'invalid' || o === 'not_found'
  return o === 'served'
}

/**
 * Canonical positive-health retest assessor shared across floor recipes, declarative replays,
 * and persisted agent-script retests.
 */
export function assessRetestHealth(
  baseline: RetestBaselineInput,
  probeArms: RetestProbeArmsInput,
  session: RetestSessionInput,
): RetestHealthAssessment {
  if (session.confirmed) {
    return { healthy: true, code: 'healthy', failureReason: 'claim_not_reproduced', reason: null }
  }

  // 1. Typed session / receipt / composite disqualifiers — ALWAYS inconclusive, NEVER fixed.
  if (session.receiptUnbuildable || session.failureReason === 'receipt_unbuildable') {
    return {
      healthy: false,
      code: 'receipt_unbuildable',
      failureReason: 'receipt_unbuildable',
      reason: session.failureDetail || 'ProofReceipt could not be built on retest; cannot mark finding fixed.',
    }
  }
  if (session.compositeRejectedStage || session.failureReason === 'composite_stage_rejected') {
    return {
      healthy: false,
      code: 'composite_stage_rejected',
      failureReason: 'composite_stage_rejected',
      reason: session.failureDetail || `CompositeProofReceipt rejected at stage '${session.compositeRejectedStage ?? 'unknown'}'; cannot mark finding fixed.`,
    }
  }
  if (session.sessionDrifted || session.failureReason === 'session_drifted') {
    return {
      healthy: false,
      code: 'session_drifted',
      failureReason: 'session_drifted',
      reason: session.failureDetail || 'Retest session or credentials drifted; cannot mark finding fixed.',
    }
  }
  if (session.harnessFailed) {
    return {
      healthy: false,
      code: session.harnessCode ?? 'recipe_error',
      failureReason: 'baseline_unhealthy',
      reason: session.failureDetail || 'Retest harness or runtime failed; cannot mark finding fixed.',
    }
  }
  if (session.failureReason === 'baseline_unhealthy') {
    return {
      healthy: false,
      code: 'baseline_unhealthy',
      failureReason: 'baseline_unhealthy',
      reason: session.failureDetail || 'Retest baseline was unhealthy; cannot mark finding fixed.',
    }
  }
  if (session.failureReason === 'probe_unhealthy') {
    return {
      healthy: false,
      code: 'probe_unhealthy',
      failureReason: 'probe_unhealthy',
      reason: session.failureDetail || 'Retest probe arm was unhealthy; cannot mark finding fixed.',
    }
  }

  // C8-S2: every arm below is judged on its semantic protocol outcome; probe/setup 3xx targets are calibrated
  // against the anonymous control's redirect (skipped for redirect-class retests, where the 3xx IS the claim).
  const calibrate = (arms: readonly RetestArmObservation[]): RetestArmObservation[] =>
    probeArms.allowRedirect ? [...arms] : calibrateAnonRedirects(baseline.controlArms, arms)
  const unhealthy = (code: RetestHealthCode, failureReason: RetestFailureReason, reason: string): RetestHealthAssessment =>
    ({ healthy: false, code, failureReason, reason })

  // 2. Setup arms health check.
  for (const step of calibrate(baseline.setupArms ?? [])) {
    if (isUnhealthyOutcome(retestArmOutcome(step))) {
      return unhealthy('control_status_unhealthy', 'baseline_unhealthy', `Setup arm "${step.role}" returned unhealthy ${describeArm(step)}.`)
    }
    if (isDriftedArm(step)) {
      return unhealthy('session_drifted', 'session_drifted', `Setup arm "${step.role}" returned ${describeArm(step)}; test credential drifted or expired.`)
    }
  }

  // 3. Baseline / control arms presence and health check.
  if ((baseline.requireControlArm ?? true) && baseline.controlArms.length === 0) {
    return unhealthy('missing_control_arm', 'baseline_unhealthy', baseline.missingControlReason ?? 'Retest executed no control arm to prove baseline health.')
  }

  const deniedRequirePassed = baseline.deniedRequirePassed ?? true
  for (const step of calibrate(baseline.controlArms)) {
    if (isDriftedArm(step)) {
      return unhealthy('session_drifted', 'session_drifted', `Authenticated control arm "${step.role}" returned ${describeArm(step)}; session drifted or expired.`)
    }
    if (!isControlStatusAllowed(step, deniedRequirePassed)) {
      return unhealthy('control_status_unhealthy', 'baseline_unhealthy', `Control arm "${step.role}" returned unhealthy ${describeArm(step)}; baseline health was not established.`)
    }
  }

  // 4. Probe arms presence and health check.
  if ((probeArms.requireProbeArm ?? true) && probeArms.arms.length === 0) {
    return unhealthy('no_healthy_probe', 'probe_unhealthy', probeArms.missingProbeReason ?? 'Retest executed no probe arm during retest.')
  }

  const probes = calibrate(probeArms.arms)
  for (const step of probes) {
    const outcome = retestArmOutcome(step)
    if (outcome === 'transport_error') {
      return unhealthy('probe_status_unhealthy', 'probe_unhealthy', `Probe arm "${step.role}" recorded no HTTP status (network/transport failure).`)
    }
    if (outcome === 'server_error') {
      return unhealthy('probe_status_unhealthy', 'probe_unhealthy', `Probe arm "${step.role}" returned ${describeArm(step)}; a server error is not evidence of remediation.`)
    }
    if (outcome === 'throttled') {
      return unhealthy('probe_status_unhealthy', 'probe_unhealthy', `Probe arm "${step.role}" was throttled/timed out with ${describeArm(step)}; inconclusive, not evidence of remediation.`)
    }
    if (isDriftedArm(step)) {
      return unhealthy('session_drifted', 'session_drifted', `Authenticated probe arm "${step.role}" returned ${describeArm(step)}; session expired rather than authorization enforced.`)
    }
    // An unauthenticated probe redirected to the auth target is a healed boundary, not an unhealthy redirect.
    if (outcome === 'redirect' && !(probeArms.allowRedirect || step.allowRedirect)) {
      return unhealthy('probe_status_unhealthy', 'probe_unhealthy', `Probe arm "${step.role}" returned unexpected ${describeArm(step)} redirect; not a definitive fix.`)
    }
  }

  if (baseline.controlPassed === false) {
    return unhealthy('control_require_failed', 'baseline_unhealthy', session.failureDetail || 'Control baseline check failed during retest.')
  }

  if (probeArms.deterministicProofPassed === false) {
    return unhealthy('probe_unhealthy', 'probe_unhealthy', probeArms.proofFailureReason || 'Deterministic proof-of-execution check could not confirm remediation on retest.')
  }

  // 5. Access / disclosure boundary checks. R3-05 #4 (fail closed): a target-gone-shaped probe (404/409/400) on an
  // access-boundary or definitive-denial retest is indistinguishable from a deleted / consumed target unless a SERVED
  // entitled control proves the target is still live; a typed 401/403/auth-redirect refusal needs no liveness witness.
  if (baseline.accessBoundary || probeArms.requireDefinitiveDenial) {
    const entitledOutcome = baseline.entitledControlOutcome
      ?? (typeof baseline.entitledControlStatus === 'number' ? retestOutcomeFromStatus(baseline.entitledControlStatus) : undefined)
    const entitledServed = baseline.entitledControlPresent === true && entitledOutcome === 'served'
    if (baseline.entitledControlPresent === false || (entitledOutcome !== undefined && entitledOutcome !== 'served')) {
      return unhealthy('control_status_unhealthy', 'baseline_unhealthy', 'Entitled control arm was not served (HTTP 2xx with a successful protocol envelope).')
    }
    const gone = probes.find(step => isTargetGoneRetestOutcome(retestArmOutcome(step)))
    if (gone && !entitledServed) {
      return unhealthy('control_status_unhealthy', 'baseline_unhealthy',
        `Probe arm "${gone.role}" returned ${describeArm(gone)} with no served entitled control; the target may be gone or consumed, not fixed.`)
    }
  }
  if (probeArms.requireDefinitiveDenial) {
    const allow404 = !probeArms.disallowNotFoundDenial
    for (const step of probes) {
      if (!isDeniedArm(step, allow404)) {
        return unhealthy('access_probe_not_denied', 'probe_unhealthy', `Probe arm "${step.role}" returned ${describeArm(step)} instead of a definitive denial; cannot mark fixed.`)
      }
    }
  }

  return { healthy: true, code: 'healthy', failureReason: 'claim_not_reproduced', reason: null }
}

/**
 * Entitled-control view for adapters whose control arms are untyped (any served control arm is the entitled one).
 * Without one the entitlement stays unknown: a typed refusal can still be `fixed`, a target-gone-shaped probe cannot.
 */
function entitledControlOf(
  controlArms: readonly RetestArmObservation[],
): Pick<RetestBaselineInput, 'entitledControlPresent' | 'entitledControlOutcome'> {
  const served = controlArms.some(arm => retestArmOutcome(arm) === 'served')
  return served ? { entitledControlPresent: true, entitledControlOutcome: 'served' } : {}
}

function isReadOnlyMethod(method: string | undefined): boolean {
  const m = (method ?? 'GET').toUpperCase()
  return m === 'GET' || m === 'HEAD'
}

/**
 * Build canonical `(baseline, probeArms, session)` inputs for `assessRetestHealth` from an
 * agent-script retest run.
 */
export function buildAgentScriptRetestInputs(input: {
  confirmed: boolean
  verdictReason: string
  verdictDetail?: string | null
  attempts: readonly { exitCode: number; signaturesValid: boolean; nonceMismatch: boolean; oraclePassed: boolean }[]
  exchanges: readonly ScriptProofExchange[]
  compositeRejectedStage?: string | null
  vulnClass?: string | null
}): { baseline: RetestBaselineInput; probeArms: RetestProbeArmsInput; session: RetestSessionInput } {
  const setupArms: RetestArmObservation[] = []
  const controlArms: RetestArmObservation[] = []
  const probeArmsList: RetestArmObservation[] = []

  for (const ex of input.exchanges) {
    const role = ex.sessionRole ?? null
    const arm = observeRetestArm({
      role: role ?? ex.exchangeId,
      authenticated: Boolean(ex.personaHandle && ex.personaHandle.trim()),
      allowDenied: role === 'control',
      method: ex.method,
    }, {
      status: ex.status ?? null, method: ex.method, pathAndQuery: ex.pathAndQuery, requestBody: ex.requestBody ?? null,
      requestHeaders: ex.requestHeaders ?? null, responseHeaders: ex.responseHeaders ?? null, body: ex.body ?? null,
    })
    if (role === 'setup') setupArms.push(arm)
    else if (role === 'control') controlArms.push(arm)
    else if (role === 'probe') probeArmsList.push(arm)
  }

  const sessionIntegrityBroken = input.attempts.length === 0
    || input.attempts.some(att => att.nonceMismatch || !att.signaturesValid)
  const executionBroken = input.attempts.some(att => att.exitCode !== 0)

  const receiptUnbuildable = input.verdictReason === 'receipt_unbuildable'
    || input.verdictReason === 'claims_missing'
  const compositeRejectedStage = input.verdictReason === 'composite_stage_rejected'
    ? (input.compositeRejectedStage ?? 'unknown')
    : input.compositeRejectedStage ?? null
  const sessionDrifted = input.verdictReason === 'session_drifted'
    || input.verdictReason === 'nonce_mismatch'
    || input.verdictReason === 'nonce_reuse'
    || sessionIntegrityBroken
  const typedProbeUnhealthy = input.verdictReason === 'probe_unhealthy'
  const typedBaselineUnhealthy = input.verdictReason === 'baseline_unhealthy'

  const nonRemediationReason = !receiptUnbuildable
    && !compositeRejectedStage
    && !sessionDrifted
    && !typedProbeUnhealthy
    && !typedBaselineUnhealthy
    && input.verdictReason !== 'claim_not_reproduced'

  // Canonical taxonomy lookup (never regex over the raw label). An unresolved class fails closed: it still reaches
  // the target-gone gate, so a 404/409/400 probe without a served entitled control can never certify a fix.
  const classBoundary = resolveRetestClassBoundary(input.vulnClass)
  const isAuthBoundary = classBoundary === 'auth_boundary'
  const isAccessRead = classBoundary === 'access_read'
    && probeArmsList.length > 0
    && probeArmsList.every(arm => isReadOnlyMethod(arm.method))

  return {
    baseline: {
      setupArms,
      controlArms,
      requireControlArm: true,
      missingControlReason: 'Agent-script retest executed no control arm to prove baseline health.',
      accessBoundary: isAccessRead || classBoundary === 'unresolved',
      ...entitledControlOf(controlArms),
    },
    probeArms: {
      arms: probeArmsList,
      requireProbeArm: true,
      missingProbeReason: 'Agent-script retest executed no probe arm.',
      allowRedirect: classBoundary === 'redirect',
      requireDefinitiveDenial: isAccessRead || (isAuthBoundary && probeArmsList.length > 0),
      disallowNotFoundDenial: isAuthBoundary,
    },
    session: {
      confirmed: input.confirmed,
      failureReason: receiptUnbuildable
        ? 'receipt_unbuildable'
        : compositeRejectedStage
          ? 'composite_stage_rejected'
          : sessionDrifted
            ? 'session_drifted'
            : typedProbeUnhealthy
              ? 'probe_unhealthy'
              : (typedBaselineUnhealthy || nonRemediationReason)
                ? 'baseline_unhealthy'
                : 'claim_not_reproduced',
      failureDetail: input.verdictDetail ?? null,
      receiptUnbuildable,
      compositeRejectedStage,
      sessionDrifted,
      harnessFailed: executionBroken || nonRemediationReason,
      harnessCode: 'recipe_error',
    },
  }
}

/**
 * R3-14 fail-closed classifier for non-confirming `agent-script-proof` oracle failures.
 *
 * Emits `'claim_not_reproduced'` ONLY when composite/session/receipt checks pass, the host
 * receipt oracle emitted a positive remediation `OracleFailureCode`, AND canonical
 * `assessRetestHealth(...)` confirms healthy control + definitive probe execution.
 * Any missing, unknown, structural, or unhealthy failure fails closed to a typed inconclusive
 * reason (`'receipt_unbuildable'`, `'session_drifted'`, `'composite_stage_rejected'`,
 * `'baseline_unhealthy'`, or `'probe_unhealthy'`) — NEVER fail-open `'claim_not_reproduced'`.
 */
export function classifyAgentScriptOracleFailure(input: {
  hasCompositeFailure: boolean
  drifted: boolean
  hasCaptureWithClaims: boolean
  receiptBuilt: boolean
  verdictReason?: string | null
  oracleFailureCode?: OracleFailureCode | null
  rejectedByReceipt?: boolean
  verdictDetail?: string | null
  attempts: readonly { exitCode: number; signaturesValid: boolean; nonceMismatch: boolean; oraclePassed: boolean }[]
  exchanges: readonly ScriptProofExchange[]
  vulnClass?: string | null
}): RetestFailureReason {
  if (input.hasCompositeFailure || isCompositeRejectedOracleCode(input.oracleFailureCode)) {
    return 'composite_stage_rejected'
  }
  if (input.drifted) return 'session_drifted'
  if (
    !input.hasCaptureWithClaims
    || !input.receiptBuilt
    || input.verdictReason === 'claims_missing'
    || input.verdictReason === 'receipt_unbuildable'
    || isUnbuildableReceiptOracleCode(input.oracleFailureCode)
  ) {
    return 'receipt_unbuildable'
  }
  const hasPositiveRemediation = isPositiveRemediationOracleCode(input.oracleFailureCode)
  const candidateInputs = buildAgentScriptRetestInputs({
    confirmed: false,
    verdictReason: hasPositiveRemediation
      ? 'claim_not_reproduced'
      : (input.verdictReason === 'probe_unhealthy' || input.verdictReason === 'baseline_unhealthy')
        ? input.verdictReason
        : 'claim_not_reproduced',
    verdictDetail: input.verdictDetail ?? null,
    attempts: input.attempts,
    exchanges: input.exchanges,
    vulnClass: input.vulnClass ?? null,
  })
  const assessment = assessRetestHealth(
    candidateInputs.baseline,
    candidateInputs.probeArms,
    candidateInputs.session,
  )
  if (!assessment.healthy) return assessment.failureReason
  if (!hasPositiveRemediation) {
    return input.rejectedByReceipt ? 'receipt_unbuildable' : 'probe_unhealthy'
  }
  return 'claim_not_reproduced'
}
