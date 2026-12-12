/**
 * Canonical, fail-closed `DispatchOutcome` discriminated union + `.kovo-handoff.json` v2 schema.
 *
 * A dispatch violation carries typed `signals` (`{ kind, detail }`, kinds in SIGNAL_KINDS) built by
 * `violationSignal`; the human-readable `reason` string is rendered from them for display ONLY and is
 * never parsed back. `classifyDispatchOutcome(facts)` folds the signals into exactly one `stopKind`;
 * consumers (`kovo-dispatch` synthetic retry, summary-time salvage, rescued remote handoffs) read
 * records through `parseHandoffRecord(raw)` and switch on `stopKind` — a legacy v1 / unknown / corrupt
 * record is never retried or salvaged.
 * No imports from the other dispatch modules (they import this one).
 */

import { readFileSync, statSync } from 'node:fs'

export const HANDOFF_SCHEMA_VERSION = 2
/** The handoff record's file name in a writer-mode worktree (dispatch-worker `resolveHandoffPath`). */
export const HANDOFF_FILENAME = '.kovo-handoff.json'
export const STOP_KINDS = Object.freeze([
  'clean',
  'safety_stop',
  'model_downgrade',
  'transient_synthetic',
  'pre_routed',
  'fallback_credit',
  'oom',
  'cli_error',
] as const)
export const SIGNAL_KINDS = Object.freeze([
  'model_mismatch',
  'safety_stops',
  'fallback_credit',
  'refusal',
  'is_error',
  'result_error',
  'spawn_error',
  'exit',
  'signal',
  'no_result',
  'aborted',
] as const)
export const OUTCOME_EXIT_CODES = Object.freeze({ clean: 0, handoff: 42, oom: 137 })
/** The gateway placeholder model id a transient `<synthetic>` frame reports. */
export const SYNTHETIC_MODEL = '<synthetic>'

/** One `DispatchOutcome` variant (exactly one per dispatch). */
export type StopKind = (typeof STOP_KINDS)[number]
/** One typed violation signal kind (the frame inspector's vocabulary). */
export type SignalKind = (typeof SIGNAL_KINDS)[number]
/** Coarse stop class the auto-fallback ladder keys on (null for non-escalating variants). */
export type StopClass = 'safety-stop' | 'refusal' | 'model-downgrade' | 'fallback-credit'

/** One typed, frozen violation signal. */
export interface ViolationSignal {
  readonly kind: SignalKind
  readonly detail: Readonly<Record<string, unknown>>
}

/** A violation: `reason` is the display-only comma-joined rendering of `signals`. */
export interface Violation {
  readonly reason: string
  readonly signals: readonly ViolationSignal[]
}

/** Dispatch facts folded by `classifyDispatchOutcome` (all optional; absent means clean / zero). */
export interface DispatchFacts {
  readonly signals?: readonly ViolationSignal[] | null | undefined
  readonly safetyStops?: number | null | undefined
  readonly fallbackCredit?: unknown
  readonly retried?: boolean | undefined
  readonly oom?: boolean | undefined
  readonly preRouted?: boolean | undefined
}

export interface DispatchOutcome {
  schemaVersion: typeof HANDOFF_SCHEMA_VERSION
  stopKind: StopKind
  exitCode: number
  salvageEligible: boolean
  retryable: boolean
  safetyStops: number
  modelMismatch: number
  fallbackCredit: unknown
  retried: boolean
  stopClass: StopClass | null
  reasons: readonly string[]
}

/** The v2 outcome fields a `.kovo-handoff.json` record carries. */
export interface HandoffOutcomeFields {
  schemaVersion: typeof HANDOFF_SCHEMA_VERSION
  stopKind: StopKind
  salvageEligible: boolean
  retryable: boolean
  modelMismatch: number
  reasons: string[]
}

/** Why `parseHandoffRecord` rejected a record (fail-closed: never retried or salvaged). */
export type HandoffRejectReason =
  | 'handoff-missing'
  | 'handoff-unreadable'
  | 'handoff-legacy-v1'
  | 'handoff-unknown-schema'
  | 'handoff-unknown-stop-kind'
  | 'handoff-invalid-safety-stops'
  | 'handoff-invalid-model-mismatch'
  | 'handoff-inconsistent'
  | 'handoff-not-a-handoff'

/** Discriminated result of `parseHandoffRecord` (switch on `ok`). */
export type HandoffParse =
  | Readonly<{
      ok: true
      why: 'handoff-ok'
      stopKind: StopKind
      salvageEligible: boolean
      retryable: boolean
      safetyStops: number
      modelMismatch: number
      fallbackCredit: unknown
      record: Record<string, unknown>
    }>
  | Readonly<{
      ok: false
      why: HandoffRejectReason
      stopKind: StopKind | null
      salvageEligible: false
      retryable: false
    }>

/** True when `v` is one of STOP_KINDS. */
export const isStopKind = (v: unknown): v is StopKind => STOP_KINDS.some(k => k === v)
/** True when `v` is one of SIGNAL_KINDS. */
export const isSignalKind = (v: unknown): v is SignalKind => SIGNAL_KINDS.some(k => k === v)

// Frame-level `is_error` / `result-error` subtypes (a single typed field, never a joined reason string).
const REFUSAL_SUBTYPE_RE = /refus|safety|policy/i
const NON_TRANSIENT_SUBTYPE_RE = /refus|safety|policy|max_turns/i
const TRANSIENT_KINDS: ReadonlySet<SignalKind> = new Set<SignalKind>([
  'no_result',
  'spawn_error',
  'exit',
])

const finite = (v: unknown): number | null =>
  typeof v === 'number' && Number.isFinite(v) ? v : null

const isRecord = (v: unknown): v is Record<string, unknown> =>
  !!v && typeof v === 'object' && !Array.isArray(v)

/** `v?.kind` of an untyped value (undefined when absent). */
const kindOf = (v: unknown): unknown =>
  typeof v === 'object' && v !== null && 'kind' in v ? v.kind : undefined

const RENDER: Record<SignalKind, (d: Readonly<Record<string, unknown>>) => string> = {
  model_mismatch: d => `model-mismatch:${String(d.where)}:${String(d.model)}`,
  safety_stops: d => `safety_stops:${String(d.count)}`,
  fallback_credit: () => 'fallback_credit',
  refusal: () => 'stop_reason:refusal',
  is_error: d => `is_error:${String(d.subtype)}`,
  result_error: d => `result-error:${String(d.subtype)}`,
  spawn_error: d => `claude-spawn-error:${String(d.code)}`,
  exit: d => `claude-exit:${String(d.code)}`,
  signal: d => `claude-signal:${String(d.signal)}`,
  no_result: () => 'claude-no-result-frame',
  aborted: () => 'dispatcher-aborted',
}

/** Build one typed, frozen violation signal; an unknown kind throws (no silent untyped reasons). */
export function violationSignal(
  kind: SignalKind,
  detail: Readonly<Record<string, unknown>> = {},
): ViolationSignal {
  if (!isSignalKind(kind))
    throw new TypeError(`unknown dispatch violation signal kind: ${String(kind)}`)
  return Object.freeze({ kind, detail: Object.freeze({ ...detail }) })
}

/** Display-only text for one signal (the legacy reason token). */
export const renderSignal = (s: ViolationSignal): string => RENDER[s.kind](s.detail)

/** A violation `{ reason, signals }`: `reason` is the comma-joined display text of `signals`. */
export function makeViolation(signals: Iterable<ViolationSignal>): Violation {
  const list = Object.freeze([...signals])
  return { reason: list.map(renderSignal).join(', '), signals: list }
}

const isRefusal = (s: ViolationSignal): boolean =>
  s.kind === 'refusal' ||
  ((s.kind === 'is_error' || s.kind === 'result_error') &&
    REFUSAL_SUBTYPE_RE.test(String(s.detail.subtype)))

/** A root `<synthetic>` gateway placeholder frame (deferred by the frame inspector), never a real model. */
const isRootSynthetic = (s: ViolationSignal): boolean =>
  s.kind === 'model_mismatch' &&
  s.detail.where === 'assistant' &&
  s.detail.model === SYNTHETIC_MODEL

/** The `signals` list of an untyped violation value (anything else -> no signals). */
function violationSignalsOf(violation: unknown): readonly ViolationSignal[] {
  if (typeof violation !== 'object' || violation === null || !('signals' in violation)) return []
  const { signals } = violation
  return Array.isArray(signals) ? signals : []
}

/**
 * True when every signal is a transient CLI/network failure worth ONE retry (non-refusal / non-max-turns
 * `is_error`, no result frame, spawn error, non-zero exit, or an unrecovered root `<synthetic>` frame, never
 * mixed with another mismatch) and `safetyStops === 0`.
 */
export function isTransientViolation(
  violation: unknown,
  { safetyStops = 0 }: { readonly safetyStops?: unknown } = {},
): boolean {
  const signals = violationSignalsOf(violation)
  if (signals.length === 0 || (finite(safetyStops) ?? 0) !== 0) return false
  if (signals.every(isRootSynthetic)) return true
  return signals.every(
    s =>
      TRANSIENT_KINDS.has(s.kind) ||
      (s.kind === 'is_error' && !NON_TRANSIENT_SUBTYPE_RE.test(String(s.detail.subtype))),
  )
}

/** Variant -> process exit code (total over STOP_KINDS; an unknown variant throws). */
export function exitCodeForOutcome(
  outcome: { readonly stopKind?: unknown } | null | undefined,
): number {
  const kind = outcome?.stopKind
  if (!isStopKind(kind)) throw new TypeError(`unknown dispatch stopKind: ${String(kind)}`)
  if (kind === 'clean') return OUTCOME_EXIT_CODES.clean
  if (kind === 'oom') return OUTCOME_EXIT_CODES.oom
  // cli_error (persistent transient failure / max-turns / signal) keeps the exit-42 escalation ladder.
  return OUTCOME_EXIT_CODES.handoff
}

/** Strict variant predicate: salvage ONLY a genuine safety stop authored entirely by the expected model. */
const salvageFor = (stopKind: StopKind, modelMismatch: number): boolean =>
  stopKind === 'safety_stop' && modelMismatch === 0

const STOP_CLASS = {
  model_downgrade: 'model-downgrade',
  transient_synthetic: 'model-downgrade',
  fallback_credit: 'fallback-credit',
} as const satisfies Partial<Record<StopKind, StopClass>>

interface StopPick {
  readonly stopKind: StopKind
  readonly stopClass: StopClass | null
}

function pickStopKind({
  oom,
  preRouted,
  signals,
  safetyStops,
  fallbackCredit,
}: {
  readonly oom: boolean
  readonly preRouted: boolean
  readonly signals: readonly ViolationSignal[]
  readonly safetyStops: number
  readonly fallbackCredit: unknown
}): StopPick {
  if (oom) return { stopKind: 'oom', stopClass: null }
  if (preRouted) return { stopKind: 'pre_routed', stopClass: null }
  if (signals.length === 0) return { stopKind: 'clean', stopClass: null }
  if (safetyStops > 0 || signals.some(s => s.kind === 'safety_stops'))
    return { stopKind: 'safety_stop', stopClass: 'safety-stop' }
  if (signals.some(isRefusal)) return { stopKind: 'safety_stop', stopClass: 'refusal' }
  const mismatches = signals.filter(s => s.kind === 'model_mismatch')
  if (mismatches.length > 0) {
    // A second `<synthetic>` blip after the in-worker transient retry is still a gateway blip, not a downgrade.
    const synthetic =
      fallbackCredit == null &&
      mismatches.length === signals.length &&
      mismatches.every(isRootSynthetic)
    const stopKind = synthetic ? 'transient_synthetic' : 'model_downgrade'
    return { stopKind, stopClass: STOP_CLASS[stopKind] }
  }
  if (fallbackCredit != null || signals.some(s => s.kind === 'fallback_credit'))
    return { stopKind: 'fallback_credit', stopClass: STOP_CLASS.fallback_credit }
  return { stopKind: 'cli_error', stopClass: null }
}

/**
 * Pure fold of dispatch facts into one frozen `DispatchOutcome`.
 * facts: `{ signals?, safetyStops?, fallbackCredit?, retried?, oom?, preRouted? }`. A non-finite
 * `safetyStops` on a violation fails closed to `safety_stop` (never salvageable when mixed with mismatches).
 */
export function classifyDispatchOutcome(facts: DispatchFacts = {}): Readonly<DispatchOutcome> {
  const signals: readonly ViolationSignal[] = Array.isArray(facts.signals) ? facts.signals : []
  for (const s of signals) {
    // Runtime guard for untyped (.mjs) callers: an unknown kind never folds silently.
    const kind = kindOf(s)
    if (!isSignalKind(kind))
      throw new TypeError(`unknown dispatch violation signal kind: ${String(kind)}`)
  }
  const rawStops = facts.safetyStops ?? 0
  const safetyStops = finite(rawStops) ?? Number.POSITIVE_INFINITY
  const fallbackCredit = facts.fallbackCredit ?? null
  const retried = facts.retried === true
  const modelMismatch = signals.filter(s => s.kind === 'model_mismatch').length
  const { stopKind, stopClass } = pickStopKind({
    oom: facts.oom === true,
    preRouted: facts.preRouted === true,
    signals,
    safetyStops,
    fallbackCredit,
  })
  const outcome: DispatchOutcome = {
    schemaVersion: HANDOFF_SCHEMA_VERSION,
    stopKind,
    exitCode: 0,
    salvageEligible: salvageFor(stopKind, modelMismatch),
    retryable: stopKind === 'transient_synthetic',
    safetyStops: Number.isFinite(safetyStops) ? safetyStops : -1,
    modelMismatch,
    fallbackCredit,
    retried,
    stopClass,
    reasons: Object.freeze(signals.map(renderSignal)),
  }
  outcome.exitCode = exitCodeForOutcome(outcome)
  return Object.freeze(outcome)
}

/** The v2 fields a `.kovo-handoff.json` record carries for `outcome`. */
export function handoffOutcomeFields(outcome: Readonly<DispatchOutcome>): HandoffOutcomeFields {
  return {
    schemaVersion: outcome.schemaVersion,
    stopKind: outcome.stopKind,
    salvageEligible: outcome.salvageEligible,
    retryable: outcome.retryable,
    modelMismatch: outcome.modelMismatch,
    reasons: [...outcome.reasons],
  }
}

const reject = (why: HandoffRejectReason, stopKind: StopKind | null = null): HandoffParse =>
  Object.freeze({
    ok: false,
    why,
    stopKind,
    salvageEligible: false,
    retryable: false,
  })

/**
 * Fail-closed read of a handoff record (JSON text or parsed value). -> frozen
 * `{ ok, why, stopKind, salvageEligible, retryable, safetyStops?, modelMismatch?, fallbackCredit?, record? }`.
 * Only a `schemaVersion === 2` record with a known `stopKind` and well-typed counters parses; the
 * eligibility flags are RE-DERIVED from the variant (a tampered `salvageEligible: true` never sticks).
 * A legacy v1 record (no schemaVersion) is `ok: false, why: 'handoff-legacy-v1'` — its free-text
 * `reason` is never inspected.
 */
export function parseHandoffRecord(raw: unknown): HandoffParse {
  if (raw == null) return reject('handoff-missing')
  let record: unknown = raw
  if (typeof raw === 'string') {
    try {
      record = JSON.parse(raw)
    } catch {
      return reject('handoff-unreadable')
    }
  }
  if (!isRecord(record)) return reject('handoff-unreadable')
  if (record.schemaVersion === undefined) return reject('handoff-legacy-v1')
  if (record.schemaVersion !== HANDOFF_SCHEMA_VERSION) return reject('handoff-unknown-schema')
  const { stopKind } = record
  if (!isStopKind(stopKind)) return reject('handoff-unknown-stop-kind')
  const safetyStops = finite(record.safetyStops)
  const modelMismatch = record.modelMismatch
  if (safetyStops === null || safetyStops < 0) return reject('handoff-invalid-safety-stops')
  if (typeof modelMismatch !== 'number' || !Number.isInteger(modelMismatch) || modelMismatch < 0)
    return reject('handoff-invalid-model-mismatch')
  const fallbackCredit = record.fallbackCredit ?? null
  // Cross-field consistency: a variant that contradicts its own counters is corrupt, not trusted.
  if (
    stopKind === 'transient_synthetic' &&
    (safetyStops > 0 || fallbackCredit != null || modelMismatch === 0)
  )
    return reject('handoff-inconsistent', stopKind)
  if (stopKind === 'clean' || stopKind === 'oom') return reject('handoff-not-a-handoff', stopKind)
  return Object.freeze({
    ok: true,
    why: 'handoff-ok',
    stopKind,
    salvageEligible: salvageFor(stopKind, modelMismatch),
    retryable: stopKind === 'transient_synthetic',
    safetyStops,
    modelMismatch,
    fallbackCredit,
    record,
  })
}

/** `classifySyntheticHandoff` verdicts: the exit-42 trigger vocabulary of every hop / retry policy. */
export type HandoffVerdict =
  | 'transient-synthetic'
  | 'genuine-safety-stop'
  | 'fallback-credit'
  | 'not-synthetic'
  | 'no-handoff'
  | 'invalid-handoff'

/**
 * Classify a `.kovo-handoff.json` record via the v2 `stopKind` union (`parseHandoffRecord`). `{ retry, verdict }`
 * where verdict is one of `transient-synthetic` (retry once), `genuine-safety-stop`, `fallback-credit`,
 * `not-synthetic` (any other variant), `no-handoff`, or `invalid-handoff` (legacy v1 / corrupt: never retried).
 */
export function classifySyntheticHandoff(record: unknown): {
  retry: boolean
  verdict: HandoffVerdict
} {
  const parsed = parseHandoffRecord(record)
  if (!parsed.ok)
    return {
      retry: false,
      verdict: parsed.why === 'handoff-missing' ? 'no-handoff' : 'invalid-handoff',
    }
  switch (parsed.stopKind) {
    case 'transient_synthetic':
      return { retry: true, verdict: 'transient-synthetic' }
    case 'safety_stop':
      return { retry: false, verdict: 'genuine-safety-stop' }
    case 'fallback_credit':
      return { retry: false, verdict: 'fallback-credit' }
    default:
      return { retry: false, verdict: 'not-synthetic' }
  }
}

/** Clock skew allowed between the dispatcher and a handoff record's `createdAt`. */
const HANDOFF_SKEW_MS = 5000

/**
 * Read a handoff record written at/after `notBefore` (epoch ms); null when absent, unparsable, or stale
 * (a leftover record from an earlier run must never trigger a retry).
 */
export function readFreshHandoff(
  path: string | null | undefined,
  {
    notBefore = 0,
    readFile = (p: string) => readFileSync(p, 'utf8'),
    mtimeMs = (p: string) => statSync(p).mtimeMs,
  }: {
    notBefore?: number
    readFile?: (p: string) => string
    mtimeMs?: (p: string) => number
  } = {},
): Record<string, unknown> | null {
  if (!path) return null
  let record: unknown
  try {
    record = JSON.parse(readFile(path))
  } catch {
    return null
  }
  if (!isRecord(record)) return null
  let at = Date.parse(String(record.createdAt ?? ''))
  if (!Number.isFinite(at)) {
    try {
      at = mtimeMs(path)
    } catch {
      return null
    }
  }
  return at + HANDOFF_SKEW_MS >= notBefore ? record : null
}
