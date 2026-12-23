/**
 * Secret-free structured failure evidence for `scripts/oracle-upper-bound.ts` (defensive QA verifier-ceiling runs).
 *
 * The runner tears down each case's run data dir, so failing rows used to carry only `{ rejectedBy, failedStage }`.
 * Before teardown we project two secret-free structures:
 *   - `detail`: a `<= 200` char `key=value` digest of the case's DESIGNATED verdict (its own `kovo_prove`
 *     `verify_result`, attributed 1-to-1 by `collectReceiptAttribution`; never a run-wide latest / most frequent
 *     event), else the unscored attribution reason;
 *   - `exchangeStatuses`: the last `16` broker exchanges of the run's `Store` as `{ persona, method, path, status }`.
 *   - `personaAuthFailed`: the run's `persona.auth_failed` events (a persona login failed and paused the run), also
 *     appended to `detail` so an auth-paused case never reads as a bare verifier rejection.
 *   - `dbOwnershipCounters`: the run's non-zero DB ownership-plane counters (`coding_prove.db_row_*`, …), read from the
 *     cumulative `engineCounters` snapshots of its counters-checkpoint / terminal events (names and counts only).
 * Header / body / preview columns are never selected; query strings are dropped; known persona secrets and
 * token-shaped values are redacted.
 */
import { COUNTERS_CHECKPOINT_EVENT } from '../../src/server/engine/coding-swarm/seam-counters-checkpoint.ts'
import { PERSONA_AUTH_FAILED_EVENT } from './infra-error-counters.mts'
import type { SynthExecutionResult } from './synth-llm/execution-harness.ts'

export const UPPER_BOUND_DETAIL_MAX_CHARS = 200
export const UPPER_BOUND_EXCHANGE_STATUS_CAP = 16
const PATH_MAX_CHARS = 160
const REDACTED = '[redacted]'

export interface UpperBoundExchangeStatus {
  readonly persona: string | null
  readonly method: string
  readonly path: string
  readonly status: number
}

export interface UpperBoundCaseDiagnostics {
  readonly detail: string | null
  readonly exchangeStatuses: readonly UpperBoundExchangeStatus[]
  /** `persona.auth_failed` events of the run (a failed persona login paused it). */
  readonly personaAuthFailed: number
}

/** Minimal read surface of the run `Store` (its SQLite client). */
export interface UpperBoundDiagnosticsStore {
  readonly client: {
    prepare(sql: string): { all(...params: unknown[]): unknown[] }
  }
}

/** Ordered allowlist of `verify_result` detail keys folded into the digest (never request/response material). */
const REJECT_DETAIL_KEYS = [
  'failedStage',
  'compositeFailedStage',
  'errorCode',
  'rejectedBy',
  'reason',
  'rejectClass',
  'oracleId',
  'offendingKey',
  'operationKey',
  'mode',
] as const
const CONFIRM_DETAIL_KEYS = ['oracleId', 'vulnClass', 'mode', 'roundsConfirmed'] as const

/** Redact known secrets and token-shaped values; collapse whitespace / control characters. */
export function scrubDiagnosticText(text: string, secrets: readonly string[]): string {
  let out = text
  for (const s of secrets) if (s && s.length >= 4) out = out.split(s).join(REDACTED)
  return (
    out
      .replace(/\b(bearer|basic)\s+\S+/gi, `$1 ${REDACTED}`)
      .replace(
        /\b(authorization|cookie|set-cookie|token|api[_-]?key|session|password|secret)\s*[:=]\s*[^\s&;,]+/gi,
        `$1=${REDACTED}`,
      )
      .replace(/\beyJ[\w-]+\.[\w-]+(?:\.[\w-]+)?/g, REDACTED)
      // Opaque 32+ char alnum runs mixing letters and digits (UUIDs, slug paths, snake_case reason codes survive).
      .replace(/(?=[A-Za-z0-9_+=]*\d)(?=[A-Za-z0-9_+=]*[A-Za-z])[A-Za-z0-9_+=]{32,}/g, REDACTED)
      .replace(/[\u0000-\u001f\u007f\s]+/g, ' ')
      .trim()
  )
}

function capChars(text: string, max: number): string {
  return text.length <= max ? text : `${text.slice(0, max - 1)}…`
}

/** `<= 200` char `key=value` digest of one `verify_result` event detail (allowlisted keys, scrubbed values). */
export function formatVerifyResultDetail(
  detail: Readonly<Record<string, unknown>>,
  secrets: readonly string[],
): string | null {
  const verified = detail.verified === true
  const parts: string[] = [verified ? 'confirmed' : 'rejected']
  const seen = new Set<string>()
  for (const key of verified ? CONFIRM_DETAIL_KEYS : REJECT_DETAIL_KEYS) {
    const raw = detail[key]
    if (typeof raw !== 'string' && typeof raw !== 'number') continue
    const value = scrubDiagnosticText(String(raw), secrets)
    if (!value || seen.has(value)) continue
    seen.add(value)
    parts.push(`${key}=${value}`)
  }
  return parts.length > 1 ? capChars(parts.join(' '), UPPER_BOUND_DETAIL_MAX_CHARS) : null
}

/** Path only (query / fragment dropped), scrubbed and capped. */
export function projectExchangePath(pathAndQuery: string, secrets: readonly string[]): string {
  const path = pathAndQuery.split(/[?#]/, 1)[0] || '/'
  return capChars(scrubDiagnosticText(path, secrets), PATH_MAX_CHARS)
}

/** The designated verdict's detail digest, or `unscored reason=<code>` when no verdict is attributable. */
export type UpperBoundDesignatedVerdict =
  | { readonly kind: 'attributed'; readonly detail: Readonly<Record<string, unknown>> }
  | { readonly kind: 'unscored'; readonly reason: string }

/**
 * Secret-free diagnostics for `runId`: the designated verdict digest + the run's exchange statuses (explicit column
 * lists: header / body columns are never read).
 */
export function collectUpperBoundDiagnostics(
  storage: UpperBoundDiagnosticsStore,
  runId: string,
  secrets: readonly string[],
  designated: UpperBoundDesignatedVerdict,
): UpperBoundCaseDiagnostics {
  const exchangeRows = storage.client
    .prepare(
      'SELECT persona_handle, method, path_and_query, status FROM broker_exchanges WHERE run_id = ? ' +
        'ORDER BY created_at DESC, rowid DESC LIMIT ?',
    )
    .all(runId, UPPER_BOUND_EXCHANGE_STATUS_CAP) as Array<Record<string, unknown>>
  const exchangeStatuses = exchangeRows.reverse().map(row => ({
    persona:
      typeof row.persona_handle === 'string' && row.persona_handle
        ? scrubDiagnosticText(row.persona_handle, secrets)
        : null,
    method: String(row.method ?? '-')
      .toUpperCase()
      .slice(0, 16),
    path: projectExchangePath(String(row.path_and_query ?? ''), secrets),
    status: Number(row.status) || 0,
  }))
  const verdict =
    designated.kind === 'attributed'
      ? formatVerifyResultDetail(designated.detail, secrets)
      : `unscored reason=${scrubDiagnosticText(designated.reason, secrets)}`
  const authRow = storage.client
    .prepare('SELECT COUNT(*) AS n FROM events WHERE run_id = ? AND kind = ?')
    .all(runId, PERSONA_AUTH_FAILED_EVENT)[0] as { n?: unknown } | undefined
  const personaAuthFailed = Number(authRow?.n ?? 0)
  const authTag = `${PERSONA_AUTH_FAILED_EVENT}=${personaAuthFailed}`
  const detail =
    personaAuthFailed === 0
      ? verdict
      : capChars(verdict === null ? authTag : `${authTag} ${verdict}`, UPPER_BOUND_DETAIL_MAX_CHARS)
  return { detail, exchangeStatuses, personaAuthFailed }
}

/**
 * Top-5 secret-free `failedStage|reasonCode` tuples of ALL the run's rejected verdicts (floor probes included): a
 * run-wide histogram for forensics only, never a case's headline rejection (that is the designated verdict's).
 */
export function topRejectedAttempts(topRejected: SynthExecutionResult['topRejected']) {
  return Object.entries(topRejected)
    .sort((a, b) => b[1] - a[1] || (a[0] < b[0] ? -1 : 1))
    .slice(0, 5)
    .map(([key, count]) => {
      const [failedStage = '-', reasonCode = '-'] = key.split('|')
      return { failedStage, reasonCode, count }
    })
}

/** Engine events whose detail carries the run's cumulative `engineCounters` snapshot. */
const ENGINE_COUNTER_EVENT_KINDS = [
  COUNTERS_CHECKPOINT_EVENT,
  'v9.option7.completed',
  'v9.option7.failed',
] as const

/**
 * The run's engine counters: per-name maximum over every cumulative `engineCounters` snapshot (checkpoints + terminal
 * event), so a run that failed before its terminal event still reports its last checkpoint. A malformed detail throws.
 */
export function readRunEngineCounters(
  storage: UpperBoundDiagnosticsStore,
  runId: string,
): ReadonlyMap<string, number> {
  const rows = storage.client
    .prepare(
      `SELECT detail FROM events WHERE run_id = ? AND kind IN (${ENGINE_COUNTER_EVENT_KINDS.map(() => '?').join(', ')})`,
    )
    .all(runId, ...ENGINE_COUNTER_EVENT_KINDS) as Array<{ detail?: unknown }>
  const out = new Map<string, number>()
  for (const row of rows) {
    const detail: unknown = JSON.parse(String(row.detail))
    const counters =
      detail !== null && typeof detail === 'object' && 'engineCounters' in detail
        ? detail.engineCounters
        : null
    if (counters === null || typeof counters !== 'object') continue
    for (const [name, v] of Object.entries(counters))
      if (typeof v === 'number' && Number.isFinite(v))
        out.set(name, Math.max(out.get(name) ?? 0, v))
  }
  return out
}

/** DB ownership-plane counter namespaces (DB read bracket, canaryless causal-write row diff, DB canary locate). */
const DB_OWNERSHIP_COUNTER_PREFIXES = [
  'coding_prove.db_row_',
  'coding_prove.causal_write.db_row_diff.',
  'coding_prove.db_canary_locate.',
  'coding_prove.db_create_span.',
] as const

/** Non-zero DB ownership-plane counters (`coding_prove.db_row_*`, …) for Gate B diagnostics, sorted by name. */
export function extractDbOwnershipCounters(
  counters: ReadonlyMap<string, number> | Readonly<Record<string, number>>,
): Readonly<Record<string, number>> {
  const entries = counters instanceof Map ? [...counters] : Object.entries(counters)
  return Object.fromEntries(
    entries
      .filter(
        ([name, n]) =>
          typeof n === 'number' &&
          n !== 0 &&
          DB_OWNERSHIP_COUNTER_PREFIXES.some(prefix => name.startsWith(prefix)),
      )
      .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)),
  )
}
