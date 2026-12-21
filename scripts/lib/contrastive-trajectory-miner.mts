/**
 * KOVO-NEXT-P7A `$0` contrastive trajectory miner (pure library; CLI: `scripts/mine-contrastive-trajectories.mts`).
 *
 * Opens one or more retained `kovo.sqlite` databases READ-ONLY (`node:sqlite`, zero network) and groups every
 * host-settled verification attempt by the canonical key `(appSlug, method, normalizedRoute, oracle)` across runs.
 * Every run's sibling `attempt_group` forks share that run's database, so they fold into the same key.
 *
 * Sources (host-written rows only, never model claims):
 *   - `events` `v9.option7.verify_result`: the final seam verdict per attempt (`outcome`, `oracleId`, `failedStage`,
 *     `reason`, fact-log-sealed `targetMethod` / `targetPath`, `findingId`);
 *   - `kernel_input_snapshots`: the run's KIS verdict rows (`oracle`, `op_id`, `outcome`, `reason_code`; the capsule
 *     JSON is never parsed here). They are read only for a run that recorded zero `verify_result` events (runs from
 *     before that event), so one attempt is never counted twice;
 *   - `findings`: the host-recorded severity of each CONFIRMED verdict's `findingId`; an oracle's flip-impact severity
 *     is the highest severity the corpus itself confirmed for it (`unknown` when it never confirmed);
 *   - `broker_exchanges`: `2xx` responses on one `(method, normalizedRoute)` seen under >= 2 distinct personas
 *     (cross-principal traffic), the precondition of a near-miss cluster.
 *
 * Outputs: Contrastive Pairs (failed attempts beside a CONFIRMED attempt on the same key, with the failure-class
 * delta) and Near-Miss Clusters (most frequent rejection buckets on unconfirmed operations with cross-principal `2xx`
 * traffic), ranked by severity then count. Secret-free contract: only sanitized codes, counts and id-normalized,
 * query-stripped routes are emitted, and the rendered JSON / Markdown passes through the host `redact()` last.
 *
 * Fail closed: a missing, empty (no verdict rows) or corrupt database yields a typed `MineDiagnostic` and NO report.
 */
import { existsSync, statSync } from 'node:fs'
import { basename, dirname, join, resolve } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { redact } from '../../src/server/redact.ts'

const SQLITE_NAME = 'kovo.sqlite'
const DATA_DIR_NAMES: ReadonlySet<string> = new Set(['data', 'kovo-data'])
const RUN_STAMP_SUFFIX_RE = /-\d{8}T\d{6}Z$/
const SAFE_CODE_RE = /[^A-Za-z0-9_.:-]/g
const CREDENTIAL_RUN_RE = /[A-Za-z0-9+/=~-]*\d[A-Za-z0-9+/=~-]*/g
const HTTP_METHOD_RE = /^[A-Z]+$/
/** A path segment that carries an identifier (or a credential): all digits, or any digit-bearing segment of >= 8 chars. */
const ID_SEGMENT_RE = /^(?:\d+|(?=.*\d).{8,})$/

/** Host failure classes surfaced as `failedStage` / `reason` codes; every other rejection is `kernel_reject`. */
const FAILURE_CLASSES = [
  'setup_gap',
  'sandbox_api_misuse',
  'script_error',
  'kernel_reject',
] as const
export type FailureClass = (typeof FAILURE_CLASSES)[number]
const HOST_FAILURE_CODES: ReadonlySet<string> = new Set(FAILURE_CLASSES.slice(0, 3))

const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info', 'unknown'] as const
export type Severity = (typeof SEVERITIES)[number]
const severityRank = (s: Severity): number => SEVERITIES.length - SEVERITIES.indexOf(s)

export type MineDiagnostic =
  | { readonly kind: 'missing'; readonly source: string }
  | { readonly kind: 'empty'; readonly source: string }
  | { readonly kind: 'corrupt'; readonly source: string; readonly code: string }

export class MineFailedError extends Error {
  readonly diagnostics: readonly MineDiagnostic[]
  constructor(diagnostics: readonly MineDiagnostic[]) {
    super(
      `contrastive miner: ${diagnostics.map(d => `${d.kind} ${d.source}${d.kind === 'corrupt' ? ` (${d.code})` : ''}`).join('; ')}`,
    )
    this.name = 'MineFailedError'
    this.diagnostics = diagnostics
  }
}

type Outcome =
  | { readonly kind: 'confirmed' }
  | { readonly kind: 'rejected'; readonly failureClass: FailureClass; readonly code: string }

interface Attempt {
  readonly appSlug: string
  readonly runId: string
  readonly method: string
  readonly route: string
  readonly oracle: string
  readonly outcome: Outcome
  readonly severity: Severity
}

export interface OpKey {
  readonly appSlug: string
  readonly method: string
  readonly route: string
  readonly oracle: string
}

export interface FailureBucket {
  readonly failureClass: FailureClass
  readonly code: string
  readonly count: number
  readonly runs: number
}

export interface ContrastivePair {
  readonly key: OpKey
  readonly severity: Severity
  readonly confirmed: number
  readonly confirmedRuns: number
  readonly failed: number
  /** Failure classes present on the failing side and absent on the confirming side (the class delta). */
  readonly delta: readonly FailureClass[]
  readonly failures: readonly FailureBucket[]
}

export interface NearMissCluster {
  readonly key: OpKey
  readonly severity: Severity
  readonly crossPrincipalPersonas: number
  readonly crossPrincipal2xx: number
  readonly rejected: number
  readonly buckets: readonly FailureBucket[]
}

export interface MinedSource {
  readonly source: string
  readonly appSlug: string
  readonly runs: number
  readonly attempts: number
  readonly verdictSource: 'verify_result' | 'kernel_input_snapshots' | 'mixed'
}

export interface ContrastiveReport {
  readonly schema: 'kovo.contrastive-trajectories/v1'
  readonly sources: readonly MinedSource[]
  readonly attempts: number
  readonly contrastivePairs: readonly ContrastivePair[]
  readonly nearMissClusters: readonly NearMissCluster[]
}

/**
 * Host `redact()` (header / bearer / JWT shapes), then mask every credential-shaped run (>= 16 chars of the base64 /
 * hex alphabet holding a digit: host snake_case codes split on `_` into short pieces), then the safe code charset.
 */
const scrub = (v: string): string =>
  redact(v)
    .replace(CREDENTIAL_RUN_RE, m => (m.length >= 16 ? 'redacted' : m))
    .replace(SAFE_CODE_RE, '_')
const sanitizeCode = (v: unknown): string =>
  typeof v === 'string' && v.length > 0 ? scrub(v).slice(0, 96) : 'none'

const sanitizeSegment = (s: string): string => (s ? scrub(s) : s)

/** Query/fragment-stripped route with identifier-bearing segments folded to `{id}`. */
function normalizeRoute(path: string): string {
  const bare = path.split(/[?#]/, 1)[0] ?? ''
  const segs = bare.split('/').map(s => (ID_SEGMENT_RE.test(s) ? '{id}' : sanitizeSegment(s)))
  const joined = segs.join('/')
  return joined.startsWith('/') ? joined : `/${joined}`
}

const severityOf = (v: unknown): Severity => {
  const s = typeof v === 'string' ? v.toLowerCase() : ''
  return (SEVERITIES as readonly string[]).includes(s) ? (s as Severity) : 'unknown'
}

const failureOf = (...codes: unknown[]): Outcome => {
  const safe = codes.map(sanitizeCode).filter(c => c !== 'none')
  const host = safe.find(c => HOST_FAILURE_CODES.has(c)) as FailureClass | undefined
  return {
    kind: 'rejected',
    failureClass: host ?? 'kernel_reject',
    code: safe[safe.length - 1] ?? 'kernel_rejected',
  }
}

/** `<dir>/kovo.sqlite`, `<dir>/{data,kovo-data}/kovo.sqlite`, or the file itself; `null` = missing. */
function resolveDbPath(input: string): string | null {
  const p = resolve(input)
  if (!existsSync(p)) return null
  if (statSync(p).isFile()) return p
  for (const c of [join(p, SQLITE_NAME), ...[...DATA_DIR_NAMES].map(d => join(p, d, SQLITE_NAME))])
    if (existsSync(c) && statSync(c).isFile()) return c
  return null
}

/** Run label of a database: its run directory name (a `data` dir names its parent) minus the run stamp. */
function appSlugOf(dbPath: string): string {
  let dir = dirname(dbPath)
  if (DATA_DIR_NAMES.has(basename(dir))) dir = dirname(dir)
  return sanitizeCode(basename(dir).replace(RUN_STAMP_SUFFIX_RE, ''))
}

interface CrossPrincipalTraffic {
  readonly personas: ReadonlySet<string>
  readonly count: number
}

interface DbRead {
  readonly attempts: readonly Attempt[]
  readonly verdictSource: MinedSource['verdictSource']
  readonly runs: number
  /** `appSlug|method|route` -> the distinct persona handles with a `2xx` + total `2xx` count. */
  readonly crossPrincipal: ReadonlyMap<string, CrossPrincipalTraffic>
}

const parseDetail = (raw: unknown): Record<string, unknown> => {
  if (typeof raw !== 'string') return {}
  const v: unknown = JSON.parse(raw)
  return v !== null && typeof v === 'object' && !Array.isArray(v)
    ? (v as Record<string, unknown>)
    : {}
}

function splitOpId(opId: unknown): { method: string; route: string } {
  const s = typeof opId === 'string' ? opId.trim() : ''
  const sp = s.indexOf(' ')
  const head = sp > 0 ? s.slice(0, sp) : ''
  if (HTTP_METHOD_RE.test(head))
    return { method: head, route: normalizeRoute(s.slice(sp + 1).trim()) }
  return { method: '*', route: s ? normalizeRoute(s) : '/unattributed' }
}

function readDb(db: DatabaseSync, appSlug: string): DbRead {
  const tables = new Set(
    (
      db.prepare(`SELECT name FROM sqlite_master WHERE type = 'table'`).all() as { name: string }[]
    ).map(r => r.name),
  )
  const findingSeverity = new Map<string, Severity>()
  if (tables.has('findings'))
    for (const r of db.prepare('SELECT id, severity FROM findings').all() as {
      id: string
      severity: unknown
    }[])
      findingSeverity.set(r.id, severityOf(r.severity))

  const attempts: Attempt[] = []
  const eventRuns = new Set<string>()
  if (tables.has('events')) {
    const rows = db
      .prepare(
        `SELECT run_id AS runId, detail FROM events WHERE kind = 'v9.option7.verify_result' ORDER BY id`,
      )
      .all() as { runId: string | null; detail: unknown }[]
    for (const r of rows) {
      const d = parseDetail(r.detail)
      const runId = sanitizeCode(r.runId)
      eventRuns.add(runId)
      const attributed = typeof d.targetPath === 'string'
      const confirmed = d.outcome === 'confirmed' || d.verified === true
      attempts.push({
        appSlug,
        runId,
        method: attributed ? sanitizeCode(d.targetMethod).toUpperCase() : '*',
        route: attributed
          ? normalizeRoute(d.targetPath as string)
          : `/unattributed:${sanitizeCode(d.targetRouteGap)}`,
        oracle: sanitizeCode(d.oracleId),
        outcome: confirmed
          ? { kind: 'confirmed' }
          : failureOf(d.failedStage, d.reason ?? d.rejectedBy),
        severity:
          confirmed && typeof d.findingId === 'string'
            ? (findingSeverity.get(d.findingId) ?? 'unknown')
            : 'unknown',
      })
    }
  }
  const kisRuns = new Set<string>()
  if (tables.has('kernel_input_snapshots')) {
    const rows = db
      .prepare(
        `SELECT run_id AS runId, oracle, op_id AS opId, outcome, reason_code AS reasonCode
           FROM kernel_input_snapshots ORDER BY run_id, attempt_index`,
      )
      .all() as {
      runId: string
      oracle: unknown
      opId: unknown
      outcome: unknown
      reasonCode: unknown
    }[]
    for (const r of rows) {
      const runId = sanitizeCode(r.runId)
      if (eventRuns.has(runId)) continue
      kisRuns.add(runId)
      const { method, route } = splitOpId(r.opId)
      attempts.push({
        appSlug,
        runId,
        method,
        route,
        oracle: sanitizeCode(r.oracle),
        outcome: r.outcome === 'confirmed' ? { kind: 'confirmed' } : failureOf(r.reasonCode),
        severity: 'unknown',
      })
    }
  }

  const crossPrincipal = new Map<string, { personas: Set<string>; count: number }>()
  if (tables.has('broker_exchanges')) {
    const rows = db
      .prepare(
        `SELECT method, path_and_query AS path, persona_handle AS persona FROM broker_exchanges
          WHERE status BETWEEN 200 AND 299 AND persona_handle IS NOT NULL`,
      )
      .all() as { method: string; path: string; persona: string }[]
    for (const r of rows) {
      const k = `${appSlug}|${sanitizeCode(r.method).toUpperCase()}|${normalizeRoute(r.path)}`
      const traffic = crossPrincipal.get(k) ?? { personas: new Set<string>(), count: 0 }
      traffic.personas.add(r.persona)
      traffic.count++
      crossPrincipal.set(k, traffic)
    }
  }
  const verdictSource =
    eventRuns.size > 0 && kisRuns.size > 0
      ? 'mixed'
      : eventRuns.size > 0
        ? 'verify_result'
        : 'kernel_input_snapshots'
  return { attempts, verdictSource, runs: eventRuns.size + kisRuns.size, crossPrincipal }
}

const keyOf = (a: OpKey): string => `${a.appSlug}|${a.method}|${a.route}|${a.oracle}`

function bucketsOf(rejected: readonly Attempt[]): FailureBucket[] {
  const m = new Map<
    string,
    { failureClass: FailureClass; code: string; count: number; runs: Set<string> }
  >()
  for (const a of rejected) {
    if (a.outcome.kind !== 'rejected') continue
    const k = `${a.outcome.failureClass}|${a.outcome.code}`
    const b = m.get(k) ?? {
      failureClass: a.outcome.failureClass,
      code: a.outcome.code,
      count: 0,
      runs: new Set(),
    }
    b.count += 1
    b.runs.add(a.runId)
    m.set(k, b)
  }
  return [...m.values()]
    .map(b => ({ failureClass: b.failureClass, code: b.code, count: b.count, runs: b.runs.size }))
    .sort((x, y) => y.count - x.count || x.code.localeCompare(y.code))
}

const bySeverityThen =
  (count: (x: { severity: Severity }) => number) =>
  (x: { severity: Severity; key: OpKey }, y: { severity: Severity; key: OpKey }): number =>
    severityRank(y.severity) - severityRank(x.severity) ||
    count(y) - count(x) ||
    keyOf(x.key).localeCompare(keyOf(y.key))

/** Pure ranking over already-read attempts. */
function mineAttempts(
  attempts: readonly Attempt[],
  crossPrincipal: ReadonlyMap<string, CrossPrincipalTraffic>,
): Pick<ContrastiveReport, 'contrastivePairs' | 'nearMissClusters'> {
  const oracleSeverity = new Map<string, Severity>()
  for (const a of attempts) {
    const prev = oracleSeverity.get(a.oracle) ?? 'unknown'
    if (severityRank(a.severity) > severityRank(prev)) oracleSeverity.set(a.oracle, a.severity)
  }
  const groups = new Map<string, Attempt[]>()
  for (const a of attempts) groups.set(keyOf(a), [...(groups.get(keyOf(a)) ?? []), a])

  const pairs: ContrastivePair[] = []
  const nearMiss: NearMissCluster[] = []
  for (const group of groups.values()) {
    const first = group[0]!
    const key: OpKey = {
      appSlug: first.appSlug,
      method: first.method,
      route: first.route,
      oracle: first.oracle,
    }
    const severity = oracleSeverity.get(first.oracle) ?? 'unknown'
    const ok = group.filter(a => a.outcome.kind === 'confirmed')
    const bad = group.filter(a => a.outcome.kind === 'rejected')
    if (bad.length === 0) continue
    const failures = bucketsOf(bad)
    if (ok.length > 0) {
      pairs.push({
        key,
        severity,
        confirmed: ok.length,
        confirmedRuns: new Set(ok.map(a => a.runId)).size,
        failed: bad.length,
        delta: FAILURE_CLASSES.filter(c => failures.some(f => f.failureClass === c)),
        failures,
      })
      continue
    }
    const traffic = crossPrincipal.get(`${key.appSlug}|${key.method}|${key.route}`)
    if (!traffic || traffic.personas.size < 2) continue
    nearMiss.push({
      key,
      severity,
      crossPrincipalPersonas: traffic.personas.size,
      crossPrincipal2xx: traffic.count,
      rejected: bad.length,
      buckets: failures,
    })
  }
  pairs.sort(bySeverityThen(x => (x as ContrastivePair).failed))
  nearMiss.sort(bySeverityThen(x => (x as NearMissCluster).rejected))
  return { contrastivePairs: pairs, nearMissClusters: nearMiss }
}

/** Read every input READ-ONLY and mine it; any missing / empty / corrupt input throws `MineFailedError` (no report). */
export function mineContrastiveTrajectories(inputs: readonly string[]): ContrastiveReport {
  const diagnostics: MineDiagnostic[] = []
  const sources: MinedSource[] = []
  const attempts: Attempt[] = []
  const crossPrincipal = new Map<string, CrossPrincipalTraffic>()
  for (const input of inputs) {
    const source = basename(resolve(input))
    const dbPath = resolveDbPath(input)
    if (dbPath === null) {
      diagnostics.push({ kind: 'missing', source })
      continue
    }
    const appSlug = appSlugOf(dbPath)
    let read: DbRead
    try {
      const db = new DatabaseSync(dbPath, { readOnly: true })
      try {
        read = readDb(db, appSlug)
      } finally {
        db.close()
      }
    } catch (err) {
      const code = sanitizeCode((err as { code?: unknown }).code ?? (err as Error).name)
      diagnostics.push({ kind: 'corrupt', source, code })
      continue
    }
    if (read.attempts.length === 0) {
      diagnostics.push({ kind: 'empty', source })
      continue
    }
    attempts.push(...read.attempts)
    // The same route across DBs is the persona-set UNION (alice in one DB + bob in another = 2 personas).
    for (const [k, v] of read.crossPrincipal) {
      const prev = crossPrincipal.get(k)
      crossPrincipal.set(k, {
        personas: new Set([...(prev?.personas ?? []), ...v.personas]),
        count: (prev?.count ?? 0) + v.count,
      })
    }
    sources.push({
      source: sanitizeCode(source),
      appSlug,
      runs: read.runs,
      attempts: read.attempts.length,
      verdictSource: read.verdictSource,
    })
  }
  if (inputs.length === 0) diagnostics.push({ kind: 'missing', source: 'none' })
  if (diagnostics.length > 0) throw new MineFailedError(diagnostics)
  return {
    schema: 'kovo.contrastive-trajectories/v1',
    sources,
    attempts: attempts.length,
    ...mineAttempts(attempts, crossPrincipal),
  }
}

const opLabel = (k: OpKey): string => `${k.appSlug} ${k.method} ${k.route} [${k.oracle}]`
const bucketLabel = (b: FailureBucket): string =>
  `${b.failureClass}/${b.code} x${b.count} (${b.runs} run(s))`

/** Redacted JSON rendering (the last step before any byte leaves the process). */
export const renderReportJson = (r: ContrastiveReport): string =>
  redact(`${JSON.stringify(r, null, 2)}\n`)

/** Redacted concise Markdown rendering. */
export function renderReportMarkdown(r: ContrastiveReport): string {
  const out = [
    '# Contrastive trajectory mining',
    '',
    `${r.sources.length} database(s), ${r.attempts} verdict attempt(s): ` +
      `${r.contrastivePairs.length} contrastive pair(s), ${r.nearMissClusters.length} near-miss cluster(s).`,
    '',
    '## Contrastive pairs (failed beside CONFIRMED on the same op + oracle)',
    '',
  ]
  if (r.contrastivePairs.length === 0) out.push('_none_')
  for (const p of r.contrastivePairs)
    out.push(
      `- **${p.severity}** ${opLabel(p.key)}: ${p.confirmed} confirmed (${p.confirmedRuns} run(s)) vs ${p.failed} failed; ` +
        `delta: ${p.delta.join(', ')}; ${p.failures.map(bucketLabel).join('; ')}`,
    )
  out.push('', '## Near-miss clusters (unconfirmed ops with cross-principal 2xx)', '')
  if (r.nearMissClusters.length === 0) out.push('_none_')
  for (const c of r.nearMissClusters)
    out.push(
      `- **${c.severity}** ${opLabel(c.key)}: ${c.rejected} rejected; ${c.crossPrincipal2xx} 2xx across ` +
        `${c.crossPrincipalPersonas} personas; ${c.buckets.map(bucketLabel).join('; ')}`,
    )
  return redact(`${out.join('\n')}\n`)
}
