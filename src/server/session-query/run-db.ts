/**
 * Read-only reader of a run's `kovo.sqlite` (runs / assignments / events / findings / broker_exchanges /
 * kernel_input_snapshots / verification_leads) plus the worker scratch sidecar files the joins cite.
 *
 * Zero migrations and zero writes: the DB is opened through {@link openReadOnlySqlite}. A table a legacy DB predates
 * reads as empty (counted from `sqlite_master`, never guessed); an absent sidecar file reads as `absent`, never throws.
 */
import { existsSync, readdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import type { DatabaseSync } from 'node:sqlite'
import { isCurrentGoalRevisionFinding } from '../../findings-view.ts'
import { originOf, routeTemplateCovers, targetMatchesExchange } from '../../shared/inspect-view.ts'
import { safeJsonParse } from '../core/ports/store-primitives.ts'
import { splitLeadOperationKey } from '../core/url/lead-operation-key.ts'
import { normalizeRouteTemplate } from '../core/url/route-template.ts'
import {
  readKernelInputSnapshot,
  type KernelInputSnapshotV1,
} from '../verify/replay/kernel-input-snapshot.ts'
import { sqliteKisExchangeResolvers } from '../verify/replay/kis-v3-store-codec.ts'
import { openReadOnlySqlite } from '../storage/sqlite-read-only.ts'
import type {
  ExchangeRecord,
  ExpectedTarget,
  FindingVerdict,
  JsonColumn,
  Lookup,
  OverlayCoverage,
  OverlayExpectations,
  RouteEvidence,
  RunListing,
  RunSummary,
  RunWorker,
  SessionTurn,
  TargetCoverage,
  TimelineEvent,
  TimelineFilter,
  WhyFilter,
  WorkerOverlayCoverage,
} from './types.ts'
import {
  confirmingFindings,
  readSourceMentions,
  vulnerabilityCoverage,
  workerStage,
} from './vuln-coverage.ts'

/** Host path of a data dir's run DB. */
export const runDbPath = (dataDir: string): string => join(dataDir, 'kovo.sqlite')

/** Run `fn` over the read-only run DB, closing it on every path. */
export function withRunDb<T>(dataDir: string, fn: (db: DatabaseSync) => T): T {
  const db = openReadOnlySqlite(runDbPath(dataDir))
  try {
    return fn(db)
  } finally {
    db.close()
  }
}

type Row = Record<string, unknown>
const text = (v: unknown): string =>
  typeof v === 'string' ? v : v === null || v === undefined ? '' : String(v)
const int = (v: unknown): number =>
  typeof v === 'number' ? v : typeof v === 'bigint' ? Number(v) : Number(v ?? 0)
const nullableText = (v: unknown): string | null => (typeof v === 'string' ? v : null)

export function jsonColumn(raw: unknown): JsonColumn {
  const s = text(raw)
  const parsed = safeJsonParse<unknown>(s, undefined)
  return parsed === undefined ? { kind: 'raw', text: s } : { kind: 'json', value: parsed }
}

const hasTable = (db: DatabaseSync, name: string): boolean =>
  db.prepare("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?").get(name) !==
  undefined

/** `{ <group>: count }` over one run-scoped table, `{}` when the table is absent. */
function countBy(
  db: DatabaseSync,
  table: string,
  column: string,
  runId: string,
): Record<string, number> {
  if (!hasTable(db, table)) return {}
  const rows = db
    .prepare(
      `SELECT ${column} AS k, COUNT(*) AS n FROM ${table} WHERE run_id = ? GROUP BY ${column} ORDER BY ${column}`,
    )
    .all(runId) as Row[]
  return Object.fromEntries(rows.map(r => [text(r.k), int(r.n)]))
}
const countOf = (db: DatabaseSync, table: string, runId: string): number =>
  hasTable(db, table)
    ? int((db.prepare(`SELECT COUNT(*) AS n FROM ${table} WHERE run_id = ?`).get(runId) as Row).n)
    : 0

/** Every run of the data dir, newest first (`created_at` desc, id desc as the tiebreak). */
export function readRuns(db: DatabaseSync): RunListing[] {
  if (!hasTable(db, 'runs')) return []
  const rows = db
    .prepare(
      'SELECT id, status, phase, goal, created_at FROM runs ORDER BY created_at DESC, id DESC',
    )
    .all() as Row[]
  return rows.map(r => ({
    runId: text(r.id),
    status: text(r.status),
    phase: text(r.phase),
    goal: text(r.goal),
    createdAt: int(r.created_at),
  }))
}

/** SQLite `LIMIT` operand: `-1` is SQLite's "no limit". */
const sqlLimit = (limit: number | null): number => limit ?? -1

export function readRunWorkers(db: DatabaseSync, runId: string): RunWorker[] {
  const rows = db
    .prepare(`SELECT id, session_id, title, phase, status, turns_used, requests_used, created_at
    FROM assignments WHERE run_id = ? ORDER BY created_at, id`)
    .all(runId) as Row[]
  return rows.map(r => ({
    workerId: text(r.id),
    sessionId: text(r.session_id),
    title: text(r.title),
    phase: text(r.phase),
    status: text(r.status),
    turnsUsed: int(r.turns_used),
    requestsUsed: int(r.requests_used),
    createdAt: int(r.created_at),
  }))
}

export function readRunSummary(db: DatabaseSync, runId: string): Lookup<RunSummary> {
  const run = db
    .prepare(`SELECT id, status, phase, goal, created_at, spent_usd, spent_tokens, spent_requests, turns_used
    FROM runs WHERE id = ?`)
    .get(runId) as Row | undefined
  if (run === undefined) return { kind: 'not_found', id: runId }
  return {
    kind: 'found',
    value: {
      runId,
      status: text(run.status),
      phase: text(run.phase),
      goal: text(run.goal),
      createdAt: int(run.created_at),
      spentUsd: int(run.spent_usd),
      spentTokens: int(run.spent_tokens),
      spentRequests: int(run.spent_requests),
      turnsUsed: int(run.turns_used),
      workers: readRunWorkers(db, runId),
      counts: {
        events: countOf(db, 'events', runId),
        exchanges: countOf(db, 'broker_exchanges', runId),
        findingsByStatus: countBy(db, 'findings', 'status', runId),
        kisByOutcome: countBy(db, 'kernel_input_snapshots', 'outcome', runId),
      },
    },
  }
}

/** The run's events in insertion order (detail verbatim), filtered in SQL by `filter`. */
export function readTimeline(
  db: DatabaseSync,
  runId: string,
  filter: TimelineFilter,
): TimelineEvent[] {
  const where = ['run_id = ?']
  const params: Array<string | number> = [runId]
  if (filter.kind !== null) {
    where.push('kind = ?')
    params.push(filter.kind)
  }
  if (filter.afterId !== null) {
    where.push('id > ?')
    params.push(filter.afterId)
  }
  const rows = db
    .prepare(
      `SELECT id, kind, message, detail, created_at FROM events WHERE ${where.join(' AND ')} ORDER BY id LIMIT ?`,
    )
    .all(...params, sqlLimit(filter.limit)) as Row[]
  return rows.map(r => ({
    id: int(r.id),
    kind: text(r.kind),
    message: text(r.message),
    detail: jsonColumn(r.detail),
    createdAt: int(r.created_at),
  }))
}

export function readExchange(
  db: DatabaseSync,
  runId: string,
  exchangeId: string,
): Lookup<ExchangeRecord> {
  const r = db
    .prepare('SELECT * FROM broker_exchanges WHERE run_id = ? AND id = ?')
    .get(runId, exchangeId) as Row | undefined
  if (r === undefined) return { kind: 'not_found', id: exchangeId }
  return {
    kind: 'found',
    value: {
      exchangeId,
      runId,
      workerId: text(r.assignment_id),
      origin: text(r.origin),
      finalOrigin: text(r.final_origin),
      method: text(r.method),
      pathAndQuery: text(r.path_and_query),
      persona: nullableText(r.persona_handle),
      status: int(r.status),
      mediaType: text(r.media_type),
      requestHeaders: jsonColumn(r.req_headers),
      responseHeaders: jsonColumn(r.resp_headers),
      bodyPreview: text(r.body_preview),
      bodyArtifactId: nullableText(r.body_artifact_id),
      bodySha256: text(r.body_sha256),
      durationMs: int(r.duration_ms),
      createdAt: int(r.created_at),
    },
  }
}

/**
 * Whether a recorded operation key (`METHOD path`, concrete or templated, optionally `#<protocol op>`) is on `target`'s
 * method + path. Either side may be the template: a lead stores `/notes/:id`, a snapshot often `/notes/n1`.
 */
function operationOnTarget(target: ExpectedTarget, operationKey: string): boolean {
  const { method, path } = splitLeadOperationKey(operationKey)
  if (method !== target.method) return false
  const shape = (p: string): string => normalizeRouteTemplate(p, { collapseConcreteIds: false })
  const [t, o] = [shape(target.pathAndQuery), shape(path)]
  return routeTemplateCovers(t, o) || routeTemplateCovers(o, t)
}

/** The graph worker a broker assignment belongs to: a swarm sub-worker sends as `<assignmentId>::w:<n>`. */
const ownerWorkerOf = (assignmentId: string): string => assignmentId.split('::w:', 1)[0]!

interface FindingCitations {
  readonly id: string
  readonly evidenceIds: readonly string[]
  readonly exchangeIds: readonly string[]
}

/** The run's current findings (not superseded, this goal revision) with their citations, as the run UI selects them. */
function readCurrentFindings(db: DatabaseSync, run: Row): FindingCitations[] {
  if (!hasTable(db, 'findings')) return []
  const revisionOf = (row: Row): number | null =>
    row.goal_revision === null || row.goal_revision === undefined ? null : int(row.goal_revision)
  const strings = (v: unknown): string[] =>
    Array.isArray(v) ? v.filter(x => typeof x === 'string') : []
  const rows = db.prepare('SELECT * FROM findings WHERE run_id = ?').all(text(run.id)) as Row[]
  return rows.flatMap(r => {
    const finding = safeJsonParse<Row | null>(text(r.finding), null)
    const superseded = r.superseded_by_finding_id ?? finding?.supersededByFindingId
    if (
      superseded ||
      !isCurrentGoalRevisionFinding({ goalRevision: revisionOf(r) }, revisionOf(run))
    )
      return []
    return [
      {
        id: text(r.id),
        evidenceIds: strings(finding?.evidenceIds),
        exchangeIds: strings(finding?.exchangeIds),
      },
    ]
  })
}

/** Finding id -> every worker that recorded its cited evidence or exchanges. */
function findingOwnersOf(
  db: DatabaseSync,
  runId: string,
  findings: readonly FindingCitations[],
  exchangeOwners: ReadonlyMap<string, string>,
): Map<string, ReadonlySet<string>> {
  const evidence = hasTable(db, 'evidence')
    ? (db.prepare('SELECT id, assignment_id FROM evidence WHERE run_id = ?').all(runId) as Row[])
    : []
  const evidenceOwners = new Map(
    evidence.map(e => [text(e.id), ownerWorkerOf(text(e.assignment_id))]),
  )
  return new Map(
    findings.map(f => {
      const owners = [
        ...f.evidenceIds.map(id => evidenceOwners.get(id)),
        ...f.exchangeIds.map(id => exchangeOwners.get(id)),
      ]
      return [f.id, new Set(owners.filter(o => o !== undefined))]
    }),
  )
}

/** Count each finding, by its overlay label, for every worker that contributed to it. */
function countWorkerFindings(
  findingOwners: ReadonlyMap<string, ReadonlySet<string>>,
  verdicts: ReadonlyMap<string, FindingVerdict>,
): Map<string, WorkerOverlayCoverage['findings']> {
  const out = new Map<string, WorkerOverlayCoverage['findings']>()
  for (const [findingId, owners] of findingOwners) {
    const verdict = verdicts.get(findingId)
    for (const owner of owners) {
      const n = out.get(owner) ?? NO_FINDINGS
      out.set(owner, {
        truePositive: n.truePositive + Number(verdict === 'true_positive'),
        falsePositive: n.falsePositive + Number(verdict === 'false_positive'),
        needsReview: n.needsReview + Number(verdict === 'needs_review'),
        unlabeled: n.unlabeled + Number(verdict === undefined),
      })
    }
  }
  return out
}
const NO_FINDINGS = { truePositive: 0, falsePositive: 0, needsReview: 0, unlabeled: 0 } as const

/** Accumulates the rows on any of `routes`; each row counts once however many of them it matches. */
const routeMatcher = (routes: readonly ExpectedTarget[]) => ({
  routes,
  hits: 0,
  workerHits: new Map<string, number>(),
  statuses: new Set<number>(),
  personas: new Set<string | null>(),
  samples: new Map<string, string>(),
  /** Matching exchanges that a current finding cites. */
  citedExchangeIds: new Set<string>(),
  leadIds: [] as string[],
  operations: [] as { opId: string; count: number }[],
})
type RouteMatcher = ReturnType<typeof routeMatcher>

const evidenceOf = (m: RouteMatcher): RouteEvidence => ({
  hits: m.hits,
  statuses: [...m.statuses].sort((a, b) => a - b),
  personas: [...m.personas],
  sampleExchangeIds: [...m.samples.values()],
  leadIds: m.leadIds,
  rejects: { count: m.operations.reduce((n, op) => n + op.count, 0), operations: m.operations },
})

/**
 * Match every overlay target and expected vulnerability against ALL exchanges, leads and rejected snapshots of the run,
 * in total and per worker. `turnsOf` reads one worker session, only when a vulnerability names source anchors.
 */
export function readOverlayCoverage(
  db: DatabaseSync,
  runId: string,
  expected: OverlayExpectations,
  turnsOf: (sessionId: string) => readonly SessionTurn[],
): OverlayCoverage {
  const run = db.prepare('SELECT * FROM runs WHERE id = ?').get(runId) as Row | undefined
  if (run === undefined) return { kind: 'not_found', id: runId }
  const { verdicts } = expected
  const findings = readCurrentFindings(db, run)
  const cited = new Set(findings.flatMap(f => f.exchangeIds))
  const exchangeOwners = new Map<string, string>()
  const targets = expected.targets.map(target => ({ target, m: routeMatcher([target]) }))
  // One matcher per vulnerability, never per distinct route: two vulnerabilities on one route both count its rows.
  const vulns = expected.vulnerabilities.map(vulnerability => ({
    vulnerability,
    m: routeMatcher(vulnerability.routes),
    routes: vulnerability.routes.map(target => ({ target, m: routeMatcher([target]) })),
  }))
  const matchers = [...targets, ...vulns, ...vulns.flatMap(v => v.routes)].map(x => x.m)
  const exchanges = db
    .prepare(`SELECT id, assignment_id, method, origin, path_and_query, persona_handle, status
    FROM broker_exchanges WHERE run_id = ? ORDER BY created_at, id`)
    .iterate(runId) as Iterable<Row>
  for (const r of exchanges) {
    const id = text(r.id)
    const exchange = {
      method: text(r.method),
      origin: text(r.origin),
      pathAndQuery: text(r.path_and_query),
    }
    const owner = ownerWorkerOf(text(r.assignment_id))
    if (cited.has(id)) exchangeOwners.set(id, owner)
    for (const m of matchers) {
      if (!m.routes.some(t => targetMatchesExchange(t, exchange))) continue
      const [status, persona] = [int(r.status), nullableText(r.persona_handle)]
      const variant = JSON.stringify([status, persona])
      m.hits++
      m.workerHits.set(owner, (m.workerHits.get(owner) ?? 0) + 1)
      m.statuses.add(status)
      m.personas.add(persona)
      if (!m.samples.has(variant)) m.samples.set(variant, id)
      if (cited.has(id)) m.citedExchangeIds.add(id)
    }
  }
  if (hasTable(db, 'verification_leads')) {
    const leads = db
      .prepare(
        'SELECT id, origin, operation_key FROM verification_leads WHERE run_id = ? ORDER BY created_at, id',
      )
      .all(runId) as Row[]
    for (const l of leads) {
      const onRoute = (t: ExpectedTarget): boolean =>
        (t.origin === null || originOf(t.origin) === originOf(text(l.origin))) &&
        operationOnTarget(t, text(l.operation_key))
      for (const m of matchers) if (m.routes.some(onRoute)) m.leadIds.push(text(l.id))
    }
  }
  let unattributedRejects = 0
  if (hasTable(db, 'kernel_input_snapshots')) {
    const rejected = db
      .prepare(`SELECT op_id, COUNT(*) AS n FROM kernel_input_snapshots
      WHERE run_id = ? AND outcome = 'rejected' GROUP BY op_id ORDER BY n DESC, op_id`)
      .all(runId) as Row[]
    for (const r of rejected) {
      const [opId, count] = [text(r.op_id), int(r.n)]
      if (splitLeadOperationKey(opId).method === '') unattributedRejects += count
      else
        for (const m of matchers)
          if (m.routes.some(t => operationOnTarget(t, opId))) m.operations.push({ opId, count })
    }
  }
  const findingOwners = findingOwnersOf(db, runId, findings, exchangeOwners)
  const workerFindings = countWorkerFindings(findingOwners, verdicts)
  const workers = readRunWorkers(db, runId).map(w => ({
    workerId: ownerWorkerOf(w.workerId),
    sessionId: w.sessionId,
  }))
  const targetCoverage = (t: (typeof targets)[number]): TargetCoverage => ({
    target: t.target,
    ...evidenceOf(t.m),
  })
  const sourceReads = readSourceMentions(expected.vulnerabilities, workers, turnsOf)
  const confirmations = confirmingFindings(
    vulns.map(v => ({
      matchedFindingIds: v.vulnerability.matchedFindingIds,
      citedExchangeIds: v.m.citedExchangeIds,
    })),
    findings,
    verdicts,
  )
  const vulnerabilities = vulns.map((v, i) =>
    vulnerabilityCoverage({
      vulnerability: v.vulnerability,
      evidence: evidenceOf(v.m),
      routes: v.routes.map(targetCoverage),
      ...confirmations[i]!,
      sourceReads: sourceReads[i]!,
    }),
  )
  const workerIds = new Set([
    ...workers.map(w => w.workerId),
    ...targets.flatMap(t => [...t.m.workerHits.keys()]),
    ...vulns.flatMap(v => [...v.m.workerHits.keys()]),
    ...workerFindings.keys(),
  ])
  const workerCoverage = (id: string): WorkerOverlayCoverage => ({
    reachedTargets: targets.flatMap(({ target, m }, targetIndex) => {
      const hits = m.workerHits.get(id)
      return hits === undefined ? [] : [{ targetIndex, target, hits }]
    }),
    vulnerabilities: vulnerabilities.flatMap((v, vulnerabilityIndex) => {
      const hits = vulns[vulnerabilityIndex]!.m.workerHits.get(id) ?? 0
      const stage = workerStage(id, v, hits, findingOwners)
      return stage === null ? [] : [{ vulnerabilityIndex, id: v.vulnerability.id, stage, hits }]
    }),
    findings: workerFindings.get(id) ?? NO_FINDINGS,
  })
  return {
    kind: 'coverage',
    targets: targets.map(targetCoverage),
    vulnerabilities,
    unattributedRejects,
    workers: Object.fromEntries([...workerIds].map(id => [id, workerCoverage(id)])),
  }
}

/**
 * The run's kernel-input snapshots in attempt order, decoded exactly as `scripts/kovo-why.ts` does
 * (`readKernelInputSnapshot` over the run's `kis_exchanges` resolver); rows it refuses are counted as `invalid`.
 * `filter` selects rows in SQL (`oracle` exact, `op_id` substring, first `limit`) before any row is decoded;
 * `matchedRows` counts every row the oracle / op constraints match, before `limit`.
 */
export function readKisSnapshots(
  db: DatabaseSync,
  runId: string,
  filter: WhyFilter,
): { snapshots: KernelInputSnapshotV1[]; invalid: number; matchedRows: number } {
  if (!hasTable(db, 'kernel_input_snapshots')) return { snapshots: [], invalid: 0, matchedRows: 0 }
  const where = ['run_id = ?']
  const params: string[] = [runId]
  if (filter.oracle !== null) {
    where.push('oracle = ?')
    params.push(filter.oracle)
  }
  if (filter.opSubstring !== null) {
    where.push('instr(op_id, ?) > 0')
    params.push(filter.opSubstring)
  }
  const clause = where.join(' AND ')
  const matchedRows = int(
    (
      db
        .prepare(`SELECT COUNT(*) AS n FROM kernel_input_snapshots WHERE ${clause}`)
        .get(...params) as Row
    ).n,
  )
  const rows = db
    .prepare(
      `SELECT snapshot_json AS j FROM kernel_input_snapshots WHERE ${clause} ORDER BY attempt_index LIMIT ?`,
    )
    .all(...params, sqlLimit(filter.limit)) as Row[]
  const exchanges = sqliteKisExchangeResolvers(db)(runId)
  const snapshots: KernelInputSnapshotV1[] = []
  let invalid = 0
  for (const r of rows) {
    const read = readKernelInputSnapshot(text(r.j), exchanges)
    if (read.ok) snapshots.push(read.snapshot)
    else invalid++
  }
  return { snapshots, invalid, matchedRows }
}

// ------------------------------------------------------------------------------------------------
// Scratch sidecar files
// ------------------------------------------------------------------------------------------------

/** A sidecar file: absent, unparseable JSON, or its parsed value. */
export type SidecarRead =
  | { readonly kind: 'absent' }
  | { readonly kind: 'malformed' }
  | { readonly kind: 'parsed'; readonly value: unknown }

export function readSidecar(path: string): SidecarRead {
  if (!existsSync(path)) return { kind: 'absent' }
  const value = safeJsonParse<unknown>(readFileSync(path, 'utf8'), undefined)
  return value === undefined ? { kind: 'malformed' } : { kind: 'parsed', value }
}

/** File names of one scratch subdirectory (sorted), `[]` when it does not exist. */
export function listScratchDir(dir: string): string[] {
  return existsSync(dir) ? readdirSync(dir).sort() : []
}

/** Non-empty line count of a JSONL file (one browser-visit frame per line). */
export function jsonlFrameCount(path: string): number {
  return readFileSync(path, 'utf8')
    .split('\n')
    .filter(line => line.trim() !== '').length
}
