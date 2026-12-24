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
  JsonColumn,
  Lookup,
  OverlayCoverage,
  RunListing,
  RunSummary,
  RunWorker,
  TimelineEvent,
  TimelineFilter,
  WhyFilter,
} from './types.ts'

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

/** Match every overlay target against ALL exchanges, leads and rejected snapshots of the run. */
export function readOverlayCoverage(
  db: DatabaseSync,
  runId: string,
  targets: readonly ExpectedTarget[],
): OverlayCoverage {
  if (db.prepare('SELECT 1 FROM runs WHERE id = ?').get(runId) === undefined)
    return { kind: 'not_found', id: runId }
  const found = targets.map(target => ({
    target,
    hits: 0,
    statuses: new Set<number>(),
    personas: new Set<string | null>(),
    samples: new Map<string, string>(),
    leadIds: [] as string[],
    operations: [] as { opId: string; count: number }[],
  }))
  const exchanges = db
    .prepare(`SELECT id, method, origin, path_and_query, persona_handle, status FROM broker_exchanges
    WHERE run_id = ? ORDER BY created_at, id`)
    .iterate(runId) as Iterable<Row>
  for (const r of exchanges) {
    const exchange = {
      method: text(r.method),
      origin: text(r.origin),
      pathAndQuery: text(r.path_and_query),
    }
    for (const f of found) {
      if (!targetMatchesExchange(f.target, exchange)) continue
      const [status, persona] = [int(r.status), nullableText(r.persona_handle)]
      const variant = JSON.stringify([status, persona])
      f.hits++
      f.statuses.add(status)
      f.personas.add(persona)
      if (!f.samples.has(variant)) f.samples.set(variant, text(r.id))
    }
  }
  if (hasTable(db, 'verification_leads')) {
    const leads = db
      .prepare(
        'SELECT id, origin, operation_key FROM verification_leads WHERE run_id = ? ORDER BY created_at, id',
      )
      .all(runId) as Row[]
    for (const l of leads)
      for (const f of found) {
        const { origin } = f.target
        if (origin !== null && originOf(origin) !== originOf(text(l.origin))) continue
        if (operationOnTarget(f.target, text(l.operation_key))) f.leadIds.push(text(l.id))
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
        for (const f of found)
          if (operationOnTarget(f.target, opId)) f.operations.push({ opId, count })
    }
  }
  return {
    kind: 'coverage',
    targets: found.map(f => ({
      target: f.target,
      hits: f.hits,
      statuses: [...f.statuses].sort((a, b) => a - b),
      personas: [...f.personas],
      sampleExchangeIds: [...f.samples.values()],
      leadIds: f.leadIds,
      rejects: {
        count: f.operations.reduce((n, op) => n + op.count, 0),
        operations: f.operations,
      },
    })),
    unattributedRejects,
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
