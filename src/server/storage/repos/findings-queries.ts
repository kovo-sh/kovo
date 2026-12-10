/**
 * Findings repository, layer 1 of the class chain behind `FindingsRepository` (`./findings.ts`):
 * session + tenant guard, assignment evidence/artifacts, broker exchange reads (FTS5 search), and
 * protected-exchange discovery for retention pruning.
 */
import { randomUUID } from 'node:crypto'
import type { DatabaseSync } from 'node:sqlite'
import { and, desc, eq, inArray, sql } from 'drizzle-orm'
import type { EndpointSource } from '../../../domain.ts'
import { normalizeEndpointTemplate } from '../../core/dedup/finding-fingerprint.ts'
import { isSqliteBusyError, StageError } from '../../core/result/stage-result.ts'
import { redact, type NamedSecret } from '../../redact.ts'
import { tableColumns } from './evidence-pins.ts'
import * as tables from '../schema.ts'
import {
  evidenceTitle,
  type Assignment,
  type BrokerExchange,
  type DbSession,
  type PruneExchangesOptions,
  type Run,
} from '../store-session.ts'

export type FactFilter = {
  includeTainted?: boolean
  origin?: string
  kind?: string
  query?: string
}

export type EndpointFilter = {
  origin?: string
  method?: string
  source?: EndpointSource
  untestedClass?: string
  minRiskScore?: number
  maxCoveragePct?: number
}

/** C7 keyset walker: re-query `page(lastRow)` until a short page — yields EVERY row with O(pageSize) memory, zero truncation. */
export function* keysetWalk<T>(
  pageSize: number,
  page: (after: T | undefined) => T[],
): Generator<T, void, undefined> {
  for (let rows = page(undefined); ; rows = page(rows[rows.length - 1])) {
    yield* rows
    if (rows.length < pageSize) return
  }
}

export interface PruneExchangesWithProtectionOptions extends PruneExchangesOptions {
  /**
   * When true (default), automatically preserve every exchange cited by findings, replay specs /
   * proof receipts (single-hop and composite), retest runs, and facts for the run.
   * Pass `false` explicitly only for hard-wipe / ZDR sweeps that intend to discard cited transcripts.
   */
  preserveProtectedExchanges?: boolean
  /**
   * Alias aligned with `ArtifactTtlPolicy.preserveConfirmedEvidence` for Stream 15 (`artifact-ttl.ts`).
   * If either `preserveProtectedExchanges` or `preserveConfirmedEvidence` is `false`, built-in
   * protection is disabled (explicit `protectedExchangeIds`, if supplied, remain protected).
   */
  preserveConfirmedEvidence?: boolean
  /** Optional caller-supplied exchange IDs that must never be deleted during pruning. */
  protectedExchangeIds?: ReadonlySet<string>
}

// kovo-cap: physical:EXCHANGE_CITATION_JSON_WALK_DEPTH — recursion / stack bound on persisted citation JSON. Never
// silent: a deeper document throws `corrupt_reference`, aborting retention with zero deletions.
const MAX_EXCHANGE_JSON_WALK_DEPTH = 32

export function addNonEmptyString(out: Set<string>, value: unknown): void {
  if (typeof value === 'string') {
    const trimmed = value.trim()
    if (trimmed.length > 0) out.add(trimmed)
  }
}

/**
 * Value-membership citation walk: every non-empty string leaf is a candidate exchange reference, regardless of the
 * JSON key that holds it (`exchangeRef`, `steps[].ref`, ...). Candidates are later intersected with the run's real
 * `broker_exchanges.id` set, so no key-name guessing decides what retention may delete. Fail-closed: nesting past the
 * walk ceiling is a `corrupt_reference` fault, never a silently skipped (and therefore prunable) citation.
 */
function collectStringLeaves(value: unknown, out: Set<string>, source: string, depth = 0): void {
  if (typeof value === 'string') {
    addNonEmptyString(out, value)
    return
  }
  if (value == null || typeof value !== 'object') return
  if (depth >= MAX_EXCHANGE_JSON_WALK_DEPTH) {
    throw new StageError(
      'corrupt_reference',
      `Exchange citation JSON in ${source} exceeds walk depth ${MAX_EXCHANGE_JSON_WALK_DEPTH}.`,
    )
  }
  const entries = Array.isArray(value) ? value : Object.values(value as Record<string, unknown>)
  for (const entry of entries) collectStringLeaves(entry, out, source, depth + 1)
}

/**
 * Fail-closed: corrupt citation JSON is a `corrupt_reference` fault, never "cites nothing" (which would let retention
 * delete the cited evidence). Non-JSON plain-text columns contribute their raw value as a candidate id.
 */
function parseJsonAndCollectStringLeaves(
  raw: unknown,
  out: Set<string>,
  source: string,
  plainId: boolean,
): void {
  if (raw == null) return
  if (typeof raw !== 'string') {
    collectStringLeaves(raw, out, source)
    return
  }
  const trimmed = raw.trim()
  if (!trimmed) return
  if (plainId) {
    out.add(trimmed)
    return
  }
  let parsed: unknown
  try {
    parsed = JSON.parse(trimmed)
  } catch {
    throw new StageError('corrupt_reference', `Corrupt exchange citation JSON in ${source}.`)
  }
  collectStringLeaves(parsed, out, source)
}

/** Citation sources: optional tables/columns are detected via `PRAGMA table_info`; absent ones cite nothing. */
const PROTECTED_EXCHANGE_SOURCES: ReadonlyArray<{
  table: string
  columns: ReadonlyArray<{ name: string; plainId?: true }>
}> = [
  { table: 'findings', columns: [{ name: 'finding' }] },
  {
    table: 'replay_specs',
    columns: [{ name: 'spec' }, { name: 'proof_receipt' }, { name: 'last_verification_diff' }],
  },
  { table: 'retest_runs', columns: [{ name: 'exchange_ids' }] },
  { table: 'facts', columns: [{ name: 'exchange_ids' }, { name: 'data' }] },
  { table: 'second_order_canaries', columns: [{ name: 'surfaced_exchange_id', plainId: true }] },
]

/**
 * R3-H-16: Collect every broker exchange ID cited by persisted run artifacts (`findings`,
 * `replay_specs` / `proof_receipt` / `compositeReceipt`, `retest_runs`, `facts`, and surfaced
 * `second_order_canaries`) so retention pruning never destroys evidence referenced by findings,
 * receipts, retests, or facts.
 *
 * Value membership, not key names: every string leaf of those columns is intersected with the run's real
 * `broker_exchanges.id` set, so an id cited under any key (`exchangeRef`, `steps[].ref`, ...) stays protected.
 *
 * Fail-closed: a missing optional table/column (minimal or legacy schema) is the only "nothing cited" case. Any SQLite
 * error or corrupt citation JSON throws a `StageError` (`sqlite_busy` / `corrupt_reference` / `exception`) so callers
 * (`pruneExchangeRows`, artifact TTL) abort with zero deletions instead of pruning cited evidence.
 */
export function listProtectedExchangeIdsForRun(client: DatabaseSync, runId: string): Set<string> {
  const protectedIds = new Set<string>()
  const candidates = new Set<string>()
  try {
    for (const source of PROTECTED_EXCHANGE_SOURCES) {
      const present = tableColumns(client, source.table)
      const columns = source.columns.filter(col => present.has(col.name))
      if (!present.has('run_id') || columns.length === 0) continue
      const rows = client
        .prepare(
          `SELECT ${columns.map(col => col.name).join(', ')} FROM ${source.table} WHERE run_id = ?`,
        )
        .all(runId) as Array<Record<string, unknown>>
      for (const row of rows) {
        for (const col of columns) {
          const where = `${source.table}.${col.name}`
          parseJsonAndCollectStringLeaves(row[col.name], candidates, where, col.plainId === true)
        }
      }
    }
    if (candidates.size > 0) {
      const exchangeColumns = tableColumns(client, 'broker_exchanges')
      if (exchangeColumns.has('id') && exchangeColumns.has('run_id')) {
        const idRows = client
          .prepare('SELECT id FROM broker_exchanges WHERE run_id = ?')
          .all(runId) as Array<{ id: unknown }>
        for (const { id } of idRows) {
          if (typeof id === 'string' && candidates.has(id)) protectedIds.add(id)
        }
      }
    }
  } catch (err) {
    if (err instanceof StageError) throw err
    const code = isSqliteBusyError(err) ? 'sqlite_busy' : 'exception'
    const name = err instanceof Error ? err.name : typeof err
    throw new StageError(code, `Protected-exchange scan failed for run ${runId} (${name}).`)
  }
  return protectedIds
}

export abstract class FindingsQueriesRepository {
  protected readonly session: DbSession

  protected readonly recentRouteNon404 = new Map<string, boolean>()

  constructor(session: DbSession) {
    this.session = session
  }

  protected rememberRouteStatus(
    runId: string,
    origin: string,
    method: string,
    pathAndQuery: string,
    status: number,
  ): void {
    const key = `${runId}\0${origin.trim()}\0${method.trim().toUpperCase()}\0${normalizeEndpointTemplate(pathAndQuery.split('?')[0] || '/', { preserveCase: true })}`
    const prev = this.recentRouteNon404.get(key)
    if (prev !== undefined) this.recentRouteNon404.delete(key)
    else if (this.recentRouteNon404.size >= 4096)
      this.recentRouteNon404.delete(this.recentRouteNon404.keys().next().value!)
    this.recentRouteNon404.set(key, Boolean(prev) || status !== 404)
  }

  protected assertTenantRun(runId: string): void {
    if (this.session.tenantId) {
      this.session.requireRun(runId)
    }
  }

  // --- Evidence & Artifacts ---

  assignmentEvidence(assignmentId: string, operationId: string) {
    return this.session.db
      .select()
      .from(tables.evidence)
      .where(
        and(
          eq(tables.evidence.assignmentId, assignmentId),
          eq(tables.evidence.operationId, operationId),
        ),
      )
      .get()
  }

  assignmentObservation(assignmentId: string) {
    return this.session.db
      .select()
      .from(tables.evidence)
      .where(
        and(
          eq(tables.evidence.assignmentId, assignmentId),
          eq(tables.evidence.kind, 'observation'),
        ),
      )
      .orderBy(desc(tables.evidence.scopeRevision), desc(tables.evidence.createdAt))
      .limit(1)
      .get()
  }

  brokerOrigins(assignment: Assignment) {
    this.session.flushNow()
    const exchangeRows = this.session.db
      .select({
        origin: tables.brokerExchanges.origin,
        finalOrigin: tables.brokerExchanges.finalOrigin,
        redirectOrigins: tables.brokerExchanges.redirectOrigins,
      })
      .from(tables.brokerExchanges)
      .where(eq(tables.brokerExchanges.assignmentId, assignment.id))
      .all()
    const origins = new Set<string>(assignment.sourceOrigins)
    for (const ex of exchangeRows) {
      origins.add(ex.origin)
      origins.add(ex.finalOrigin)
      for (const hop of ex.redirectOrigins) origins.add(hop)
    }
    const evs = this.session.db
      .select({ kind: tables.events.kind, detail: tables.events.detail })
      .from(tables.events)
      .where(
        and(
          eq(tables.events.runId, assignment.runId),
          inArray(tables.events.kind, ['broker.allowed', 'evidence.reused']),
          sql`json_extract(${tables.events.detail}, '$.assignmentId') = ${assignment.id}`,
        ),
      )
      .all()
    for (const { kind, detail } of evs) {
      const list = kind === 'broker.allowed' ? [detail.origin] : detail.origins
      if (Array.isArray(list)) {
        for (const origin of list) {
          if (typeof origin === 'string' && origin) origins.add(origin)
        }
      }
    }
    return [...origins]
  }

  artifact(runId: string, artifactId: string) {
    const run = this.session.requireRun(runId)
    const item = this.session.db
      .select()
      .from(tables.evidence)
      .where(and(eq(tables.evidence.id, artifactId), eq(tables.evidence.runId, runId)))
      .get()
    if (!item) throw new Error('Evidence not found.')
    const content = this.session.readArtifactFile(runId, item.id)
    if (content === null) throw new Error('Artifact not found.')
    return {
      ...item,
      title: evidenceTitle(run, item.kind, item.title),
      content,
    }
  }

  addArtifact(
    run: Run,
    assignment: Assignment,
    kind: typeof tables.evidence.$inferSelect.kind,
    title: string,
    content: string,
    operationId?: string,
    secrets: readonly NamedSecret[] = [],
  ) {
    this.assertTenantRun(run.id)
    if (operationId) {
      const existing = this.assignmentEvidence(assignment.id, operationId)
      if (existing) return existing
    }
    const id = randomUUID()
    this.session.writeArtifactFile(run.id, id, redact(content, secrets))
    return this.session.db
      .insert(tables.evidence)
      .values({
        id,
        runId: run.id,
        assignmentId: assignment.id,
        scopeRevision: run.scopeRevision,
        goalRevision: assignment.goalRevision,
        title: redact(title, secrets),
        kind,
        operationId,
        createdAt: Date.now(),
      })
      .returning()
      .get()
  }

  getExchange(runId: string, exchangeId: string): BrokerExchange & { body: string } {
    this.session.flushNow()
    this.session.requireRun(runId)
    const row = this.session.db
      .select()
      .from(tables.brokerExchanges)
      .where(
        and(eq(tables.brokerExchanges.runId, runId), eq(tables.brokerExchanges.id, exchangeId)),
      )
      .get()
    if (!row) throw new Error('Broker exchange not found.')
    let body = row.bodyPreview
    if (row.bodyArtifactId) {
      try {
        body = this.session.readBlob(row.bodyArtifactId, runId)
      } catch {
        body = row.bodyPreview
      }
    }
    return { ...row, body }
  }

  searchExchanges(
    runId: string,
    query: string,
    opts: {
      approvedOrigins?: ReadonlySet<string>
      origin?: string
      limit?: number
    } = {},
  ): BrokerExchange[] {
    this.session.flushNow()
    this.session.requireRun(runId)
    const limit = Math.min(Math.max(1, opts.limit ?? 30), 100)
    const q = query.trim()
    let rows: BrokerExchange[]
    if (!q) {
      rows = this.session.db
        .select()
        .from(tables.brokerExchanges)
        .where(
          opts.origin
            ? and(
                eq(tables.brokerExchanges.runId, runId),
                eq(tables.brokerExchanges.origin, opts.origin),
              )
            : eq(tables.brokerExchanges.runId, runId),
        )
        .orderBy(desc(tables.brokerExchanges.createdAt))
        .limit(limit * 2)
        .all()
    } else if (this.session.ftsAvailable && q.length >= 3) {
      const escaped = '"' + q.replaceAll('"', '""') + '"'
      const ids = this.session.client
        .prepare(
          `SELECT exchange_id FROM broker_exchanges_fts WHERE run_id = ? AND broker_exchanges_fts MATCH ? LIMIT ?`,
        )
        .all(runId, escaped, limit * 3) as Array<{ exchange_id: string }>
      const matchIds = ids.map(r => r.exchange_id)
      rows = matchIds.length
        ? this.session.db
            .select()
            .from(tables.brokerExchanges)
            .where(
              and(
                eq(tables.brokerExchanges.runId, runId),
                inArray(tables.brokerExchanges.id, matchIds),
              ),
            )
            .orderBy(desc(tables.brokerExchanges.createdAt))
            .all()
        : []
    } else {
      const likePattern = `%${q.toLowerCase()}%`
      rows = this.session.db
        .select()
        .from(tables.brokerExchanges)
        .where(
          and(
            eq(tables.brokerExchanges.runId, runId),
            sql`(lower(${tables.brokerExchanges.pathAndQuery}) LIKE ${likePattern} OR lower(${tables.brokerExchanges.bodyPreview}) LIKE ${likePattern} OR lower(${tables.brokerExchanges.respHeaders}) LIKE ${likePattern})`,
          ),
        )
        .orderBy(desc(tables.brokerExchanges.createdAt))
        .limit(limit * 2)
        .all()
    }
    return rows
      .filter(ex => {
        if (opts.origin && ex.origin !== opts.origin) return false
        if (opts.approvedOrigins) {
          const origins = [ex.origin, ex.finalOrigin, ...ex.redirectOrigins]
          if (origins.some(o => !opts.approvedOrigins!.has(o))) return false
        }
        return true
      })
      .slice(0, limit)
  }

  // --- Retention GC & storage footprint (v6.2) ---

  /**
   * Collect every exchange ID cited by findings, replay specs / proof receipts, retest runs,
   * and facts for `runId` so retention pruning never deletes referenced evidence.
   */
  listProtectedExchangeIdsForRun(runId: string): Set<string> {
    this.session.flushNow()
    this.session.requireRun(runId)
    return listProtectedExchangeIdsForRun(this.session.client, runId)
  }
}
