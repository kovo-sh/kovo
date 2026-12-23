/**
 * C7 durable frontier — the run's write-through SQLite `frontier_items` rows (DDL in `storage/schema.ts`).
 *
 * Every upsert commits before the call returns, so a reopened store resumes where the run stopped. Callers persist
 * obligations (`put` inside `transaction`), hydrate resumed runs (`get` / `put`), and summarize the run (`scan` /
 * `count`). Rows are never evicted: reads page through SQLite by keyset.
 */
import { DatabaseSync } from 'node:sqlite'
import { DbContext } from '../db-context.ts'
import { FRONTIER_ITEMS_TABLE, frontierItemsDdl } from '../schema.ts'
import { decodeCount, decodeOptionalRow, decodeRows, sqlNumber, sqlText, type RowCodec } from './decode-row.ts'

export type FrontierFeatureValue = string | number | boolean
export interface FrontierItem<P = unknown> {
  readonly itemKey: string
  /** Record kind: obligation `lead`s, retained `observation`s, or the owner's `meta` checkpoint rows. */
  readonly lane: string
  readonly protocol: string
  readonly origin: string
  readonly classSig: string
  readonly status: string
  /** Class-independent base priority. */
  readonly score: number
  /** Stable tie-break (ascending) for equal scores, so `$0` cassette playback stays deterministic. */
  readonly tieKey: string
  readonly features: Readonly<Record<string, FrontierFeatureValue>>
  readonly payload: P
  readonly attempts: number
}

export interface FrontierFilter { readonly lane?: string; readonly status?: string; readonly classSig?: string }

export interface FrontierBacking<P = unknown> {
  put(item: FrontierItem<P>): void
  get(itemKey: string): FrontierItem<P> | undefined
  /** Keyset-paged scan in insertion order (safe to `put` the yielded item while iterating). */
  scan(filter?: FrontierFilter): Generator<FrontierItem<P>>
  count(filter?: FrontierFilter): number
  transaction<T>(fn: () => T): T
  close(): void
}

const KEYSET_PAGE_ROWS = 256

const matches = (it: Pick<FrontierItem, 'lane' | 'status' | 'classSig'>, f: FrontierFilter | undefined): boolean =>
  !f || ((f.lane === undefined || it.lane === f.lane) && (f.status === undefined || it.status === f.status) && (f.classSig === undefined || it.classSig === f.classSig))

interface FrontierRow {
  id: number; item_key: string; lane: string; protocol: string; origin: string; class_sig: string; status: string
  score: number; tie_key: string; features_json: string; payload_json: string; attempts: number
}

const frontierCodec: RowCodec<FrontierRow> = {
  source: FRONTIER_ITEMS_TABLE,
  columns: {
    id: sqlNumber, item_key: sqlText, lane: sqlText, protocol: sqlText, origin: sqlText, class_sig: sqlText,
    status: sqlText, score: sqlNumber, tie_key: sqlText, features_json: sqlText, payload_json: sqlText,
    attempts: sqlNumber,
  },
}

export interface FrontierStoreOptions {
  /** An open `node:sqlite` handle (borrowed, never closed here) or a file path (owned: WAL, closed by `close()`). */
  readonly db: DatabaseSync | string
  readonly runId: string
}

/** Durable SQLite backing: write-through rows, keyset-paged reads. */
export class FrontierStore<P = unknown> implements FrontierBacking<P> {
  readonly runId: string
  private readonly db: DatabaseSync
  private readonly dbContext: DbContext
  private readonly ownsDb: boolean
  private readonly stmts: ReturnType<FrontierStore['prepare']>

  constructor(opts: FrontierStoreOptions) {
    this.runId = opts.runId
    this.ownsDb = typeof opts.db === 'string'
    this.db = typeof opts.db === 'string' ? new DatabaseSync(opts.db) : opts.db
    try {
      this.dbContext = new DbContext(this.db)
      if (this.ownsDb) this.db.exec('PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL;')
      // Store-managed DBs (a `runs` table exists) cascade-delete frontier rows with their run; standalone DBs carry no FK.
      const hasRuns = Boolean(this.db.prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'runs'").get())
      this.db.exec(frontierItemsDdl({ cascadeRuns: hasRuns }))
      this.stmts = this.prepare()
    } catch (err) {
      // A failed init (locked/corrupt file, DDL error) must not leak the handle this store opened.
      if (this.ownsDb) this.db.close()
      throw err
    }
  }

  private prepare() {
    const t = FRONTIER_ITEMS_TABLE, cols = 'id, item_key, lane, protocol, origin, class_sig, status, score, tie_key, features_json, payload_json, attempts'
    return {
      upsert: this.db.prepare(`INSERT INTO ${t} (run_id, item_key, lane, protocol, origin, class_sig, status, score, tie_key, features_json, payload_json, attempts, updated_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT (run_id, item_key) DO UPDATE SET lane = excluded.lane, protocol = excluded.protocol, origin = excluded.origin, class_sig = excluded.class_sig,
          status = excluded.status, score = excluded.score, tie_key = excluded.tie_key, features_json = excluded.features_json, payload_json = excluded.payload_json,
          attempts = excluded.attempts, updated_at = excluded.updated_at`),
      get: this.db.prepare(`SELECT ${cols} FROM ${t} WHERE run_id = ? AND item_key = ?`),
      scan: this.db.prepare(`SELECT ${cols} FROM ${t} WHERE run_id = ? AND id > ? ORDER BY id ASC LIMIT ?`),
    }
  }

  put(item: FrontierItem<P>): void {
    const attempts = Math.max(0, Math.floor(item.attempts))
    this.stmts.upsert.run(this.runId, item.itemKey, item.lane, item.protocol, item.origin, item.classSig, item.status, item.score,
      item.tieKey, JSON.stringify(item.features), JSON.stringify(item.payload), attempts, Date.now())
  }

  get(itemKey: string): FrontierItem<P> | undefined {
    const row = decodeOptionalRow(frontierCodec, this.stmts.get.get(this.runId, itemKey))
    return row ? this.fromRow(row) : undefined
  }

  *scan(filter?: FrontierFilter): Generator<FrontierItem<P>> {
    for (let cursor = 0; ;) {
      const rows = decodeRows(frontierCodec, this.stmts.scan.all(this.runId, cursor, KEYSET_PAGE_ROWS))
      for (const row of rows) {
        cursor = row.id
        if (matches({ lane: row.lane, status: row.status, classSig: row.class_sig }, filter)) yield this.fromRow(row)
      }
      if (rows.length < KEYSET_PAGE_ROWS) return
    }
  }

  count(filter?: FrontierFilter): number {
    const where = ['run_id = ?'], args: string[] = [this.runId]
    if (filter?.lane !== undefined) { where.push('lane = ?'); args.push(filter.lane) }
    if (filter?.status !== undefined) { where.push('status = ?'); args.push(filter.status) }
    if (filter?.classSig !== undefined) { where.push('class_sig = ?'); args.push(filter.classSig) }
    const sql = `SELECT COUNT(*) AS n FROM ${FRONTIER_ITEMS_TABLE} WHERE ${where.join(' AND ')}`
    return decodeCount(this.db.prepare(sql).get(...args))
  }

  /** Atomic write through the shared `DbContext`: outermost call = `BEGIN IMMEDIATE` with the bounded busy budget, nested calls = savepoints. */
  transaction<T>(fn: () => T): T {
    return this.dbContext.write(() => fn())
  }

  close(): void {
    if (this.ownsDb && this.db.isOpen) this.db.close()
  }

  private fromRow(row: FrontierRow): FrontierItem<P> {
    return {
      itemKey: row.item_key, lane: row.lane, protocol: row.protocol, origin: row.origin, classSig: row.class_sig, status: row.status,
      score: row.score, tieKey: row.tie_key, features: JSON.parse(row.features_json) as Record<string, FrontierFeatureValue>,
      payload: JSON.parse(row.payload_json) as P, attempts: row.attempts,
    }
  }
}

export type FrontierProtocol = 'rest' | 'graphql' | 'trpc' | 'next_action'

/** Wire protocol of an operation key (`trpc:` / `graphql:` / `next_action:` prefixes or multiplexed `#gql:` / `#next-action:` fragments). */
export function frontierProtocol(operationKey: string): FrontierProtocol {
  const k = operationKey.trim().toLowerCase()
  if (k.startsWith('trpc:') || k.includes('#trpc:')) return 'trpc'
  if (k.startsWith('graphql:') || k.includes('#gql:') || k.includes('#graphql:')) return 'graphql'
  if (k.startsWith('next_action:') || k.includes('#next-action:')) return 'next_action'
  return 'rest'
}
