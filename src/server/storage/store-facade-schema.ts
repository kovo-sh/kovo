import type { DatabaseSync } from 'node:sqlite'
import { getTableConfig, type SQLiteTable } from 'drizzle-orm/sqlite-core'
import {
  FindingCodec,
  PROMOTED_FINDING_COLUMNS,
  promotedFindingColumnSql,
  promotedFindingDriftSql,
} from '../core/dedup/finding-codec.ts'
import { assertNever } from '../../shared/run-status.ts'
import { validateCitingColumnsAgainstTables } from '../evidence-citations.ts'
import * as tables from './schema.ts'
import { SOURCE_EVIDENCED_FINDINGS_TABLE } from './schema-source-evidence.ts'
import {
  BOARD_MESSAGE_SOURCE_LEAD_COLUMNS,
  POLICY_CORROBORATED_TIER_COLUMNS,
} from './store-facade-migrations-core.ts'
import type { MigrationContext } from './store-session.ts'

// Store schema helpers moved verbatim from `src/server/store.ts` (facade re-wires them).

/** Columns that steps v22 and v24 dropped. Only a database that an older Kovo left, opened read-only, still has them. */
const DROPPED_COLUMNS: Readonly<Record<string, Readonly<Record<string, true>>>> = {
  projects: { environment: true, sandbox_write_allowlist: true },
  project_assets: { include_subdomains: true, prepared: true, dns_source: true },
  runs: {
    source_mode: true,
    environment_mode: true,
    route_denylist: true,
  },
}

/**
 * Runtime columns outside the Drizzle tables: added lazily by `RunsRepository` (`ensureDeclinedOriginsColumn`,
 * `ensureRunLabelColumn`), or additively on every writable open (`board_messages` source-lead columns, read and written
 * by raw SQL so a pre-upgrade store without them still reads; the tier token and CVSS grade of
 * `policy_corroborated_assessments` likewise).
 * Allowed by `Store.verifySchema()` on reopened DBs so existing user data dirs remain valid without relaxing drift detection on any unexpected column.
 * For old stores only, nothing new goes here: a new column is a numbered step and a Drizzle column (`applyAdditiveStoreTables` says why).
 *
 * `runs.approved_endpoint_patterns`: no code reads or writes it. The numbered migrations still create it, with a default.
 */
export const ALLOWED_LAZY_RUNTIME_COLUMNS: Readonly<
  Record<string, Readonly<Record<string, true>>>
> = {
  runs: { declined_origins: true, label: true, approved_endpoint_patterns: true },
  board_messages: Object.fromEntries(
    BOARD_MESSAGE_SOURCE_LEAD_COLUMNS.map(([column]) => [column, true] as const),
  ),
  policy_corroborated_assessments: Object.fromEntries(
    POLICY_CORROBORATED_TIER_COLUMNS.map(([column]) => [column, true] as const),
  ),
}

/**
 * How the live schema reached `verifyStoreSchema`. `migrated`: a writable open ran every ordered migration and
 * `applyAdditiveStoreTables`, so every Drizzle table must exist. `read_only_snapshot`: a `readOnly` Store opened a DB it
 * must never write, possibly last opened by an older kovo, so an additive table that older kovo never created may be
 * absent (its repository reads it as empty); every table that IS present is still verified column by column.
 */
export type StoreSchemaOpen = 'migrated' | 'read_only_snapshot'

/**
 * Additive tables a pre-upgrade read-only snapshot may lack. The source-evidence repository reads an absent table as
 * empty; the team tables and the model costs are used only through a writable store.
 */
const READ_ONLY_ADDITIVE_TABLES: ReadonlySet<string> = new Set([
  SOURCE_EVIDENCED_FINDINGS_TABLE,
  ...[
    tables.users,
    tables.workspaceMemberships,
    tables.workspaceInvites,
    tables.userSessions,
    tables.runLlmCosts,
  ].map(table => getTableConfig(table).name),
])

/** Typed fail-closed refusal: the confirmation-evidence / promoted-sync triggers require SQLite JSON1. */
export class SqliteJson1UnavailableError extends Error {
  constructor(cause: unknown) {
    super('SQLite JSON1 (json_extract/json_type) is required for confirmation-evidence triggers', {
      cause,
    })
    this.name = 'SqliteJson1UnavailableError'
  }
}

/**
 * Probe SQLite JSON1 (`json_extract` + `json_type`) once at store open and fail closed: the store
 * never opens without the confirmation-evidence triggers, so a missing JSON1 build is fatal.
 */
export function assertSqliteJsonSupport(client: DatabaseSync): void {
  let row: { ok?: unknown; kind?: unknown } | undefined
  try {
    row = client
      .prepare(
        `SELECT json_extract('{"ok":true}', '$.ok') AS ok, json_type('{"ok":true}', '$.ok') AS kind`,
      )
      .get() as typeof row
  } catch (error) {
    throw new SqliteJson1UnavailableError(error)
  }
  if (Number(row?.ok) !== 1 || row?.kind !== 'true') throw new SqliteJson1UnavailableError(row)
}

const PROMOTED_SYNC_TRIGGERS = [
  'findings_sync_promoted_insert',
  'findings_sync_promoted_update',
] as const

export function installPromotedFindingSyncTriggers(ctx: MigrationContext): void {
  if (!ctx.tableExists('findings')) return
  // BH1-01: every CASE list derives from the domain enums (incl. `needs_review`) via FindingCodec.
  const sql = promotedFindingColumnSql('NEW.finding')
  const sets = PROMOTED_FINDING_COLUMNS.map(c => `${c} = (${sql[c]})`).join(',\n          ')
  const buildTrigger = (name: string, event: 'INSERT' | 'UPDATE OF finding') => `
    DROP TRIGGER IF EXISTS ${name};
    CREATE TRIGGER ${name}
    AFTER ${event} ON findings
    WHEN ${promotedFindingDriftSql('NEW.', 'NEW.finding')}
    BEGIN
      UPDATE findings
      SET ${sets}
      WHERE id = NEW.id;
    END;
  `
  ctx.client.exec(buildTrigger(PROMOTED_SYNC_TRIGGERS[0], 'INSERT'))
  ctx.client.exec(buildTrigger(PROMOTED_SYNC_TRIGGERS[1], 'UPDATE OF finding'))
}

/**
 * BH1-01 startup self-heal: data dirs whose promoted-column sync triggers predate a domain enum
 * member (e.g. the pre-fix trigger rewrote `needs_review -> pending`) get the triggers reinstalled
 * and the promoted columns re-backfilled from `finding` JSON. No-op once the triggers are current.
 */
export function repairStalePromotedFindingSync(ctx: MigrationContext): boolean {
  if (!ctx.tableExists('findings')) return false
  const rows = ctx.client
    .prepare(`SELECT name, sql FROM sqlite_master WHERE type = 'trigger' AND name IN (?, ?)`)
    .all(...PROMOTED_SYNC_TRIGGERS) as Array<{ name: string; sql: string | null }>
  if (rows.length === 0) return false // pre-v10 DB: the ordered migration installs them.
  const expected = promotedFindingColumnSql('NEW.finding')
  const current =
    rows.length === PROMOTED_SYNC_TRIGGERS.length &&
    rows.every(r => PROMOTED_FINDING_COLUMNS.every(c => (r.sql ?? '').includes(expected[c])))
  if (current) return false
  FindingCodec.backfillPromotedColumns(ctx.client)
  installPromotedFindingSyncTriggers(ctx)
  return true
}

function tolerateMissingTable(open: StoreSchemaOpen, table: string): boolean {
  switch (open) {
    case 'migrated':
      return false
    case 'read_only_snapshot':
      return READ_ONLY_ADDITIVE_TABLES.has(table)
    default:
      return assertNever(open, 'StoreSchemaOpen')
  }
}

function tolerateExtraColumn(open: StoreSchemaOpen, table: string, column: string): boolean {
  const allowed = (columns: Readonly<Record<string, Readonly<Record<string, true>>>>) =>
    Object.hasOwn(columns, table) && Object.hasOwn(columns[table]!, column)
  if (allowed(ALLOWED_LAZY_RUNTIME_COLUMNS)) return true
  switch (open) {
    case 'migrated':
      return false
    case 'read_only_snapshot':
      return allowed(DROPPED_COLUMNS)
    default:
      return assertNever(open, 'StoreSchemaOpen')
  }
}

function getDrizzleSchemaTables(): Array<ReturnType<typeof getTableConfig>> {
  const results: Array<ReturnType<typeof getTableConfig>> = []
  for (const value of Object.values(tables)) {
    if (!value || typeof value !== 'object') continue
    try {
      const config = getTableConfig(value as SQLiteTable)
      if (
        config &&
        typeof config.name === 'string' &&
        Array.isArray(config.columns) &&
        config.columns.length > 0
      ) {
        results.push(config)
      }
    } catch {
      // Non-table exports (constants, types)
    }
  }
  return results
}

/**
 * Fail-closed schema verification comparing live SQLite `PRAGMA table_info(...)` against every
 * Drizzle table in `src/server/schema.ts` plus the shared `CITING_COLUMNS` registry.
 */
export function verifyStoreSchema(client: DatabaseSync, open: StoreSchemaOpen): void {
  const schemaTables = getDrizzleSchemaTables()
  const drift: string[] = []

  for (const config of schemaTables) {
    const rows = client.prepare(`PRAGMA table_info(${config.name})`).all() as Array<{
      name: string
      notnull: number
      pk: number
    }>
    if (rows.length === 0) {
      if (!tolerateMissingTable(open, config.name)) drift.push(`missing table "${config.name}"`)
      continue
    }
    const sqliteByName = new Map(rows.map(r => [r.name, r]))
    const drizzleByName = new Map(config.columns.map(c => [c.name, c]))

    for (const [colName, drCol] of drizzleByName) {
      const sqCol = sqliteByName.get(colName)
      if (!sqCol) {
        drift.push(`missing column "${config.name}.${colName}"`)
        continue
      }
      const expectedNotNull = Boolean(drCol.notNull || drCol.primary)
      const actualNotNull = Boolean(sqCol.notnull || sqCol.pk)
      if (expectedNotNull !== actualNotNull) {
        drift.push(
          `NOT NULL mismatch on "${config.name}.${colName}" (expected ${expectedNotNull ? 'NOT NULL' : 'NULL'}, got ${actualNotNull ? 'NOT NULL' : 'NULL'})`,
        )
      }
    }

    for (const colName of sqliteByName.keys()) {
      if (!drizzleByName.has(colName) && !tolerateExtraColumn(open, config.name, colName)) {
        drift.push(`unexpected column "${config.name}.${colName}"`)
      }
    }
  }

  for (const violation of validateCitingColumnsAgainstTables(schemaTables)) {
    drift.push(violation)
  }

  if (drift.length > 0) {
    throw new Error(
      `Schema verification failed (fail-closed on ${drift.length} drift issue${drift.length === 1 ? '' : 's'}): ${drift.join('; ')}`,
    )
  }
}
