/**
 * Tier 3 **Source-Evidenced** findings (`storage/repos/source-evidenced-findings.ts`): one advisory row per
 * `(run_id, origin, operation_key, vuln_class)` for a defect a blind Defense-Attorney argued over source spans the host
 * re-read at the pinned intake commit. Explicitly not wire proof: never a `findings` row, never a confirmed count, and
 * `tier` / `ci_exit_policy` / `label` are pinned by CHECK constraints mirroring the `SourceEvidencedVerdict` literals.
 *
 * The table is declared through `defineSourceEvidencedFindingsTable` so this module imports nothing from `schema.ts`
 * (which re-exports the table bound to `runs.id`): no runtime import cycle, one Drizzle table, one DDL.
 */
import { index, integer, sqliteTable, text, uniqueIndex } from 'drizzle-orm/sqlite-core'
import type { AnySQLiteColumn } from 'drizzle-orm/sqlite-core'
import type { DatabaseSync } from 'node:sqlite'

export const SOURCE_EVIDENCED_FINDINGS_TABLE = 'source_evidenced_findings'

/** Where a reviewed Tier 3 row came from (`SourceEvidenceIntake['intakeSource']` in `src/shared/brands.ts`). */
export type SourceEvidenceIntakeSource = 'board_lead' | 'kernel_reject_unreviewed' | 'explore_wire'
/** Operator triage of a Tier 3 row: it never re-verifies (there is no wire proof to replay), it is only dismissed. */
export type SourceEvidenceDisposition = 'open' | 'dismissed'

/** The Drizzle table, bound to the `runs.id` column its `run_id` cascades from. */
export function defineSourceEvidencedFindingsTable(runsId: () => AnySQLiteColumn) {
  return sqliteTable(
    SOURCE_EVIDENCED_FINDINGS_TABLE,
    {
      id: text('id').primaryKey().notNull(),
      runId: text('run_id').notNull().references(runsId, { onDelete: 'cascade' }),
      intakeSource: text('intake_source').$type<SourceEvidenceIntakeSource>().notNull(),
      /** `board_messages.id` of a `board_lead`, else the `verification_leads.id` of the reviewed lead. */
      sourceLeadRef: text('source_lead_ref').notNull(),
      kisSnapshotId: text('kis_snapshot_id'),
      admitClass: text('admit_class'),
      rejectCode: text('reject_code'),
      origin: text('origin').notNull(),
      method: text('method').notNull(),
      pathTemplate: text('path_template').notNull(),
      operationKey: text('operation_key').notNull(),
      vulnClass: text('vuln_class').notNull(),
      tier: text('tier').default('source_evidenced').notNull(),
      ciExitPolicy: integer('ci_exit_policy').default(0).notNull(),
      label: text('label').notNull(),
      vulnerabilityCase: text('vulnerability_case').notNull(),
      steelmanDefense: text('steelman_defense').notNull(),
      guardCheckTrace: text('guard_check_trace').notNull(),
      missingRuntimeProofReason: text('missing_runtime_proof_reason').notNull(),
      citedSpansJson: text('cited_spans_json').notNull(),
      intakeCommitSha: text('intake_commit_sha').notNull(),
      packetSha256: text('packet_sha256').notNull(),
      reviewerModel: text('reviewer_model').notNull(),
      operatorDisposition: text('operator_disposition')
        .$type<SourceEvidenceDisposition>()
        .default('open')
        .notNull(),
      operatorNote: text('operator_note'),
      createdAt: integer('created_at').notNull(),
      updatedAt: integer('updated_at').notNull(),
    },
    table => [
      uniqueIndex('source_evidenced_findings_identity').on(
        table.runId,
        table.origin,
        table.operationKey,
        table.vulnClass,
      ),
      index('source_evidenced_findings_run').on(table.runId, table.createdAt),
    ],
  )
}

/**
 * Additive + idempotent DDL (like `VERIFICATION_LEADS_DDL`): part of the v1 baseline for fresh stores and re-applied on
 * every writable open. The intake CHECK is the storage half of `SourceEvidenceIntake`: a `board_lead` row carries no
 * wire witness, a `kernel_reject_unreviewed` row always carries its KIS snapshot, admit class and reject code, and an
 * `explore_wire` row names no kernel snapshot (its lead row and its `missing_runtime_proof_reason` name the exchanges).
 */
const tableDdl = (table: string): string => `
        CREATE TABLE IF NOT EXISTS ${table} (
          id TEXT PRIMARY KEY NOT NULL,
          run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
          intake_source TEXT NOT NULL CHECK (intake_source IN ('board_lead', 'kernel_reject_unreviewed', 'explore_wire')),
          source_lead_ref TEXT NOT NULL,
          kis_snapshot_id TEXT,
          admit_class TEXT,
          reject_code TEXT,
          origin TEXT NOT NULL,
          method TEXT NOT NULL,
          path_template TEXT NOT NULL,
          operation_key TEXT NOT NULL,
          vuln_class TEXT NOT NULL,
          tier TEXT NOT NULL DEFAULT 'source_evidenced' CHECK (tier = 'source_evidenced'),
          ci_exit_policy INTEGER NOT NULL DEFAULT 0 CHECK (ci_exit_policy = 0),
          label TEXT NOT NULL CHECK (label = 'SOURCE_EVIDENCED_DEFECT'),
          vulnerability_case TEXT NOT NULL,
          steelman_defense TEXT NOT NULL,
          guard_check_trace TEXT NOT NULL,
          missing_runtime_proof_reason TEXT NOT NULL,
          cited_spans_json TEXT NOT NULL
            CHECK (json_valid(cited_spans_json) AND json_array_length(cited_spans_json) > 0),
          intake_commit_sha TEXT NOT NULL,
          packet_sha256 TEXT NOT NULL,
          reviewer_model TEXT NOT NULL,
          operator_disposition TEXT NOT NULL DEFAULT 'open'
            CHECK (operator_disposition IN ('open', 'dismissed')),
          operator_note TEXT,
          created_at INTEGER NOT NULL,
          updated_at INTEGER NOT NULL,
          CHECK (
            (intake_source IN ('board_lead', 'explore_wire')
              AND kis_snapshot_id IS NULL AND admit_class IS NULL AND reject_code IS NULL)
            OR (intake_source = 'kernel_reject_unreviewed'
              AND kis_snapshot_id IS NOT NULL AND admit_class IS NOT NULL AND reject_code IS NOT NULL)
          )
        );`

const INDEXES_DDL = `
        CREATE UNIQUE INDEX IF NOT EXISTS source_evidenced_findings_identity
          ON ${SOURCE_EVIDENCED_FINDINGS_TABLE} (run_id, origin, operation_key, vuln_class);
        CREATE INDEX IF NOT EXISTS source_evidenced_findings_run
          ON ${SOURCE_EVIDENCED_FINDINGS_TABLE} (run_id, created_at);
      `

export const SOURCE_EVIDENCED_FINDINGS_DDL =
  tableDdl(SOURCE_EVIDENCED_FINDINGS_TABLE) + INDEXES_DDL

/**
 * Rebuild a table created before `explore_wire` was an intake source: SQLite cannot widen a CHECK in place. Every row is
 * kept (both tables have the same columns), in one transaction; a table that already accepts the source is left alone.
 */
export function widenSourceEvidenceIntake(client: DatabaseSync): void {
  const accepts = (): boolean => {
    const table = client
      .prepare("SELECT sql FROM sqlite_master WHERE type = 'table' AND name = ?")
      .get(SOURCE_EVIDENCED_FINDINGS_TABLE) as { sql: string } | undefined
    return table === undefined || table.sql.includes("'explore_wire'")
  }
  if (accepts()) return
  const widened = `${SOURCE_EVIDENCED_FINDINGS_TABLE}_widened`
  client.exec('BEGIN IMMEDIATE')
  try {
    // Another process may have rebuilt it before this one held the write lock.
    if (!accepts()) {
      const columns = client
        .prepare(`PRAGMA table_info(${SOURCE_EVIDENCED_FINDINGS_TABLE})`)
        .all()
        .map(({ name }) => String(name))
        .join(', ')
      client.exec(`
        ${tableDdl(widened)}
        INSERT INTO ${widened} (${columns}) SELECT ${columns} FROM ${SOURCE_EVIDENCED_FINDINGS_TABLE};
        DROP TABLE ${SOURCE_EVIDENCED_FINDINGS_TABLE};
        ALTER TABLE ${widened} RENAME TO ${SOURCE_EVIDENCED_FINDINGS_TABLE};
        ${INDEXES_DDL}
      `)
    }
    client.exec('COMMIT')
  } catch (error) {
    client.exec('ROLLBACK')
    throw error
  }
}
