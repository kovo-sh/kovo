/** Drift repair of `source_evidenced_findings` for a store an older kovo created (`applyAdditiveStoreTables`). */
import type { DatabaseSync } from 'node:sqlite'
import {
  SOURCE_EVIDENCED_FINDINGS_TABLE,
  SOURCE_EVIDENCE_INDEXES_DDL,
  sourceEvidenceTableDdl,
} from './schema-source-evidence.ts'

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
        ${sourceEvidenceTableDdl(widened)}
        INSERT INTO ${widened} (${columns}) SELECT ${columns} FROM ${SOURCE_EVIDENCED_FINDINGS_TABLE};
        DROP TABLE ${SOURCE_EVIDENCED_FINDINGS_TABLE};
        ALTER TABLE ${widened} RENAME TO ${SOURCE_EVIDENCED_FINDINGS_TABLE};
        ${SOURCE_EVIDENCE_INDEXES_DDL}
      `)
    }
    client.exec('COMMIT')
  } catch (error) {
    client.exec('ROLLBACK')
    throw error
  }
}
