/**
 * Migration v17: a stored exchange says whether the host kept the whole response (`ResponseExtent`).
 *
 * `extent` has no default, so a writer that leaves it out fails in SQL as it does in the compiler. SQLite cannot add such
 * a column to a table that holds rows, so the step rebuilds `broker_exchanges` and marks every row it finds `unrecorded`:
 * nobody knows any more whether those bodies were cut. Row ids are kept, since retention orders rows by them.
 */
import type { MigrationContext, MigrationStep } from './store-session.ts'

/** The v17 columns. The nullable ones after `created_at` were added on store open, so an older table may lack them. */
const EXCHANGE_COLUMNS: readonly (readonly [column: string, definition: string])[] = [
  ['id', 'TEXT PRIMARY KEY NOT NULL'],
  ['run_id', 'TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE'],
  ['assignment_id', 'TEXT NOT NULL REFERENCES assignments(id) ON DELETE CASCADE'],
  ['scope_revision', 'INTEGER NOT NULL'],
  ['origin', 'TEXT NOT NULL'],
  ['final_origin', 'TEXT NOT NULL'],
  ['redirect_origins', 'TEXT NOT NULL'],
  ['method', 'TEXT NOT NULL'],
  ['path_and_query', 'TEXT NOT NULL'],
  ['persona_handle', 'TEXT'],
  ['status', 'INTEGER NOT NULL'],
  ['media_type', 'TEXT NOT NULL'],
  ['req_headers', 'TEXT NOT NULL'],
  ['resp_headers', 'TEXT NOT NULL'],
  ['body_preview', 'TEXT NOT NULL'],
  ['body_artifact_id', 'TEXT'],
  ['body_sha256', 'TEXT NOT NULL'],
  ['secret_matches', "TEXT NOT NULL DEFAULT '[]'"],
  ['duration_ms', 'INTEGER NOT NULL'],
  ['created_at', 'INTEGER NOT NULL'],
  ['req_body_artifact_id', 'TEXT'],
  ['credential_fingerprint', 'TEXT'],
  ['wire_seq', 'INTEGER'],
  ['worker_id', 'TEXT'],
  ['auth_generation', 'INTEGER'],
  ['lease_mode', 'TEXT'],
  ['lock_wait_ms', 'INTEGER'],
  ['origin_mutation_epoch', 'INTEGER'],
  ['fork_id', 'TEXT'],
  ['exchange_kind', 'TEXT'],
]

function addResponseExtent(ctx: MigrationContext): void {
  const existing = ctx.existingColumns('broker_exchanges')
  if (existing.has('extent')) return
  const known = new Set(EXCHANGE_COLUMNS.map(([column]) => column))
  const unknown = [...existing].filter(column => !known.has(column))
  if (unknown.length > 0)
    throw new Error(`broker_exchanges holds columns the rebuild would drop: ${unknown.join(', ')}`)
  const kept = [...existing].join(', ')
  ctx.client.exec(`
    CREATE TABLE broker_exchanges_v17 (
      ${EXCHANGE_COLUMNS.map(([column, definition]) => `${column} ${definition}`).join(',\n      ')},
      extent TEXT NOT NULL CHECK (extent IN ('whole', 'cut', 'unrecorded'))
    );
    INSERT INTO broker_exchanges_v17 (rowid, ${kept}, extent)
      SELECT rowid, ${kept}, 'unrecorded' FROM broker_exchanges;
    DROP TABLE broker_exchanges;
    ALTER TABLE broker_exchanges_v17 RENAME TO broker_exchanges;
    CREATE INDEX broker_exchanges_run ON broker_exchanges (run_id, origin);
    CREATE INDEX broker_exchanges_run_created ON broker_exchanges (run_id, created_at);
    CREATE INDEX broker_exchanges_body_artifact ON broker_exchanges (body_artifact_id);
  `)
}

export const EXCHANGE_RESPONSE_EXTENT_MIGRATION: MigrationStep = {
  version: 17,
  name: 'v17_exchange_response_extent',
  up: addResponseExtent,
}
