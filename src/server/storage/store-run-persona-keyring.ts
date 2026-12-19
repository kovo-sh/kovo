import type { MigrationContext } from './store-session.ts'

const APPEND_APPROVED_IDS = `
  INSERT OR IGNORE INTO run_persona_keyring (run_id, persona_id, recorded_at)
  SELECT NEW.id, value, CAST((julianday('now') - 2440587.5) * 86400000 AS INTEGER)
  FROM json_each(NEW.approved_persona_ids);
`

/**
 * Append-only per-run record of every persona a run has EVER approved (`run_persona_keyring`).
 *
 * Read-time redaction (worker sessions, run files, exports) and the persona delete/rotate guards key off this record,
 * never off the mutable `runs.approved_persona_ids`: a later scope edit (deselect, tier drop) may narrow the active
 * personas, but the secrets of a persona the run already used stay in its transcripts and must stay redacted.
 *
 * Every write path is covered in ONE place, these triggers, so no writer (create, scope edit, raw SQL, import) can
 * forget it: inserting a run or updating its `approved_persona_ids` appends each id. Rows are immutable; a delete is
 * refused while the run row still exists, and run deletion (direct or FK cascade) clears the run's rows afterwards.
 * Idempotent: every store open re-applies the table, triggers, and backfill (additive, no schema version bump).
 * Drizzle table: `schema.ts` `runPersonaKeyring`.
 */
export function installRunPersonaKeyring(
  ctx: Pick<MigrationContext, 'client' | 'tableExists'>,
): void {
  if (!ctx.tableExists('runs')) return
  ctx.client.exec(`
    CREATE TABLE IF NOT EXISTS run_persona_keyring (
      run_id TEXT NOT NULL,
      persona_id TEXT NOT NULL,
      recorded_at INTEGER NOT NULL,
      PRIMARY KEY (run_id, persona_id)
    );
    CREATE INDEX IF NOT EXISTS run_persona_keyring_persona ON run_persona_keyring (persona_id);
    CREATE TRIGGER IF NOT EXISTS runs_persona_keyring_on_insert
    AFTER INSERT ON runs
    BEGIN ${APPEND_APPROVED_IDS} END;
    CREATE TRIGGER IF NOT EXISTS runs_persona_keyring_on_update
    AFTER UPDATE OF approved_persona_ids ON runs
    BEGIN ${APPEND_APPROVED_IDS} END;
    CREATE TRIGGER IF NOT EXISTS run_persona_keyring_no_update
    BEFORE UPDATE ON run_persona_keyring
    BEGIN
      SELECT RAISE(ABORT, 'RUN_PERSONA_KEYRING_APPEND_ONLY: run persona keyring rows are immutable');
    END;
    CREATE TRIGGER IF NOT EXISTS run_persona_keyring_no_delete
    BEFORE DELETE ON run_persona_keyring
    WHEN EXISTS (SELECT 1 FROM runs WHERE id = OLD.run_id)
    BEGIN
      SELECT RAISE(ABORT, 'RUN_PERSONA_KEYRING_APPEND_ONLY: a live run never loses a keyring persona');
    END;
    CREATE TRIGGER IF NOT EXISTS runs_persona_keyring_on_delete
    AFTER DELETE ON runs
    BEGIN
      DELETE FROM run_persona_keyring WHERE run_id = OLD.id;
    END;
    INSERT OR IGNORE INTO run_persona_keyring (run_id, persona_id, recorded_at)
    SELECT runs.id, approved.value, CAST((julianday('now') - 2440587.5) * 86400000 AS INTEGER)
    FROM runs, json_each(runs.approved_persona_ids) AS approved;
  `)
}
