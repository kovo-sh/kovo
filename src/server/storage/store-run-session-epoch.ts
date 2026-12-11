import type { MigrationContext } from './store-session.ts'

/**
 * Run-ownership epoch (`runs.session_epoch`). A run session pins the epoch on the run row it opens with and may settle
 * the run only while the row is still `running` at that epoch (`sessionOwnsRun`, `run-revision-ownership.ts`).
 *
 * Every transition that revokes session ownership bumps the epoch in ONE place, this trigger, so no writer (repo
 * command, kill switch, crash recovery, raw SQL) can forget it: the run leaving `running` (pause, budget pause, stop,
 * fail, complete) and every goal (revise) or scope (scope edit / admission) revision change. A run row deletion
 * revokes ownership by removing the row. Recursive triggers are off, so the trigger's own UPDATE never re-fires it.
 * Idempotent: every store open re-applies the column and trigger (additive, no schema version bump).
 */
export function installRunSessionEpoch(
  ctx: Pick<MigrationContext, 'client' | 'tableExists' | 'ensureColumn'>,
): void {
  if (!ctx.tableExists('runs')) return
  ctx.ensureColumn('runs', 'session_epoch', 'INTEGER NOT NULL DEFAULT 0')
  ctx.client.exec(`
    CREATE TRIGGER IF NOT EXISTS runs_session_epoch_revoke
    AFTER UPDATE OF status, goal_revision, scope_revision ON runs
    WHEN (OLD.status = 'running' AND NEW.status <> 'running')
      OR NEW.goal_revision <> OLD.goal_revision
      OR NEW.scope_revision <> OLD.scope_revision
    BEGIN
      UPDATE runs SET session_epoch = OLD.session_epoch + 1 WHERE id = NEW.id;
    END;
  `)
}
