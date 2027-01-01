/**
 * Migration v20. A step keeps only the words that something can still store, and no worker: no step ever gets one. A step that an
 * older Kovo left open is canceled, since nothing was going to run it. A patch proposal says itself what it goes back to
 * without a decision, and whether its export is blocked: until now the last `patch.saved` event said so.
 */
import type { MigrationStep } from './store-session.ts'

export const STEPS_AND_PATCHES_MIGRATION: MigrationStep = {
  version: 20,
  name: 'v20_steps_and_patches',
  up(ctx) {
    ctx.client.exec(`UPDATE chain_steps SET status = 'canceled'
      WHERE status NOT IN ('complete', 'model_failure', 'canceled', 'tainted')`)
    if (ctx.existingColumns('chain_steps').has('assigned_worker_id'))
      ctx.client.exec('ALTER TABLE chain_steps DROP COLUMN assigned_worker_id')

    ctx.ensureColumn('patch_proposals', 'undecided_status', "TEXT NOT NULL DEFAULT 'draft'")
    const found = `coalesce((
      SELECT json_extract(e.detail, '$.status') FROM events e
      WHERE e.run_id = patch_proposals.run_id AND e.kind = 'patch.saved'
        AND json_extract(e.detail, '$.patchId') = patch_proposals.id
      ORDER BY e.id DESC LIMIT 1), status)`
    ctx.client.exec(`
      UPDATE patch_proposals SET undecided_status = 'withheld' WHERE ${found} = 'withheld';
      UPDATE patch_proposals SET status = 'export_blocked' WHERE ${found} = 'export_blocked';`)
  },
}
