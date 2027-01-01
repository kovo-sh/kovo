/**
 * Migration v19: the trial of a proposed patch is a job of its own. It was stored as `retest`, the job of a Verify Fix, so a
 * resume or a restart could run it as one. Only its title, which Kovo writes itself, told the two apart.
 */
import type { MigrationStep } from './store-session.ts'

export const PATCH_TRIAL_JOB_MIGRATION: MigrationStep = {
  version: 19,
  name: 'v19_patch_trial_job',
  up(ctx) {
    ctx.client.exec(`UPDATE assignments SET phase = 'patch_trial'
      WHERE phase = 'retest' AND title LIKE 'Patch Gate 6 retest · %'`)
  },
}
