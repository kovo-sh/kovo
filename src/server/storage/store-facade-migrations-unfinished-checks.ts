/**
 * Migration v21. A run adds up its proof attempts, and its end keeps what was lost. What an older Kovo ran was never counted, so
 * every run that is already stored says that this was not recorded.
 */
import type { MigrationStep } from './store-session.ts'

export const UNFINISHED_CHECKS_MIGRATION: MigrationStep = {
  version: 21,
  name: 'v21_unfinished_checks',
  up(ctx) {
    for (const column of ['proof_attempts', 'unfinished_checks'])
      ctx.ensureColumn('runs', column, `TEXT NOT NULL DEFAULT '{"kind":"not_recorded"}'`)
  },
}
