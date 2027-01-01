/**
 * Migration v18: an index for reading the events of one kind in a run. Without it `hasExplicitEnvironmentMode`, asked on
 * every request a run sends, read every event of the run.
 */
import type { MigrationStep } from './store-session.ts'

export const EVENTS_KIND_INDEX_MIGRATION: MigrationStep = {
  version: 18,
  name: 'v18_events_run_kind_index',
  up(ctx) {
    ctx.client.exec('CREATE INDEX IF NOT EXISTS events_run_kind_id ON events (run_id, kind, id)')
  },
}
