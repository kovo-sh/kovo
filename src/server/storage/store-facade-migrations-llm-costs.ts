/**
 * Migration v23. A run keeps what its model calls cost by upstream provider and cost source, with the prompt tokens read from
 * a cache. An older Kovo stored the totals alone, so the calls of its runs get no row.
 */
import type { MigrationStep } from './store-session.ts'

export const RUN_LLM_COSTS_MIGRATION: MigrationStep = {
  version: 23,
  name: 'v23_run_llm_costs',
  up(ctx) {
    ctx.client.exec(`
      CREATE TABLE IF NOT EXISTS run_llm_costs (
        run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
        upstream_provider TEXT NOT NULL,
        cost_source TEXT NOT NULL,
        calls INTEGER NOT NULL,
        cached_input_tokens INTEGER NOT NULL,
        cost_usd REAL NOT NULL,
        PRIMARY KEY (run_id, upstream_provider, cost_source)
      );
    `)
  },
}
