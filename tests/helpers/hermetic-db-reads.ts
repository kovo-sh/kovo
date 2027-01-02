/** How a scripted or in-process test executor reads: one-shot, over a database nothing else writes, with no SQLite files to look for. */
import type { DbReadSessionSpawner } from '../../src/server/runtime/lab/db-plant-read-session.ts'
import type { DbPlantExecutor } from '../../src/server/runtime/lab/db-plant.ts'

export const HERMETIC_READS = { kind: 'hermetic_one_shot' } as const satisfies DbReadSessionSpawner

/** `listSqliteFiles` of an executor whose test searches no container for SQLite files: a search is an error. */
export const noSqliteSearch: DbPlantExecutor['listSqliteFiles'] = async ({ argv }) => {
  throw new Error(`this test's executor lists no SQLite files: ${argv.join(' ')}`)
}
