/**
 * Reads one database's catalog state (`layer: runtime`, `DbPlant.catalogState`): the statements are the engine's
 * (`db-engine/catalog-state.ts`), the rows are sorted as text and never interpreted.
 */
import { DB_PLANT_READ_MAX_COMPOUND_TERMS } from '../../core/budgets/run-safety-budgets-lab.ts'
import { CATALOG_STATE } from './db-engine/catalog-state.ts'
import { DRIVERS } from './db-engine/driver.ts'
import { DbPlantProtocolError, decodeStreamQuery, textOf } from './db-engine/stream.ts'
import type { SqlRun } from './db-plant-read-session.ts'
import type { DbCatalogState, DbEngine } from './db-plant.ts'

/** The rows of one read, sorted: an engine answers an unordered catalog scan in any order. */
function sortedLines(stdout: string, what: string): string {
  if (stdout === '') return ''
  if (!stdout.endsWith('\n')) throw new DbPlantProtocolError(`${what}: the last row is cut`)
  return stdout.slice(0, -1).split('\n').sort().join('\n')
}

export async function readCatalogState(
  engine: DbEngine,
  run: SqlRun,
  signal: AbortSignal,
): Promise<DbCatalogState> {
  const { prepare, ddl: ddlSql, counters } = CATALOG_STATE[DRIVERS[engine].family]
  if (prepare !== null) await run(prepare, 'read', signal)
  const ddl = sortedLines(await run(ddlSql, 'read', signal), 'catalog_state')
  switch (counters.kind) {
    case 'one_read':
      return {
        kind: 'read',
        ddl,
        counters: sortedLines(await run(counters.sql, 'read', signal), 'counters'),
      }
    case 'per_source': {
      const listed = decodeStreamQuery(
        counters.sources,
        await run(counters.sources.sql, 'read', signal),
        'counter_sources',
      )
      const sources: string[] = []
      for (const row of listed) {
        const source = textOf(row, 'src', 'counter_sources')
        if (textOf(row, 'denied', 'counter_sources') !== '0')
          return { kind: 'refused', unreadableCounter: source }
        sources.push(source)
      }
      let states = ''
      // Lossless: every source rides exactly one read.
      for (let at = 0; at < sources.length; at += DB_PLANT_READ_MAX_COMPOUND_TERMS) {
        const part = sources.slice(at, at + DB_PLANT_READ_MAX_COMPOUND_TERMS)
        states += await run(part.map(counters.stateOf).join(' UNION ALL '), 'read', signal)
      }
      return { kind: 'read', ddl, counters: sortedLines(states, 'counters') }
    }
    default:
      return counters satisfies never
  }
}
