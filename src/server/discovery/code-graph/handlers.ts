/**
 * The functions of the scanned source that something outside it calls: ones no indexed code calls directly, though it may
 * hand them over by name (`router.get('/notes', list)`). A structural fact of the call graph, so it names no framework:
 * a route handler is one, and so is any other function only a runtime calls (a constructor, a hook). A function written
 * inline as an argument has no name in the graph and is not listed.
 */
import { DatabaseSync } from 'node:sqlite'
import { tierToRank } from './grammar-fields.ts'
import { rowsOf } from './schema.ts'

/** One such function, and every line that hands it over. */
export interface GraphHandler {
  /** Repo-relative. */
  readonly path: string
  readonly name: string
  /** The line that names it. */
  readonly line: number
  /** Its whole span, decorators included (1-based, inclusive). */
  readonly startLine: number
  readonly endLine: number
  readonly handedOverAt: readonly { readonly path: string; readonly line: number }[]
}

const HANDLER = {
  id: 'int',
  path: 'str',
  name: 'str',
  line: 'int',
  start_line: 'int',
  end_line: 'int',
} as const
const SITE = { target_id: 'int', path: 'str', line: 'int' } as const

/**
 * Every {@link GraphHandler} of the graph at `dbPath`, by path and line. A call the graph matched by its name alone may be
 * another function's, so it does not count as a direct call.
 */
export function readGraphHandlers(dbPath: string): GraphHandler[] {
  const db = new DatabaseSync(dbPath, { readOnly: true })
  try {
    const sites = Map.groupBy(
      rowsOf(
        db
          .prepare(
            `SELECT DISTINCT e.target_id, f.path, c.line
             FROM calls c JOIN call_edges e ON e.call_id = c.id JOIN files f ON f.id = c.file_id
             WHERE c.node_type = 'arg_ref'`,
          )
          .all(),
        SITE,
      ),
      s => s.target_id,
    )
    const uncalled = db
      .prepare(
        `SELECT d.id, d.path, d.name, d.line, d.start_line, d.end_line FROM defs d
         WHERE d.callable = 1 AND d.is_local = 0 AND NOT EXISTS (
           SELECT 1 FROM call_edges e JOIN calls c ON c.id = e.call_id
           WHERE e.target_id = d.id AND c.node_type <> 'arg_ref' AND e.rank <= ? AND e.caller_id IS NOT d.id)
         ORDER BY d.path, d.line, d.id`,
      )
      .all(tierToRank('import'))
    return rowsOf(uncalled, HANDLER).map(({ id, path, name, line, start_line, end_line }) => ({
      ...{ path, name, line, startLine: start_line, endLine: end_line },
      handedOverAt: (sites.get(id) ?? []).map(s => ({ path: s.path, line: s.line })),
    }))
  } finally {
    db.close()
  }
}
