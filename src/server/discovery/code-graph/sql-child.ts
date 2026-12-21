/**
 * Child-process entry for `kovo-graph sql` (spawned by `query.ts`). Reads `{ dbPath, query, json }` as JSON on stdin,
 * opens the graph `{ readOnly: true }` + `PRAGMA query_only` with ATTACH denied at the SQLite authorizer, and streams
 * one line per row to stdout (`iterate`, never `all`), so the parent's SIGKILL at its time / byte ceiling
 * (`run-safety-budgets-code-graph.ts`) bounds both CPU and memory. Exit 1 + one stderr line on a SQL error.
 */
import { readFileSync, writeSync } from 'node:fs'
import { constants, DatabaseSync } from 'node:sqlite'

interface SqlChildRequest {
  readonly dbPath: string
  readonly query: string
  readonly json: boolean
}

function parseRequest(raw: string): SqlChildRequest {
  const v: unknown = JSON.parse(raw)
  if (typeof v !== 'object' || v === null)
    throw new Error('kovo-graph sql child: request is not an object')
  const { dbPath, query, json } = v as Record<string, unknown>
  if (typeof dbPath !== 'string' || typeof query !== 'string' || typeof json !== 'boolean')
    throw new Error('kovo-graph sql child: malformed request')
  return { dbPath, query, json }
}

function main(): number {
  const req = parseRequest(readFileSync(0, 'utf8'))
  const db = new DatabaseSync(req.dbPath, { readOnly: true })
  try {
    db.exec('PRAGMA query_only = 1')
    db.setAuthorizer(action =>
      action === constants.SQLITE_ATTACH ? constants.SQLITE_DENY : constants.SQLITE_OK,
    )
    try {
      for (const r of db.prepare(req.query).iterate()) {
        const line = req.json ? JSON.stringify(r) : Object.values(r).map(String).join('\t')
        writeSync(1, `${line}\n`)
      }
    } catch (err) {
      writeSync(2, `kovo-graph sql error: ${err instanceof Error ? err.message : String(err)}\n`)
      return 1
    }
    return 0
  } finally {
    db.close()
  }
}

process.exitCode = main()
