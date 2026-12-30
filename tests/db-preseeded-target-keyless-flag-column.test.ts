/**
 * QA 9d5b4aff0 (<5s, Rung 1): a boolean or temporal cell names no entity, so a keyless table repeating only such values
 * is covered by the lab-wide grant scan instead of being named uncovered (which vetoes every pre-seeded write bracket).
 * A keyless table joined by any other class (text, integer) stays named. A real SQLite file through the production
 * `bindLabDbSnapshotPort`; the full proof over such a table: `crp-track-d3-db-bracket-preseeded.test.ts`.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { after, describe, it } from 'node:test'
import type { DbPlantExecutor } from '../src/server/runtime/lab/db-plant.ts'
import { bindLabDbSnapshotPort } from '../src/server/runtime/lab/lab-db-snapshot-binding.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import { printedRows } from './helpers/fake-sqlite3-cli.ts'
import { HERMETIC_READS, noSqliteSearch } from './helpers/hermetic-db-reads.ts'

const dir = mkdtempSync(join(tmpdir(), 'keyless-flag-'))
after(() => rmSync(dir, { recursive: true, force: true }))

const executor: DbPlantExecutor = {
  async run(argv) {
    assertSandboxRuleArgv(argv, 'lab')
    const db = new DatabaseSync(argv.at(-2)!, { readOnly: true })
    try {
      return printedRows(db, argv.at(-1)!)
    } finally {
      db.close()
    }
  },
  listSqliteFiles: noSqliteSearch,
  readSession: HERMETIC_READS,
}

let seq = 0
/** The grant scan of a lab holding one keyed `jobs` row beside `sql`. */
async function scanOf(sql: string) {
  const file = join(dir, `lab-${++seq}.sqlite`)
  const db = new DatabaseSync(file)
  db.exec(`
    CREATE TABLE jobs (id TEXT PRIMARY KEY, crew TEXT, done BOOLEAN, at DATETIME, level INTEGER);
    INSERT INTO jobs VALUES ('job-nightly', 'Crew_7', 1, '2026-01-02 03:04:05', 7);
    ${sql}`)
  db.close()
  const port = bindLabDbSnapshotPort({
    exec: executor,
    connections: async () => ({
      conns: [{ engine: 'sqlite', container: 'lab-db', file } as const],
      gaps: [],
    }),
  })
  if (port.kind !== 'bound') throw new Error(port.reason)
  const scan = await port.scanGrantRows(0, new AbortController().signal)
  assert.ok(scan.kind === 'complete', JSON.stringify(scan))
  return scan
}

describe('9d5b4aff0: a keyless table sharing a value with another row', () => {
  for (const [name, column, value] of [
    ['a flag', 'enabled BOOLEAN', '1'],
    ['a timestamp', 'at DATETIME', `'2026-01-02 03:04:05'`],
  ] as const)
    it(`TP: ${name} is no join: the table is covered, its rows scanned`, async () => {
      const scan = await scanOf(`
        CREATE TABLE feature_log (label TEXT, ${column});
        INSERT INTO feature_log VALUES ('dark-mode', ${value}), ('beta', ${value});`)
      assert.deepEqual(scan.omittedTables, [])
      assert.equal(scan.rows.filter(r => r.table === 'feature_log').length, 2)
    })

  for (const [name, column, value] of [
    ['a text handle', 'crew TEXT', `'crew-7'`],
    ['an integer, which may be a serial key', 'crew INTEGER', '7'],
  ] as const)
    it(`clean twin: ${name} may be an unwalked join: the table is named uncovered`, async () => {
      const scan = await scanOf(`
        CREATE TABLE crew_members (member TEXT, active BOOLEAN, ${column});
        INSERT INTO crew_members VALUES ('user-1', 1, ${value});`)
      assert.deepEqual(scan.omittedTables, [{ table: 'crew_members', reason: 'no_primary_key' }])
      assert.ok(scan.rows.every(r => r.table !== 'crew_members'))
    })
})
