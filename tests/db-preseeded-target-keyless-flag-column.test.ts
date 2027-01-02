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

describe('systemic-2174f7eeb9: a multi-valued cell of a keyless table', () => {
  const omitted = async (cell: string, other: string): Promise<string[]> => {
    const scan = await scanOf(`
      CREATE TABLE shares (crews TEXT);
      CREATE TABLE members (id TEXT PRIMARY KEY, crew TEXT);
      INSERT INTO shares VALUES ('${cell}');
      INSERT INTO members VALUES ('member-a', '${other}');`)
    return scan.omittedTables.map(o => o.table)
  }

  for (const [name, cell, other] of [
    ['a JSON list', '["crew-1","crew-2"]', 'crew-1'],
    ['a JSON list of numbers', '[41,42]', '42'],
    ['a number too large for a double', '[9007199254740993]', '9007199254740993'],
    ['an escaped JSON entry', String.raw`["crew\u002d1x","b"]`, 'crew-1x'],
    ['a nested JSON value', '{"crews":[{"ref":"crew-1"}]}', 'crew-1'],
    ['a JSON property name', '{"ops":"editor"}', 'ops'],
    ['an array literal', '{crew-1,"crew-2"}', 'crew-2'],
    ['a comma list, spelled otherwise', 'Crew_1, Crew_2', 'crew-2'],
    ['a list of pairs', 'ops:editor,infra:viewer', 'infra'],
    ['a path', '/crew-1/crew-2/', 'crew-2'],
    ['a spaced list', 'crew-1 crew-2', 'crew-2'],
    ['two lists sharing one entry', '["crew-1","crew-2"]', 'crew-2,crew-3'],
    ['a single value the other row lists', 'crew-1', '["crew-1","crew-3"]'],
  ] as const)
    it(`clean twin: ${name} may be an unwalked join: the table is named uncovered`, async () => {
      assert.deepEqual(await omitted(cell, other), ['shares'])
    })

  for (const [name, cell, other] of [
    ['a longer neighbour of an entry', '["crew-1","crew-2"]', 'crew-10'],
    [
      'property names and flags two JSON cells share',
      '{"on":true,"ref":"a"}',
      '{"on":true,"ref":"b"}',
    ],
    ['a word of prose', 'Plan saved by mail', 'plan'],
    [
      "an entry spelling a keyed row's key, which the walk reaches",
      '["job-nightly","x"]',
      'job-nightly',
    ],
  ] as const)
    it(`TP: ${name} is no unwalked join: the table is covered`, async () => {
      assert.deepEqual(await omitted(cell, other), [])
    })
})

describe('systemic-01df1118af: a keyless table joined by a name in a script without letter case', () => {
  /** The omitted tables of a lab whose keyless `shares` says `crew`, beside a `members` row saying `other`. */
  const omitted = async (
    crew: string,
    other: string,
    members = 'id TEXT PRIMARY KEY, crew TEXT',
  ) => {
    const scan = await scanOf(`
      CREATE TABLE shares (crew TEXT);
      CREATE TABLE members (${members});
      INSERT INTO shares VALUES ('${crew}');
      INSERT INTO members VALUES ('member-a', '${other}');`)
    return scan.omittedTables.map(o => o.table)
  }

  for (const [name, crew, other] of [
    ['Chinese', '営業部', '営業部'],
    ['Arabic', 'المبيعات', 'المبيعات'],
    ['Hebrew', 'מכירות', 'מכירות'],
    ['Thai', 'ฝ่ายขาย', 'ฝ่ายขาย'],
    ['one entry of a JSON list', '["営業部","開発部"]', '開発部'],
    ['another separator', '営業 部', '営業-部'],
    ['another width', 'ﾁｰﾑ１', 'チーム1'],
    ['a decomposed spelling', 'が班'.normalize('NFD'), 'が班'],
    ['a pictograph alone', '🚀', '🚀'],
  ] as const)
    it(`clean twin: ${name} may be an unwalked join: the table is named uncovered`, async () => {
      assert.deepEqual(await omitted(crew, other), ['shares'])
    })

  it("clean twin: a keyed row's own key the kernel's matcher cannot read is not walked", async () => {
    const keyed = await omitted('営業部', '営業部', 'member TEXT, crew TEXT PRIMARY KEY')
    assert.deepEqual(keyed, ['shares'])
  })

  for (const [name, crew, other] of [
    ['another name', '営業部', '開発部'],
    ['another name with the same digit', '営業1', '開発1'],
    ['another pictograph', '🚀', '🎯'],
    ['a placeholder dash', '-', '-'],
    ['an empty list', '[]', '[]'],
  ] as const)
    it(`TP: ${name} is no join: the table is covered`, async () => {
      assert.deepEqual(await omitted(crew, other), [])
    })
})
