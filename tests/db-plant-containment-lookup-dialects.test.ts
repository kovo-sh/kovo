/**
 * `DbPlant.lookupContainingKeys` (the seed-adoption embedded-marker fallback): every engine renders binary,
 * case-sensitive, wildcard-free containment with the value hex-encoded (never a `LIKE` pattern a `_` / `%` in a
 * marker could widen), and a server-engine lookup rides one admitted SANDBOX-RULE argv returning the matched keys.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { createDbPlant } from '../src/server/runtime/lab/db-plant.ts'
import { DRIVERS } from '../src/server/runtime/lab/db-engine/driver.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import { catalogAnswer, rowLines } from './helpers/db-row-stream.ts'
import { HERMETIC_READS, noSqliteSearch } from './helpers/hermetic-db-reads.ts'

const signal = new AbortController().signal
const MARKER = 'kovo_tc_7c1e9a4b2d6f8e0a3c5b7d9f1e2a4c6b'
const HEX = Buffer.from(MARKER).toString('hex')

describe('containment lookup dialects', () => {
  test('each engine renders hex-encoded positional containment, never LIKE', () => {
    const expected = {
      postgres: `strpos(CAST("col" AS text) COLLATE "C", convert_from(decode('${HEX}', 'hex'), 'UTF8')) > 0`,
      mysql: `LOCATE(CAST(X'${HEX}' AS BINARY), CAST(CAST(\`col\` AS CHAR) AS BINARY)) > 0`,
      sqlite:
        `instr(CASE WHEN typeof("col") = 'blob' THEN lower(hex("col")) ELSE CAST("col" AS TEXT) END, ` +
        `CAST(X'${HEX}' AS TEXT)) > 0`,
    } as const
    for (const engine of ['postgres', 'mysql', 'sqlite'] as const) {
      const { sql } = DRIVERS[engine]
      const rendered = sql.contains(sql.column('col', 'text'), MARKER)
      assert.equal(rendered, expected[engine], engine)
      assert.ok(!rendered.toUpperCase().includes(' LIKE ') && !rendered.includes(MARKER), engine)
    }
  })

  test('a postgres containment lookup is one admitted read returning the matched keys', async () => {
    const log: string[] = []
    const plant = createDbPlant(
      {
        engine: 'postgres',
        container: 'lab-pg',
        user: 'app',
        database: 'app',
        auth: { kind: 'password_env', password: 'lab-only' },
      },
      {
        async run(argv) {
          assertSandboxRuleArgv(argv, 'lab')
          const sql = argv.at(-1)!
          log.push(sql)
          const scripted = catalogAnswer('postgres', sql.replace(/^--command=/, ''), {
            columns: [
              { t: 'submissions', c: 'id', ty: 'integer', cls: 'other', fill: 'engine_filled' },
              { t: 'submissions', c: 'file_path', ty: 'text', cls: 'text', fill: 'nullable' },
            ],
            primaryKeys: [{ t: 'submissions', c: 'id', seq: 1 }],
          })
          if (scripted !== null) return scripted
          return rowLines([{ q: 0, c0: '8101' }])
        },
        listSqliteFiles: noSqliteSearch,
        readSession: HERMETIC_READS,
      },
    )
    const req = { table: 'submissions', columns: ['file_path'], values: [MARKER] as const }
    assert.deepEqual(await plant.lookupContainingKeys([req], signal), [
      { kind: 'keys', keys: ['8101'] },
    ])
    const sql = log.at(-1)!
    assert.ok(
      sql.includes(`strpos(CAST("file_path" AS text) COLLATE "C", convert_from(decode('${HEX}'`),
      sql,
    )
  })
})
