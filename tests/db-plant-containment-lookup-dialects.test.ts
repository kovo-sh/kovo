/**
 * `DbPlant.lookupContainingKeys` (the seed-adoption embedded-marker fallback): every engine renders binary,
 * case-sensitive, wildcard-free containment with the value hex-encoded (never a `LIKE` pattern a `_` / `%` in a
 * marker could widen), and a server-engine lookup rides one admitted SANDBOX-RULE argv returning the matched keys.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { createDbPlant } from '../src/server/runtime/lab/db-plant.ts'
import { dialectOf } from '../src/server/runtime/lab/db-plant-dialects.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'

const signal = new AbortController().signal
const MARKER = 'kovo_tc_7c1e9a4b2d6f8e0a3c5b7d9f1e2a4c6b'
const HEX = Buffer.from(MARKER).toString('hex')

describe('containment lookup dialects', () => {
  test('each engine renders hex-encoded positional containment, never LIKE', () => {
    const expected = {
      postgres: `strpos(CAST(col AS text) COLLATE "C", convert_from(decode('${HEX}', 'hex'), 'UTF8')) > 0`,
      mysql: `LOCATE(CAST(X'${HEX}' AS BINARY), CAST(CAST(col AS CHAR) AS BINARY)) > 0`,
      sqlite:
        "instr(CASE WHEN typeof(col) = 'blob' THEN lower(hex(col)) ELSE CAST(col AS TEXT) END, " +
        `CAST(X'${HEX}' AS TEXT)) > 0`,
    } as const
    for (const [engine, sql] of Object.entries(expected)) {
      const rendered = dialectOf(engine as keyof typeof expected).contains('col', MARKER)
      assert.equal(rendered, sql, engine)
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
          if (sql.includes("contype = 'f'")) return '[]'
          if (sql.includes('pg_index')) return '[]'
          if (sql.includes("contype = 'p'"))
            return JSON.stringify([{ t: 'submissions', c: 'id', seq: 1 }])
          if (sql.includes('information_schema.columns'))
            return JSON.stringify([
              {
                t: 'submissions',
                c: 'id',
                ty: 'integer',
                len: null,
                cls: 'other',
                fill: 'engine_filled',
              },
              {
                t: 'submissions',
                c: 'file_path',
                ty: 'text',
                len: null,
                cls: 'text',
                fill: 'nullable',
              },
            ])
          return JSON.stringify([{ q: 0, c0: '8101' }])
        },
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
