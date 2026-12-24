/**
 * `kovo-graph sql` is a host builtin served to sandboxed workers: a worker-steered query (unbounded recursive CTE,
 * huge result) must fail closed at the registered time / byte ceilings instead of blocking the host event loop or
 * growing host memory without bound. The env overrides only lower the ceilings, so the test runs in well under 5s.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { after, before, describe, it } from 'node:test'
import { runCodeGraphQuery } from '../src/server/discovery/code-graph/index.ts'
import { spawnDisposable } from '../src/server/runtime/disposable-handles.ts'

const OPTS = {
  json: false,
  tier: 'any',
  depth: { kind: 'command_default' },
  up: false,
  without: null,
  stdin: '',
  spawnChild: spawnDisposable,
} as const

/** The ceilings are read when the query starts, so restoring the env once `fn` returned its promise is enough. */
const withEnv = <T>(env: Record<string, string>, fn: () => T): T => {
  const prev = Object.fromEntries(Object.keys(env).map(k => [k, process.env[k]]))
  Object.assign(process.env, env)
  try {
    return fn()
  } finally {
    for (const [k, v] of Object.entries(prev)) {
      if (v === undefined) delete process.env[k]
      else process.env[k] = v
    }
  }
}

describe('kovo-graph sql runs out of process under registered ceilings', () => {
  let dir = ''
  let dbPath = ''
  before(() => {
    dir = mkdtempSync(join(tmpdir(), 'kovo-graph-sql-'))
    dbPath = join(dir, 'g.sqlite')
    const db = new DatabaseSync(dbPath)
    db.exec(
      "CREATE TABLE meta(key TEXT, value TEXT); INSERT INTO meta VALUES ('root', '/nonexistent')",
    )
    db.close()
  })
  after(() => rmSync(dir, { recursive: true, force: true }))

  it('answers a bounded query (text and JSONL)', async () => {
    const q = "SELECT 1 AS a, 'x' AS b UNION ALL SELECT 2, ''"
    assert.deepEqual(await runCodeGraphQuery(dbPath, ['sql', q], OPTS), {
      code: 0,
      stdout: ['1\tx', '2\t'],
      stderr: [],
    })
    const json = await runCodeGraphQuery(dbPath, ['sql', q], { ...OPTS, json: true })
    assert.deepEqual(
      json.stdout.map(l => JSON.parse(l)),
      [
        { a: 1, b: 'x' },
        { a: 2, b: '' },
      ],
    )
  })

  it('kills an unbounded recursive CTE at the time ceiling and returns control to the host', async () => {
    const q =
      'WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM c) SELECT count(*) FROM c'
    const r = await withEnv({ KOVO_CODE_GRAPH_SQL_TIMEOUT_MS: '500' }, () =>
      runCodeGraphQuery(dbPath, ['sql', q], OPTS),
    )
    assert.equal(r.code, 1)
    assert.deepEqual(r.stdout, [])
    assert.match(r.stderr.join('\n'), /sql aborted: query exceeded the time ceiling 500 ms/)
  })

  it('kills an unbounded result at the output ceiling instead of buffering every row', async () => {
    const q =
      "WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM c) SELECT printf('%.1000c', 'a') FROM c"
    const r = await withEnv({ KOVO_CODE_GRAPH_SQL_MAX_OUTPUT_BYTES: '65536' }, () =>
      runCodeGraphQuery(dbPath, ['sql', q], OPTS),
    )
    assert.equal(r.code, 1)
    assert.deepEqual(r.stdout, [])
    assert.match(r.stderr.join('\n'), /sql aborted: query exceeded the output ceiling 65536 bytes/)
  })

  it('keeps ATTACH denied and reports SQL errors with the schema hint', async () => {
    const r = await runCodeGraphQuery(dbPath, ['sql', `ATTACH '${dbPath}' AS other`], OPTS)
    assert.equal(r.code, 1)
    assert.match(r.stderr[0] ?? '', /^kovo-graph sql error: .*not authorized/)
    assert.match(r.stderr.join('\n'), /^schema: /m)
  })
})
