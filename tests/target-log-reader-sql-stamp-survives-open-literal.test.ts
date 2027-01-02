/**
 * P1 proof (candidate 12, `sanitizer-erases-timestamp`): a Postgres SQL-channel line whose bound value ends in a
 * backslash (`$1 = 'a\'`) leaves a literal open under the backslash-escape lexer hypothesis. The per-line SQL masker
 * runs BEFORE `stampLines` parses the docker RFC 3339 prefix, so every later physical line is masked from column 0
 * (its stamp included), gets no stamp of its own and inherits the poison line's ns; a cursor poll then drops every newer
 * statement. Control: the same stream without the trailing backslash keeps every stamp and the cursor poll works.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, it } from 'node:test'
import type { DbConnection } from '../src/server/runtime/lab/db-plant.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import {
  createTargetLogReader,
  type TargetLogEngine,
} from '../src/server/runtime/lab/target-log-reader.ts'
import { noSqliteSearch } from './helpers/hermetic-db-reads.ts'
import { idOf } from './helpers/pg-fork-server-engine.ts'

const STATE_DIR = mkdtempSync(join(tmpdir(), 'kovo-log-stamp-'))
after(() => rmSync(STATE_DIR, { recursive: true, force: true }))

const pgConn: DbConnection = {
  engine: 'postgres',
  container: 'db-pg',
  user: 'app',
  database: 'app',
  auth: { kind: 'password_env', password: 'pgpass-Secret-4471' },
}

const isoAt = (ms: number): string => new Date(ms).toISOString()

/** A fake engine serving a Postgres container whose `logs` output is `logLines()` (re-read on every call). */
function pgEngine(logLines: () => readonly string[]): TargetLogEngine {
  return {
    listSqliteFiles: noSqliteSearch,
    run: async argv => {
      assertSandboxRuleArgv(argv, 'lab')
      const cmd =
        argv.find(a => a.startsWith('--command=') && !a.includes("log_statement = 'none'")) ?? ''
      let out = ''
      if (cmd === '--command=SHOW logging_collector') out = 'off\n'
      else if (argv.includes('{{.ID}}')) out = idOf(argv.at(-1) ?? '')
      else if (argv.includes('{{json .Mounts}}')) out = '[]\n'
      else if (argv[0] === 'inspect') out = 'json-file\n'
      else if (argv[0] === 'logs') out = `${logLines().join('\n')}\n`
      const bytes = Buffer.from(out, 'utf8')
      return { bytes, truncated: false, totalBytes: bytes.length }
    },
  }
}

const STAMP_PREFIX = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d+Z /

async function pollAfterAppend(firstValue: string): Promise<{
  readonly first: readonly string[]
  readonly second: readonly string[]
}> {
  const base = Date.now() + 5_000
  const lines = [
    `${isoAt(base)} LOG:  execute <unnamed>: SELECT * FROM acct WHERE note = $1`,
    `${isoAt(base + 1)} DETAIL:  parameters: $1 = '${firstValue}'`,
    `${isoAt(base + 1_000)} LOG:  statement: SELECT 1`,
    `${isoAt(base + 2_000)} LOG:  statement: SELECT 2`,
  ]
  const reader = createTargetLogReader({
    stateDir: STATE_DIR,
    secrets: { runSecrets: () => [], brokerSecrets: () => [], canaryValues: () => [] },
    facts: async () => ({
      serverContainer: 'web',
      dbConnections: [pgConn],
      containerEnvValues: [],
    }),
    engine: pgEngine(() => lines),
  })
  try {
    const first = await reader.read({ source: 'sql' })
    assert.ok(first.available, 'first read available')
    lines.push(`${isoAt(base + 3_000)} LOG:  statement: SELECT 3`)
    const second = await reader.read({ source: 'sql', cursor: first.cursor })
    assert.ok(second.available, 'second read available')
    return { first: first.lines, second: second.lines }
  } finally {
    await reader.dispose()
  }
}

describe('target log reader: SQL-channel stamps survive a literal left open by a trailing backslash', () => {
  it('control: no trailing backslash keeps every stamp and the cursor poll yields the appended line', async () => {
    const { first, second } = await pollAfterAppend('a')
    assert.equal(first.length, 4)
    for (const l of first) assert.match(l, STAMP_PREFIX)
    assert.deepEqual(
      second.map(l => l.replace(STAMP_PREFIX, '')),
      ['LOG:  statement: SELECT 3'],
    )
  })

  it("a bound value ending in a backslash ($1 = 'a\\') leaves later lines stamped and pollable", async () => {
    const { first, second } = await pollAfterAppend('a\\')
    assert.equal(first.length, 4)
    assert.equal(second.length, 1, `cursor poll after an append returned ${JSON.stringify(second)}`)
    for (const l of first)
      assert.match(l, STAMP_PREFIX, `line lost its docker stamp: ${JSON.stringify(l)}`)
    assert.match(second[0]!, STAMP_PREFIX)
  })
})
