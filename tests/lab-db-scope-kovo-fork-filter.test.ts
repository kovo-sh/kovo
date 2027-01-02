/**
 * A booted run's forks, their cloned DB servers and Kovo's own sidecars carry the run's label as its live services do.
 * Its DB discovery reads the live services only: a clone read as a live DB would pass a fork's rows off as the app's.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'

import { labRunIds } from '../src/server/core/ids/lab-ids.ts'
import type { DbPlantExecutor } from '../src/server/runtime/lab/db-plant.ts'
import { discoverKovoLabDbConnections } from '../src/server/runtime/lab/lab-db-scope-kovo.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import { HERMETIC_READS } from './helpers/hermetic-db-reads.ts'
import { sqliteFiles } from './helpers/sqlite-archives.ts'

const RUN = 'run-a'

interface Listed {
  readonly id: string
  readonly service: string
  readonly role: string
}

const LIVE: readonly Listed[] = [
  { id: 'live-app', service: 'app', role: '' },
  { id: 'live-db', service: 'db', role: '' },
]
const KOVO_OWN: readonly Listed[] = [
  // A fork repeats its service's launch, so it names the service too: only its role tells it from the live one.
  { id: 'fork-of-app', service: 'app', role: 'fork' },
  { id: 'fork-of-db', service: 'db', role: 'fork-pg' },
  ...['fork', 'fork-pg', 'fork-mysql', 'pg-s0', 'mysql-s0', 'db-tap', 'net-sinkhole', 'proxy'].map(
    role => ({ id: `own-${role}`, service: '', role }),
  ),
  { id: 'own-sqlite-helper', service: '', role: 'sqlite-helper' },
  { id: 'unnamed', service: '', role: '' },
]

/** An engine whose every container would answer as a Postgres server, so one let through shows as a connection. */
function engine(containers: readonly Listed[]) {
  const inspected: string[] = []
  const exec: DbPlantExecutor = {
    async run(argv) {
      assertSandboxRuleArgv(argv, 'lab')
      if (argv[0] === 'ps') {
        assert.ok(argv.includes(`label=dev.kovo.run=${RUN}`))
        const format = argv[argv.indexOf('--format') + 1]!
        return containers
          .map(c =>
            format
              .replace('{{.ID}}', c.id)
              .replace('{{.Label "dev.kovo.service"}}', c.service)
              .replace('{{.Label "dev.kovo.role"}}', c.role),
          )
          .join('\n')
      }
      if (argv[0] !== 'inspect') return assert.fail(argv.join(' '))
      const id = argv.at(-1)!
      inspected.push(id)
      const env = ['POSTGRES_USER=app', 'POSTGRES_PASSWORD=lab-pw', 'POSTGRES_DB=app']
      return JSON.stringify([`/${id}`, env, '/srv', [], {}, null, 'private'])
    },
    listSqliteFiles: sqliteFiles([]),
    readSession: HERMETIC_READS,
  }
  return { exec, inspected }
}

const discover = (exec: DbPlantExecutor, signal: AbortSignal) =>
  discoverKovoLabDbConnections(
    exec,
    { kind: 'kovo_lab', labRunId: labRunIds.of(RUN) },
    signal,
    new Set(),
  )

test('only the live services are inspected, whatever runs beside them', async t => {
  const { exec, inspected } = engine([...KOVO_OWN, ...LIVE])
  const found = await discover(exec, t.signal)
  assert.deepEqual(inspected, ['live-app', 'live-db'])
  assert.deepEqual(
    found.conns.map(c => c.container),
    ['live-app', 'live-db'],
  )
  assert.deepEqual(found, await discover(engine(LIVE).exec, t.signal), 'as if no fork ran')
})

test('a run with no live service left discovers nothing, never a clone', async t => {
  const { exec, inspected } = engine(KOVO_OWN)
  assert.deepEqual(await discover(exec, t.signal), { conns: [], gaps: [] })
  assert.deepEqual(inspected, [])
})
