/**
 * The SQLite helper probe of a container whose data directory only its own non-root user may search (`0700`): the
 * default `nobody` probe is refused, so the ladder probes once more as the container's `Config.User` and keeps an
 * identity that can still reach the file. The engine is scripted; every argv passes the real SANDBOX-RULE first.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { DbPlantExecutor } from '../src/server/runtime/lab/db-plant.ts'
import {
  helperUserOf,
  sqliteClientProbeArgv,
} from '../src/server/runtime/lab/db-plant-sqlite-client.ts'
import { resolveSqliteClient } from '../src/server/runtime/lab/lab-db-discovery.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import { HERMETIC_READS, noSqliteSearch } from './helpers/hermetic-db-reads.ts'

const conn = { engine: 'sqlite', container: 'app', file: '/data/app.db' } as const
const NOBODY = '65534:65534'
const APP = '65532:65532'
const DENIED = "PermissionError: [Errno 13] Permission denied: '/data/app.db'"
const userOf = (argv: readonly string[]): string => argv[argv.indexOf('--user') + 1]!

/** No in-container client; the helper's `stat` prints `owners[user]`, and is refused for any other user. */
async function resolved(owners: Readonly<Record<string, string>>, configUser: string | Error) {
  const inspects: string[][] = []
  const probedAs: string[] = []
  const exec: DbPlantExecutor = {
    async run(argv) {
      assertSandboxRuleArgv(argv, 'lab')
      if (argv[0] === 'exec') throw new Error('executable file not found')
      if (argv[0] === 'inspect') {
        inspects.push([...argv])
        if (configUser instanceof Error) throw configUser
        return `${configUser}\n`
      }
      assert.equal(argv[0], 'run')
      probedAs.push(userOf(argv))
      const owner = owners[userOf(argv)]
      if (owner === undefined) throw new Error(DENIED)
      return `${owner}\n`
    },
    listSqliteFiles: noSqliteSearch,
    readSession: HERMETIC_READS,
  }
  const resolution = await resolveSqliteClient(conn, exec, new AbortController().signal)
  return { resolution, inspects, probedAs }
}

describe('the SQLite helper identity', () => {
  it('maps each root id on its own and keeps every non-root one', () => {
    assert.equal(helperUserOf('0:1000'), '65534:1000')
    assert.equal(helperUserOf('1000:1000'), '1000:1000')
    assert.equal(helperUserOf('1000:0'), '1000:65534')
    assert.equal(helperUserOf('0:0'), NOBODY)
  })

  it('probes as nobody by default and as a given user on request, both admitted', () => {
    for (const [argv, user] of [
      [sqliteClientProbeArgv(conn, 'helper_container'), NOBODY],
      [sqliteClientProbeArgv(conn, 'helper_container', APP), APP],
    ] as const) {
      assert.equal(userOf(argv), user)
      assert.equal(assertSandboxRuleArgv(argv, 'lab'), 'run')
    }
  })
})

describe('the SQLite helper probe retry', () => {
  it('never inspects the container when the default probe succeeds', async () => {
    const { resolution, inspects, probedAs } = await resolved({ [NOBODY]: '1000:1000' }, APP)
    assert.deepEqual(resolution.kind === 'client' && resolution.client, {
      kind: 'helper_container',
      user: '1000:1000',
    })
    assert.deepEqual(inspects, [])
    assert.deepEqual(probedAs, [NOBODY])
  })

  for (const [what, owner, user] of [
    ['the container user', APP, APP],
    ['root', '0:0', APP],
    ['root with a non-root group', '0:1000', APP],
    ['another user', '1000:1000', APP],
    ['the container uid in another group', '65532:1000', '65532:1000'],
  ] as const)
    it(`retries as Config.User and runs as ${user} for a file owned by ${what}`, async () => {
      const { resolution, inspects, probedAs } = await resolved({ [APP]: owner }, APP)
      assert.deepEqual(resolution.kind === 'client' && resolution.client, {
        kind: 'helper_container',
        user,
      })
      assert.deepEqual(resolution.probes.at(-1), { rung: 'helper_container', code: 'available' })
      assert.deepEqual(inspects, [
        ['inspect', '--type', 'container', '--format', '{{.Config.User}}', 'app'],
      ])
      assert.deepEqual(probedAs, [NOBODY, APP])
    })

  for (const configUser of ['0:0', '', 'nonroot', 'app:app', NOBODY])
    it(`keeps the original failure for Config.User ${JSON.stringify(configUser)}`, async () => {
      const { resolution, probedAs } = await resolved({}, configUser)
      assert.equal(resolution.kind, 'no_sqlite_client')
      assert.deepEqual(resolution.probes.at(-1), {
        rung: 'helper_container',
        code: 'absent',
        detail: DENIED,
      })
      assert.deepEqual(probedAs, [NOBODY], 'no second probe')
    })

  it('reports both failures when the inspect or the retried probe fails', async () => {
    for (const [owners, configUser, why] of [
      [{}, new Error('no such container'), 'no such container'],
      [{}, APP, DENIED],
      [{ [APP]: 'app:app' }, APP, 'probe printed no numeric owner (app:app)'],
    ] as const) {
      const { resolution } = await resolved(owners, configUser)
      assert.equal(resolution.kind, 'no_sqlite_client')
      assert.deepEqual(resolution.probes.at(-1), {
        rung: 'helper_container',
        code: 'absent',
        detail: `${DENIED}; container-user retry: ${why}`,
      })
    }
  })
})
