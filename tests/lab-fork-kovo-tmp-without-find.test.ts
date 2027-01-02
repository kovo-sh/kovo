/**
 * The `/tmp` that Kovo mounts in memory on every lab container it boots is no folder the app declared. A lab whose app image ships
 * no `find` (a distroless or scratch image) and keeps its data in Postgres has no SQLite file anywhere, so its forks have to be
 * attested. Clean twins: a folder in memory that the lab adds for the service itself, or a setting that names a SQLite file in
 * memory, is still a gap that refuses the fork. Hermetic: a scripted engine whose `inspect` answers with the tmpfs targets of the
 * real `docker run` argv.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type { TestContext } from 'node:test'
import { labRunIds } from '../src/server/core/ids/lab-ids.ts'
import type { DbPlantExecutor } from '../src/server/runtime/lab/db-plant.ts'
import { discoverLabForkLiveDbs } from '../src/server/runtime/lab/lab-fork-universe-discovery.ts'
import { buildLabContainerRunArgs } from '../src/server/runtime/lab/lab-proxy-container-args.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import { HERMETIC_READS } from './helpers/hermetic-db-reads.ts'
import { searchExited, sqliteFiles } from './helpers/sqlite-archives.ts'

const APP = 'kovo-lab-app-0011aabbcc'
const DB = 'kovo-lab-db-0011aabbcc'
const DATABASE_URL = 'postgres://app:lab-app-pw@db:5432/appdb'

interface AppService {
  readonly databaseUrl?: string
  /** `--tmpfs` specs beside the `/tmp` that every lab container gets. */
  readonly writableTmpfs?: string[]
}

/** `HostConfig.Tmpfs` of a container that Kovo boots: the engine keeps each `--tmpfs target:options` as an entry. */
function bootedTmpfs(serviceName: string, writableTmpfs: string[]): Record<string, string> {
  const argv = buildLabContainerRunArgs({
    ...{ containerName: `kovo-lab-${serviceName}-0011aabbcc`, networkName: 'kovo-lab-run-a' },
    ...{ runId: 'run-a', serviceName, imageName: 'app-a:lab', cmd: [], internalPort: 8080 },
    ...{ mountArgs: [], env: {}, extraEnv: {}, memoryLimit: '512m', cpus: '1', pidsLimit: 256 },
    ...{ user: '1000:1000', writableTmpfs, networkIdentity: { kind: 'service_aliases' } },
    extraLabels: { 'dev.kovo.owner-pid': '4242' },
    resolver: { kind: 'engine_internal', reason: 'sinkhole_not_bound' },
  })
  const specs = argv.filter((_, at) => argv[at - 1] === '--tmpfs')
  return Object.fromEntries(
    specs.map(spec => [spec.slice(0, spec.indexOf(':')), spec.slice(spec.indexOf(':') + 1)]),
  )
}

/** What a fork learns of a booted lab: an app image without any program of its own, beside a Postgres server. */
async function forkDiscovery(t: TestContext, app: AppService) {
  t.mock.method(console, 'warn', () => undefined)
  const { databaseUrl = DATABASE_URL, writableTmpfs = [] } = app
  const env: Readonly<Record<string, readonly string[]>> = {
    [APP]: [`DATABASE_URL=${databaseUrl}`],
    [DB]: ['POSTGRES_USER=app', 'POSTGRES_PASSWORD=lab-app-pw', 'POSTGRES_DB=appdb'],
  }
  const tmpfs = { [APP]: bootedTmpfs('app', writableTmpfs), [DB]: bootedTmpfs('db', []) }
  /** The program of the app's image that `argv` is to run: it ships none. */
  const missing = (argv: readonly string[]): string | null => {
    assertSandboxRuleArgv(argv, 'lab')
    return argv[0] === 'exec' && argv.includes(APP)
      ? `exec: "${argv[2]}": not found in $PATH`
      : null
  }
  const exec: DbPlantExecutor = {
    run: async argv => {
      const gone = missing(argv)
      if (gone !== null) throw new Error(gone)
      if (argv[0] === 'ps') return `${APP} app \n${DB} db \n`
      const id = argv.at(-1) === APP ? APP : DB
      if (argv[0] === 'inspect')
        return JSON.stringify([`/${id}`, env[id], '/app', [], {}, tmpfs[id], 'private'])
      // The one statement a discovery asks the server: its other databases. There are none.
      return argv.includes('psql') ? '' : assert.fail(argv.join(' '))
    },
    // No container of this lab holds a SQLite file.
    listSqliteFiles: async (query, signal) => {
      const gone = missing(query.argv)
      return gone === null ? sqliteFiles([])(query, signal) : searchExited(127, gone)
    },
    readSession: HERMETIC_READS,
  }
  return discoverLabForkLiveDbs(
    exec,
    { kind: 'kovo_lab', labRunId: labRunIds.of('run-a') },
    t.signal,
  )
}

describe('a booted lab whose app image ships no `find`', () => {
  test('TP twin: with its data in Postgres only, the `/tmp` of Kovo itself refuses no fork', async t => {
    assert.deepEqual(Object.keys(bootedTmpfs('app', [])), ['/tmp'], 'Kovo adds it, not the app')
    const fork = await forkDiscovery(t, {})
    assert.equal(fork.kind, 'discovered', JSON.stringify(fork))
    assert.deepEqual(
      fork.kind === 'discovered' &&
        fork.conns.map(conn => [
          conn.engine,
          conn.container,
          conn.engine !== 'sqlite' && conn.database,
        ]),
      [['postgres', DB, 'appdb']],
    )
  })

  test('clean twin: a folder in memory declared for the service still refuses the fork', async t => {
    const fork = await forkDiscovery(t, { writableTmpfs: ['/ram:rw,nosuid,nodev,size=16m'] })
    assert.ok(fork.kind === 'gaps', JSON.stringify(fork))
    assert.equal(fork.reason, 'db_discovery_incomplete')
    assert.ok(
      fork.gaps.some(gap => gap.includes('/ram: in memory, not looked at')),
      fork.gaps.join('; '),
    )
  })

  test('clean twin: a setting that names a SQLite file in that `/tmp` still refuses the fork', async t => {
    const fork = await forkDiscovery(t, { databaseUrl: 'sqlite:////tmp/app.db' })
    assert.ok(fork.kind === 'gaps', JSON.stringify(fork))
    assert.equal(fork.reason, 'db_discovery_incomplete')
    assert.ok(
      fork.gaps.some(gap => gap.includes('DATABASE_URL: a file in memory, not looked at')),
      fork.gaps.join('; '),
    )
  })
})
