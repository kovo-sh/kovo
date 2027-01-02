/**
 * Attach fork (hermetic, < 5s, scripted engine edge + real `ContainerSupervisor`): a ROOT primary on Postgres with a
 * writable named app volume (`/app/uploads`) must still fork.
 *
 * Its fork and every copy helper run as an unprivileged user (`65532:65532`) with `--cap-drop ALL`. A fresh engine volume
 * takes its owner from the path it is first mounted at, so such a helper can only fill one mounted where its image is
 * writable for it. The scripted engine below enforces that rule on every copy helper (live Docker 29 answers `cp:
 * preserving times for '<target>/.': Operation not permitted`, exit 1): a clone mounted at the app's own path fails here.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import type { TestContext } from 'node:test'
import type { DockerRunner } from '../src/server/lab-proxy.ts'
import { ContainerSupervisor } from '../src/server/lab-runner.ts'
import type { DbConnection } from '../src/server/runtime/lab/db-plant.ts'
import { S0Ledger } from '../src/server/runtime/lab/lab-s0-forkability.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import { fromTest, listenDisposable } from './helpers/disposable.ts'
import { FRESH_STATE, hostAttachForks } from './helpers/fork-db-ports.ts'
import { loopbackApp, withForkIngress } from './helpers/fork-ingress-engine.ts'
import { HERMETIC_READS, noSqliteSearch } from './helpers/hermetic-db-reads.ts'
import { flagValues, pgForkEngine } from './helpers/pg-fork-server-engine.ts'
import { unwatchedForks } from './helpers/fork-sensor-watch.ts'

const ORIGIN = 'http://127.0.0.1:18080'
const PRIMARY_ID = 'a'.repeat(64)
const DB_ID = 'b'.repeat(64)
const IMAGE = `sha256:${'c'.repeat(64)}`
/** Who a uid 0 primary's fork, and each copy made for it, runs as. */
const FORK_USER = '65532:65532'
const LIVE_PG: DbConnection = {
  engine: 'postgres',
  container: DB_ID,
  user: 'app',
  database: 'appdb',
  auth: { kind: 'container_local' },
}

const nameOf = (argv: readonly string[]): string | undefined =>
  argv.includes('--name') ? argv[argv.indexOf('--name') + 1] : undefined

/** Where a fresh volume is seeded writable for a helper's user: any image's `/tmp`, the Postgres image's data dir. */
const WRITABLE_SEEDS = new Set(['/tmp', '/var/lib/postgresql/data'])
const fieldOf = (mount: string, key: string): string | undefined =>
  mount
    .split(',')
    .find(field => field.startsWith(`${key}=`))
    ?.slice(key.length + 1)
const isCopyHelper = (argv: readonly string[]): boolean =>
  argv[0] === 'run' && (nameOf(argv) ?? '').startsWith('kovo-lab-volclone-')

/** Engine rule: an unprivileged helper may not fill a fresh volume mounted where its image's path is root-owned. */
function cloneHelperDenied(args: readonly string[], created: ReadonlySet<string>): boolean {
  if (!isCopyHelper(args)) return false
  const user = flagValues(args, '--user')[0] ?? '0:0'
  const capless = flagValues(args, '--cap-drop').includes('ALL')
  const fillsRootOwned = flagValues(args, '--mount').some(
    m =>
      !m.endsWith(',readonly') &&
      created.has(fieldOf(m, 'source') ?? '') &&
      !WRITABLE_SEEDS.has(fieldOf(m, 'target') ?? ''),
  )
  return !user.startsWith('0:') && capless && fillsRootOwned
}

function fakeEngine(t: TestContext, forkHostPort: number) {
  const calls: string[][] = []
  const created = new Set<string>()
  const pg = pgForkEngine({
    network: 'app-a_backend',
    servers: [{ container: DB_ID, aliases: ['db'] }],
    peers: [],
  })
  const engineCli: DockerRunner = async args => {
    calls.push([...args])
    if (args[0] === 'volume' && args[1] === 'create') created.add(args.at(-1) ?? '')
    if (cloneHelperDenied(args, created))
      throw new Error("cp: preserving times for '/app/uploads/.': Operation not permitted")
    const answered = pg.answer(args)
    if (answered !== undefined) return answered
    const [verb] = args
    const target = args.at(-1) ?? ''
    if (verb === 'ps') return `${PRIMARY_ID}\n${DB_ID}\n`
    if (verb === 'inspect' && args[4]?.startsWith('[{{json .ID}}')) {
      const ports = { '3000/tcp': [{ HostIp: '127.0.0.1', HostPort: '18080' }] }
      const labels = { 'com.docker.compose.project': 'app-a' }
      return [
        JSON.stringify([PRIMARY_ID, ports, labels]),
        JSON.stringify([DB_ID, { '5432/tcp': null }, labels]),
      ].join('\n')
    }
    if (verb === 'inspect' && args[4] === '{{json .}}')
      return JSON.stringify({
        Id: PRIMARY_ID,
        Name: '/app-a-web-1',
        State: { Status: 'running', Running: true },
        Image: IMAGE,
        Config: {
          Env: ['DATABASE_URL=postgres://app:pw@db:5432/appdb'],
          Cmd: ['app-server'],
          Entrypoint: [],
          User: '0:0',
          WorkingDir: '/app',
        },
        HostConfig: {},
        Mounts: [{ Type: 'volume', Name: 'app-a_uploads', Destination: '/app/uploads', RW: true }],
        NetworkSettings: {
          Ports: { '3000/tcp': [{ HostIp: '127.0.0.1', HostPort: '18080' }] },
          Networks: { 'app-a_backend': {} },
        },
      })
    if (verb === 'inspect' && args[4] === '{{json .NetworkSettings.Networks}}')
      return JSON.stringify({ 'app-a_backend': {} })
    if (
      verb === 'inspect' &&
      args.includes('{{json .State}}') &&
      target.startsWith('kovo-lab-fork-')
    )
      return JSON.stringify({ Running: true, Status: 'running', ExitCode: 0, OOMKilled: false })
    if (verb === 'inspect' && args.includes('{{json .Config.Env}}'))
      return JSON.stringify(['DATABASE_URL=postgres://app:pw@db:5432/appdb'])
    return ''
  }
  const { docker } = withForkIngress(fromTest(t), engineCli, loopbackApp(forkHostPort))
  return { calls, docker, pg }
}

test('a root Postgres primary with a writable named app volume still forks', async t => {
  const healthPort = (
    await listenDisposable(t, (_req, res) => {
      res.statusCode = 200
      res.end()
    })
  ).port
  const engine = fakeEngine(t, healthPort)
  const stateDir = mkdtempSync(join(tmpdir(), 'krr-'))
  t.after(() => rmSync(stateDir, { recursive: true, force: true }))
  const supervisor = new ContainerSupervisor({
    docker: engine.docker,
    stateDir,
    ownerPid: process.pid,
  })
  const router = hostAttachForks({
    watchForkSensors: unwatchedForks,
    s0: new S0Ledger(),
    docker: engine.docker,
    exec: {
      run: (argv, signal) => engine.docker([...argv], signal),
      listSqliteFiles: noSqliteSearch,
      readSession: HERMETIC_READS,
    },
    discover: async () => ({ kind: 'discovered', conns: [LIVE_PG] }),
    supervisor,
    healthTimeoutMs: 3_000,
    fsSentinelFor: () => undefined,
    relayImage: { kind: 'lab_proxy_default' },
    env: {},
  })
  t.after(() => router.disposeRun('run-root'))

  const outcome = await router
    .portFor('run-root', ORIGIN)
    .fork(AbortSignal.timeout(4_000), FRESH_STATE)
  assert.equal(outcome.kind, 'forked', JSON.stringify(outcome))
  if (outcome.kind !== 'forked') return

  /** The unprivileged helper that copied `source`, and the volume it filled. */
  const copyOf = (source: string) => {
    const helper = engine.calls.find(
      a =>
        isCopyHelper(a) &&
        flagValues(a, '--mount').includes(`${source},target=/kovo-baseline,readonly`),
    )
    assert.ok(helper, `a clone helper copied ${source}`)
    assertSandboxRuleArgv(helper, 'lab')
    assert.deepEqual(flagValues(helper, '--user'), [FORK_USER])
    return fieldOf(flagValues(helper, '--mount')[1] ?? '', 'source') ?? ''
  }
  const s0 = copyOf('type=volume,source=app-a_uploads')
  const own = copyOf(`type=volume,source=${s0},volume-subpath=kovo-clone`)
  const run = engine.calls.find(
    a => a[0] === 'run' && (nameOf(a) ?? '').startsWith('kovo-lab-fork-'),
  )
  assert.ok(run, 'the fork container was launched')
  assertSandboxRuleArgv(run, 'lab')
  assert.deepEqual(flagValues(run, '--user'), [FORK_USER])
  assert.deepEqual(flagValues(run, '--mount'), [
    `type=volume,source=${own},target=/app/uploads,volume-subpath=kovo-clone`,
  ])

  await outcome.fork.dispose()
  await router.disposeRun('run-root')
  assert.deepEqual([...engine.pg.removedVolumes].sort(), [...engine.pg.volumes].sort())
})
