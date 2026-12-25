/**
 * Attach fork user (hermetic, < 3s, scripted engine edge + the real router, supervisor and universe pool): the fork's
 * `--user` is derived from the primary's own uid:gid.
 *
 * - `uid > 0`, `gid === 0` (a non-root image in the root group) keeps its owner uid as `<uid>:65532`, whether the ids
 *   come from a numeric `Config.User` or from `id -u` / `id -g`.
 * - `uid > 0`, `gid > 0` rides unchanged; `uid === 0` is root whatever its gid (the default lab user, and
 *   `sqlite_root_owned` over a SQLite file).
 * - The sandbox rule admits `<uid>:65532` and still refuses a zero uid or a zero gid.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import type { TestContext } from 'node:test'
import { DEFAULT_UNPRIVILEGED_LAB_USER } from '../src/server/lab-proxy.ts'
import type { DockerRunner } from '../src/server/lab-proxy.ts'
import { ContainerSupervisor } from '../src/server/lab-runner.ts'
import type { DbConnection } from '../src/server/runtime/lab/db-plant.ts'
import { AttachLabForks } from '../src/server/runtime/lab/lab-fork-adapter-attach.ts'
import { createLabUniversePort } from '../src/server/runtime/lab/lab-universe-pool.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import { fromTest, listenDisposable } from './helpers/disposable.ts'
import { loopbackApp, withForkIngress } from './helpers/fork-ingress-engine.ts'
import { flagValues, pgForkEngine } from './helpers/pg-fork-server-engine.ts'
import { S0Ledger } from '../src/server/runtime/lab/lab-s0-forkability.ts'
import { HERMETIC_READS } from './helpers/hermetic-db-reads.ts'

const ORIGIN = 'http://127.0.0.1:18080'
const PRIMARY_ID = 'a'.repeat(64)
const DB_ID = 'b'.repeat(64)
const LIVE_PG: DbConnection = {
  engine: 'postgres',
  container: DB_ID,
  user: 'app',
  database: 'appdb',
  auth: { kind: 'container_local' },
}
const LIVE_SQLITE: DbConnection = { engine: 'sqlite', container: PRIMARY_ID, file: '/data/app.db' }

interface PrimaryIds {
  /** The primary's `Config.User`. */
  readonly configured: string
  /** What `id -u` / `id -g` answer inside the primary. */
  readonly uid: number
  readonly gid: number
}

/** Fork the primary once through the real router; returns the outcome and the fork container's `docker run` argv. */
async function forkPrimary(t: TestContext, ids: PrimaryIds, live: DbConnection) {
  const { port } = await listenDisposable(t, (_req, res) => res.end('ok'))
  const pg = pgForkEngine({
    network: 'app-a_backend',
    servers: [{ container: DB_ID, aliases: ['db'] }],
    peers: [],
  })
  const calls: string[][] = []
  const engineCli: DockerRunner = async args => {
    calls.push([...args])
    const answered = pg.answer(args)
    if (answered !== undefined) return answered
    const [verb, , , , format] = args
    const published = (hostPort: string) => ({
      '3000/tcp': [{ HostIp: '127.0.0.1', HostPort: hostPort }],
    })
    if (verb === 'ps') return `${PRIMARY_ID}\n${DB_ID}\n`
    if (verb === 'exec' && args.at(-1) === '-u') return `${ids.uid}\n`
    if (verb === 'exec' && args.at(-1) === '-g') return `${ids.gid}\n`
    if (verb === 'inspect' && format?.startsWith('[{{json .Id}}')) {
      const labels = { 'com.docker.compose.project': 'app-a' }
      return [
        JSON.stringify([PRIMARY_ID, published('18080'), labels]),
        JSON.stringify([DB_ID, { '5432/tcp': null }, labels]),
      ].join('\n')
    }
    if (verb === 'inspect' && format === '{{json .}}')
      return JSON.stringify({
        Id: PRIMARY_ID,
        Name: '/app-a-web-1',
        State: { Status: 'running', Running: true },
        Image: `sha256:${'c'.repeat(64)}`,
        Config: {
          Env: ['DATABASE_URL=postgres://app:pw@db:5432/appdb'],
          Cmd: ['node', 'server.js'],
          Entrypoint: [],
          User: ids.configured,
          WorkingDir: '/srv/app',
        },
        Mounts: [],
        NetworkSettings: { Ports: published('18080'), Networks: { 'app-a_backend': {} } },
      })
    if (verb === 'inspect' && format === '{{json .NetworkSettings.Networks}}')
      return JSON.stringify({ 'app-a_backend': {} })
    return ''
  }
  const { docker } = withForkIngress(fromTest(t), engineCli, loopbackApp(port))
  const stateDir = mkdtempSync(join(tmpdir(), 'kuid-'))
  t.after(() => rmSync(stateDir, { recursive: true, force: true }))
  const universe = createLabUniversePort({ standby: 1 })
  t.after(() => universe.disposeAll())
  // A named value, not an inline literal: `fsSentinelFor` (no armed FS sentinel) is a dep only once the router takes one.
  const deps = {
    watchForkSensors: async () => async () => undefined,
    docker,
    exec: {
      run: (argv: readonly string[], signal: AbortSignal) => docker([...argv], signal),
      readSession: HERMETIC_READS,
    },
    discover: async () => ({ kind: 'discovered' as const, conns: [live] }),
    supervisor: new ContainerSupervisor({ docker, stateDir, ownerPid: process.pid }),
    s0: new S0Ledger(),
    universe,
    healthTimeoutMs: 3_000,
    relayImage: { kind: 'lab_proxy_default' as const },
    fsSentinelFor: () => undefined,
    env: {},
  }
  const router = new AttachLabForks(deps)
  const outcome = await router.portFor('run-user', ORIGIN).fork(AbortSignal.timeout(4_000))
  await router.disposeRun('run-user')
  const run = calls.find(
    a => a[0] === 'run' && flagValues(a, '--name').some(n => n.startsWith('kovo-lab-fork-')),
  )
  return { outcome, run }
}

const CASES: readonly (PrimaryIds & { readonly user: string })[] = [
  { configured: '1001:0', uid: 1001, gid: 0, user: '1001:65532' },
  { configured: 'app', uid: 1001, gid: 0, user: '1001:65532' },
  { configured: '1001', uid: 1001, gid: 0, user: '1001:65532' },
  { configured: '1000:1000', uid: 1000, gid: 1000, user: '1000:1000' },
  { configured: 'app', uid: 1000, gid: 2000, user: '1000:2000' },
  { configured: '', uid: 0, gid: 0, user: DEFAULT_UNPRIVILEGED_LAB_USER },
  { configured: '0:1000', uid: 0, gid: 1000, user: DEFAULT_UNPRIVILEGED_LAB_USER },
]

for (const { user, ...ids } of CASES)
  test(`a primary User=${JSON.stringify(ids.configured)} (${ids.uid}:${ids.gid}) forks as ${user}`, async t => {
    const { outcome, run } = await forkPrimary(t, ids, LIVE_PG)
    assert.equal(outcome.kind, 'forked', JSON.stringify(outcome))
    assert.ok(run)
    assert.deepEqual(flagValues(run, '--user'), [user])
    // The sandbox rule admits this exact argv, and refuses it once either id is 0.
    const as = (value: string) => run.map((a, i) => (run[i - 1] === '--user' ? value : a))
    assertSandboxRuleArgv(run, 'lab')
    for (const refused of ['1001:0', '0:65532', '0:0'])
      assert.throws(() => assertSandboxRuleArgv(as(refused), 'lab'), /resolves to uid\/gid 0/)
  })

test('a uid 0 primary is root whatever its gid: its SQLite file is never forked', async t => {
  for (const ids of [
    { configured: '0:0', uid: 0, gid: 0 },
    { configured: '0:1000', uid: 0, gid: 1000 },
  ]) {
    const { outcome, run } = await forkPrimary(t, ids, LIVE_SQLITE)
    assert.deepEqual(outcome, { kind: 'unavailable', reason: 'sqlite_root_owned' })
    assert.equal(run, undefined, 'nothing launched')
  }
})
