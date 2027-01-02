/**
 * Attach fork (hermetic, < 5s, scripted engine edge + real `ContainerSupervisor`): a primary's private writable state
 * and its tmpfs survive into the fork, and a fork whose container exits while booting fails at once.
 *
 * - Every named volume of the primary (`/app/var`: cache / sessions) is cloned write-ahead into a per-fork
 *   labelled volume (copied read-only from the live volume, as the fork user) and mounted with the
 *   primary's own access; the live volume is never mounted. A host bind (`/app/config`) is cloned likewise. A read-only
 *   volume no container writes (`/app/public/assets`) is mounted as is, `readonly`, never copied.
 * - Every primary tmpfs (`HostConfig.Tmpfs` and a `Mounts` `Type: tmpfs` entry) is the fork's own `--tmpfs`, its
 *   `suid` / `dev` options stripped and `nosuid,nodev` set.
 * - `waitForForkHealthOrExit`: a fork container reporting `Running: false` fails the launch in well under its 30s
 *   health window with its status, exit code and sanitized log tail; every cloned volume is reaped on a normal
 *   `dispose()`, on that early exit and on a failed `docker run` (0 leaked volumes, write-ahead record cleared).
 */
import assert from 'node:assert/strict'
import { mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, test } from 'node:test'
import type { TestContext } from 'node:test'
import { LAB_PROXY_IMAGE_DEFAULT } from '../src/server/lab-proxy.ts'
import type { DockerRunner } from '../src/server/lab-proxy.ts'
import { ContainerSupervisor } from '../src/server/lab-runner.ts'
import type { DbConnection } from '../src/server/runtime/lab/db-plant.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import { fromTest, listenDisposable } from './helpers/disposable.ts'
import { checkPerfBudget } from './helpers/perf-budget.ts'
import { loopbackApp, withForkIngress } from './helpers/fork-ingress-engine.ts'
import { flagValues, pgForkEngine } from './helpers/pg-fork-server-engine.ts'
import { S0Ledger } from '../src/server/runtime/lab/lab-s0-forkability.ts'
import { HERMETIC_READS, noSqliteSearch } from './helpers/hermetic-db-reads.ts'
import { hostAttachForks, FRESH_STATE } from './helpers/fork-db-ports.ts'
import { readLabRunRecord } from './helpers/lab-run-record.ts'
import { unwatchedForks } from './helpers/fork-sensor-watch.ts'

const ORIGIN = 'http://127.0.0.1:18080'
const PRIMARY_ID = 'a'.repeat(64)
const DB_ID = 'b'.repeat(64)
const IMAGE = `sha256:${'c'.repeat(64)}`
const LIVE_PG: DbConnection = {
  engine: 'postgres',
  container: DB_ID,
  user: 'app',
  database: 'appdb',
  auth: { kind: 'container_local' },
}
/** The primary's host config dir (a real one: admission resolves every host bind). */
const CONFIG_DIR = realpathSync(mkdtempSync(join(tmpdir(), 'krw-config-')))
writeFileSync(join(CONFIG_DIR, 'app.yaml'), 'a: 1\n')
after(() => rmSync(CONFIG_DIR, { recursive: true, force: true }))
const LOG_TAIL = 'boot: cannot write /app/var/cache/compiled.php'

interface EngineOptions {
  /** The fork container's `State` once it is running (default: running). */
  readonly exited?: boolean
  readonly failRun?: boolean
  /** The lab helper image is not on the engine, and a pull does or does not bring it (default: it is there). */
  readonly helperImage?: 'absent' | 'unpullable'
}

/** The scripted engine: attach resolver, primary inspect, the cloned-server fork plane, fork state and logs. */
function fakeEngine(t: TestContext, forkHostPort: number, opts: EngineOptions = {}) {
  const calls: string[][] = []
  let pulled = false
  const pg = pgForkEngine({
    network: 'app-a_backend',
    servers: [{ container: DB_ID, aliases: ['db'] }],
    peers: [],
  })
  const engineCli: DockerRunner = async args => {
    calls.push([...args])
    const forkRun = args[0] === 'run' && (nameOf(args) ?? '').startsWith('kovo-lab-fork-')
    if (forkRun && opts.failRun) throw new Error('engine: run failed')
    const answered = pg.answer(args)
    if (answered !== undefined) return answered
    const [verb] = args
    const target = args.at(-1) ?? ''
    if (target === LAB_PROXY_IMAGE_DEFAULT && opts.helperImage !== undefined) {
      if (verb === 'image' && !pulled) throw new Error(`Error: No such image: ${target}`)
      if (verb === 'pull' && opts.helperImage === 'unpullable')
        throw new Error('registry unreachable')
      if (verb === 'pull') pulled = true
    }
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
          Cmd: ['php-fpm'],
          Entrypoint: [],
          User: '1000:1000',
          WorkingDir: '/app',
        },
        HostConfig: { Tmpfs: { '/tmp': 'rw,suid,dev,exec,size=64m' } },
        Mounts: [
          { Type: 'volume', Name: 'app-a_var', Destination: '/app/var', RW: true },
          { Type: 'volume', Name: 'app-a_assets', Destination: '/app/public/assets', RW: false },
          { Type: 'bind', Source: CONFIG_DIR, Destination: '/app/config', RW: true },
          { Type: 'tmpfs', Source: '', Destination: '/run/app', RW: true },
        ],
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
      return JSON.stringify(
        opts.exited
          ? { Running: false, Status: 'exited', ExitCode: 1, OOMKilled: false }
          : { Running: true, Status: 'running', ExitCode: 0, OOMKilled: false },
      )
    if (verb === 'inspect' && args.includes('{{json .Config.Env}}'))
      return JSON.stringify(['DATABASE_URL=postgres://app:pw@db:5432/appdb'])
    if (verb === 'logs' && target.startsWith('kovo-lab-fork-')) return `${LOG_TAIL}\n`
    return ''
  }
  const { docker } = withForkIngress(fromTest(t), engineCli, loopbackApp(forkHostPort))
  return { calls, docker, pg }
}

function harness(t: TestContext, engine: ReturnType<typeof fakeEngine>, healthTimeoutMs: number) {
  const stateDir = mkdtempSync(join(tmpdir(), 'krw-'))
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
    healthTimeoutMs,
    fsSentinelFor: () => undefined,
    relayImage: { kind: 'lab_proxy_default' },
    env: {},
  })
  return { router, stateDir }
}

const nameOf = (argv: readonly string[]): string | undefined =>
  argv.includes('--name') ? argv[argv.indexOf('--name') + 1] : undefined
const forkRunOf = (calls: readonly string[][]): string[] | undefined =>
  calls.find(a => a[0] === 'run' && (nameOf(a) ?? '').startsWith('kovo-lab-fork-'))
/** The `cp -a` helper that copied mount `source` (its `type=...,source=...`) read-only into a volume, and its name. */
function copyOf(calls: readonly string[][], source: string) {
  const helper = calls.find(
    a =>
      a[0] === 'run' &&
      (nameOf(a) ?? '').startsWith('kovo-lab-volclone-') &&
      flagValues(a, '--mount').includes(`${source},target=/kovo-baseline,readonly`),
  )
  assert.ok(helper, `a clone helper copied ${source}`)
  const [, into = ''] = flagValues(helper, '--mount')
  const name = into.split(',')[1]?.slice('source='.length) ?? ''
  return { helper, name }
}

/** The run's `S_0` copy of live mount `source`, and the fork's own clone of that copy. */
function appCloneOf(calls: readonly string[][], source: string) {
  const s0 = copyOf(calls, source)
  return { s0, own: copyOf(calls, `type=volume,source=${s0.name},volume-subpath=kovo-clone`) }
}

async function health(t: TestContext, status: number): Promise<number> {
  return (
    await listenDisposable(t, (_req, res) => {
      res.statusCode = status
      res.end()
    })
  ).port
}

test("attach fork clones every writable app volume and bind with the primary's access, preserves every tmpfs", async t => {
  const engine = fakeEngine(t, await health(t, 200))
  const h = harness(t, engine, 3_000)
  const outcome = await h.router
    .portFor('run-rw', ORIGIN)
    .fork(AbortSignal.timeout(4_000), FRESH_STATE)
  assert.equal(outcome.kind, 'forked', JSON.stringify(outcome))
  if (outcome.kind !== 'forked') return
  const run = forkRunOf(engine.calls)
  assert.ok(run)
  assertSandboxRuleArgv(run, 'lab')
  const state = appCloneOf(engine.calls, 'type=volume,source=app-a_var')
  // The host bind is copied the same way; the fork mounts every clone by subpath.
  const config = appCloneOf(engine.calls, `type=bind,source=${CONFIG_DIR}`)
  // Each copy is read-only from its source, as the fork's own user, on the relay image, offline.
  for (const { helper } of [state.s0, state.own, config.s0, config.own]) {
    assertSandboxRuleArgv(helper, 'lab')
    assert.deepEqual(flagValues(helper, '--user'), ['1000:1000'])
    assert.deepEqual(flagValues(helper, '--network'), ['none'])
    assert.ok(helper.includes(LAB_PROXY_IMAGE_DEFAULT) && !helper.includes(IMAGE))
  }
  const [clone, bindClone] = [state.own.name, config.own.name]
  const create = engine.calls.find(
    a => a[0] === 'volume' && a[1] === 'create' && a.at(-1) === clone,
  )
  assert.ok(create?.includes('dev.kovo.role=fork'), 'the clone volume is labelled role=fork')
  assert.deepEqual(flagValues(run, '--mount'), [
    `type=volume,source=${clone},target=/app/var,volume-subpath=kovo-clone`,
    'type=volume,source=app-a_assets,target=/app/public/assets,readonly',
    `type=volume,source=${bindClone},target=/app/config,volume-subpath=kovo-clone`,
  ])
  assert.deepEqual(
    engine.calls.filter(a => a[0] === 'run' && a.some(v => v.includes('source=app-a_assets,'))),
    [run],
    'no helper copies the writer-free read-only volume',
  )
  assert.ok(engine.pg.volumes.includes(bindClone))
  assert.ok(
    !run.some(a => a.includes('source=app-a_var,')),
    'the live writable volume is never mounted',
  )
  assert.deepEqual(flagValues(run, '--tmpfs'), [
    '/tmp:rw,exec,size=64m,nosuid,nodev',
    '/run/app:nosuid,nodev',
  ])
  const record = readLabRunRecord(h.stateDir, 'run-rw')
  assert.ok(record?.volumes.includes(clone), 'the clone is named write-ahead')

  await outcome.fork.dispose()
  assert.ok(engine.pg.removedVolumes.includes(clone), 'dispose removes the app clone')
  assert.ok(!engine.pg.removedVolumes.includes(state.s0.name), 'S_0 stays for the next fork')
  assert.ok(!readLabRunRecord(h.stateDir, 'run-rw')?.volumes.includes(clone))
  await h.router.disposeRun('run-rw')
  assert.deepEqual(
    [...engine.pg.removedVolumes].sort(),
    [...engine.pg.volumes].sort(),
    '0 leaked volumes',
  )
  assert.equal(readLabRunRecord(h.stateDir, 'run-rw'), null)
})

test('a fork container that exits while booting fails fast (30s window) with its exit code and log tail', async t => {
  const engine = fakeEngine(t, await health(t, 503), { exited: true })
  const h = harness(t, engine, 30_000)
  const startedAt = Date.now()
  await assert.rejects(
    h.router.portFor('run-exit', ORIGIN).fork(AbortSignal.timeout(10_000), FRESH_STATE),
    err => {
      assert.ok(err instanceof Error)
      assert.match(err.message, /stopped before its health check passed/)
      assert.match(err.message, /status=exited exitCode=1 oomKilled=false/)
      assert.ok(err.message.includes(LOG_TAIL), err.message)
      assert.doesNotMatch(err.message, /timed out/)
      return true
    },
  )
  // Structural: the caller's 10s signal is far inside the 30s health window, so only the liveness poll ends it.
  checkPerfBudget({
    file: import.meta.filename,
    name: 'fork-exit-fast-fail',
    ms: Date.now() - startedAt,
    budgetMs: 2_000,
  })
  const run = forkRunOf(engine.calls)
  assert.ok(run)
  const container = nameOf(run) ?? ''
  assert.ok(
    engine.calls.some(a => a[0] === 'container' && a[1] === 'rm' && a.includes(container)),
    'the exited fork is reaped through ContainerSupervisor',
  )
  const clone = appCloneOf(engine.calls, 'type=volume,source=app-a_var').own.name
  assert.ok(engine.pg.removedVolumes.includes(clone), 'the failed launch removes the app clone')
  assert.ok(!readLabRunRecord(h.stateDir, 'run-exit')?.volumes.includes(clone))
  await h.router.disposeRun('run-exit')
  assert.deepEqual(
    [...engine.pg.removedVolumes].sort(),
    [...engine.pg.volumes].sort(),
    '0 leaked volumes',
  )
  assert.equal(readLabRunRecord(h.stateDir, 'run-exit'), null)
})

test('a failed fork `docker run` reaps every cloned app volume', async t => {
  const engine = fakeEngine(t, await health(t, 200), { failRun: true })
  const h = harness(t, engine, 3_000)
  await assert.rejects(
    h.router.portFor('run-fail', ORIGIN).fork(AbortSignal.timeout(4_000), FRESH_STATE),
    /run failed/,
  )
  const clone = appCloneOf(engine.calls, 'type=volume,source=app-a_var').own.name
  assert.ok(engine.pg.removedVolumes.includes(clone))
  await h.router.disposeRun('run-fail')
  assert.deepEqual(
    [...engine.pg.removedVolumes].sort(),
    [...engine.pg.volumes].sort(),
    '0 leaked volumes',
  )
  assert.equal(readLabRunRecord(h.stateDir, 'run-fail'), null)
})

test('an absent helper image is pulled once, before the first volume copy', async t => {
  const engine = fakeEngine(t, await health(t, 200), { helperImage: 'absent' })
  const h = harness(t, engine, 3_000)
  t.after(() => h.router.disposeAll())
  const port = h.router.portFor('run-pull', ORIGIN)
  const outcome = await port.fork(AbortSignal.timeout(4_000), FRESH_STATE)
  assert.equal(outcome.kind, 'forked', JSON.stringify(outcome))
  const pulls = engine.calls.filter(a => a[0] === 'pull')
  assert.deepEqual(pulls, [['pull', '--quiet', LAB_PROXY_IMAGE_DEFAULT]])
  const inspect = engine.calls.find(a => a[0] === 'image' && a.at(-1) === LAB_PROXY_IMAGE_DEFAULT)
  for (const argv of [...pulls, inspect ?? []]) assertSandboxRuleArgv(argv, 'lab')
  const firstRun = engine.calls.findIndex(a => a[0] === 'run')
  assert.ok(engine.calls.findIndex(a => a[0] === 'pull') < firstRun)
})

test('a helper image that cannot be pulled refuses the fork by name, before anything is made', async t => {
  const engine = fakeEngine(t, await health(t, 200), { helperImage: 'unpullable' })
  const h = harness(t, engine, 3_000)
  const port = h.router.portFor('run-no-image', ORIGIN)
  const outcome = await port.fork(AbortSignal.timeout(4_000), FRESH_STATE)
  assert.ok(outcome.kind === 'unavailable', JSON.stringify(outcome))
  assert.equal(outcome.reason, 'fork_helper_image_missing')
  const reading = await port.forkability(AbortSignal.timeout(4_000))
  assert.ok(reading.kind === 'unsettled' && reading.fault === 'fork_helper_image_missing')
  assert.match(reading.detail, /node:24-bookworm-slim.*No such image.*registry unreachable/)
  const made = engine.calls.filter(a => a[0] === 'run' || a[0] === 'pause' || a[1] === 'create')
  assert.deepEqual(made, [])
})
