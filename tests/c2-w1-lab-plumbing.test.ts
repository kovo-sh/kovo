/**
 * Council 2 Wave 1 lab plumbing (`c2-w1-lab-plumbing`), each over the real modules and only the outer edges faked (a
 * scripted container engine, a loopback AF_UNIX `kovo-sensor-bpf` daemon):
 *
 *   - adopt-before-bind: a scan run that adopts a CLI-booted lab BEFORE binding its ext host gets sensors over that
 *     lab's containers (`scripts/cli.ts` order); binding first leaves the collector `cgroup_unmapped`.
 *   - the run's sensors (`lab-runner-sensors.ts`, Edge `E2`) own the eBPF collector, not the ext host; a fork's app
 *     container joins the live watched set by `watch_add` and leaves it by `watch_remove` (Edge `E5`).
 *   - cloned PostgreSQL / MySQL servers keep a statement journal the live arguments never switch off.
 *   - Warm Fork Pods: a proof round always checks out a zero-traffic app heap (`heapEpoch === 0`).
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, test } from 'node:test'
import type { TestContext } from 'node:test'
import type { DockerRunner } from '../src/server/lab-proxy.ts'
import { ContainerSupervisor, LabRunner } from '../src/server/lab-runner.ts'
import { disposeRunScope } from '../src/server/run-disposers.ts'
import {
  freezeServerS0,
  inspectClonedServerSpec,
} from '../src/server/runtime/lab/lab-fork-cloned-server.ts'
import type { ClonedServerAdapter } from '../src/server/runtime/lab/lab-fork-cloned-server.ts'
import { MYSQL_ADAPTER } from '../src/server/runtime/lab/lab-fork-mysql-server.ts'
import {
  pgJournalRoleFenceSql,
  pgStatementJournalArgs,
} from '../src/server/runtime/lab/lab-fork-pg-flags.ts'
import { PG_ADAPTER } from '../src/server/runtime/lab/lab-fork-pg-server.ts'
import {
  checkoutWarmPod,
  resetOrReuseWarmPod,
} from '../src/server/runtime/lab/lab-fork-warm-pod.ts'
import { openRunSensorJournal } from '../src/server/runtime/lab/lab-runner-sensors.ts'
import {
  LabPhysicalSensorJournal,
  processHostOrderClock,
} from '../src/server/runtime/lab/physical-sensor-envelope.ts'
import { bootedLabEngine } from './helpers/booted-lab-engine.ts'
import { loopbackSensorDaemon } from './helpers/kovo-sensor-bpf-loopback.ts'
import { testRunSensorJournal } from './helpers/lab-run-sensor-journal.ts'
import { mysqlForkEngine } from './helpers/mysql-fork-server-engine.ts'
import { flagValues, pgForkEngine } from './helpers/pg-fork-server-engine.ts'
import { withEnv } from './helpers/with-env.ts'
import { HERMETIC_READS } from './helpers/hermetic-db-reads.ts'

// One opt-in for the whole file (the booted-lab case runs a real LabRunner boot over a scripted engine).
const optIn = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
after(() => optIn[Symbol.dispose]())

const linux = process.platform === 'linux'
const PID_FORMAT = '{{.State.Pid}}'

/** Every `inspect {{.State.Pid}}` of `docker` answers THIS process (a real cgroup-v2 member); the rest pass through. */
function withLivePids(docker: DockerRunner, pidReads: string[]): DockerRunner {
  return async (args, signal, role) => {
    if (args[0] === 'inspect' && args.includes(PID_FORMAT)) {
      pidReads.push(String(args.at(-1)))
      return `${process.pid}\n`
    }
    return docker(args, signal, role)
  }
}

const endpoint = { socketPath: '/nonexistent.sock', loopback: null }

/** An ext-host binding over a fresh journal (nothing listens: the run's sensors are its only consumer). */
const bindingOver = (socketPath: string) => ({
  endpoints: { oidc: endpoint, smtp: endpoint, http: endpoint },
  canonical: [],
  planeCaptures: {} as never,
  sensorJournal: testRunSensorJournal(undefined, socketPath),
  close: async () => undefined,
})

/** A real LabRunner that boots a one-service compose lab under `bootRunId` (the CLI's own boot id). */
async function bootedRunner(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-c2w1-'))
  const [repoDir, bootRunId] = [join(dir, 'repo'), `run-c2w1-boot-${randomUUID()}`]
  mkdirSync(repoDir)
  writeFileSync(join(repoDir, 'server.js'), '')
  const app = { image: 'node:24-bookworm-slim', command: 'node /app/server.js', expose: ['8080'] }
  writeFileSync(join(repoDir, 'compose.yml'), JSON.stringify({ services: { web: app } }))
  const engine = bootedLabEngine(t)
  const pidReads: string[] = []
  const runner = new LabRunner({
    docker: withLivePids(engine.docker, pidReads),
    stateDir: join(dir, 'state'),
  })
  t.after(async () => {
    await runner.stopAll()
    await disposeRunScope(bootRunId)
    rmSync(dir, { recursive: true, force: true })
  })
  await runner.startLabTarget({
    ...{ runId: bootRunId, environment: 'local-lab', repoDir },
    labConfig: {
      ...{ enabled: true, healthPath: '/health', internalPort: 8080 },
      dockerComposeFile: 'compose.yml',
    },
  })
  return { runner, bootRunId, pidReads, web: engine.containerOf('web') }
}

test('CLI order: the scan run adopts the booted lab before it binds the ext host', () => {
  const cli = readFileSync(new URL('../scripts/lib/cli-scan.ts', import.meta.url), 'utf8')
  const adopt = cli.indexOf('labRunner.adoptLabTarget(runId, labHandle.runId)')
  const bind = cli.search(/await labRunner\.bindExternalServices\(\s*runId,\s*extHost\.binding/)
  assert.ok(adopt > 0 && bind > 0, 'both calls are on the CLI scan path')
  assert.ok(adopt < bind, 'adoptLabTarget runs before bindExternalServices')
})

test('adopt-before-bind: the run sensors stream over the adopted lab; bind-first watches nothing', async t => {
  const daemon = await loopbackSensorDaemon(t)
  const { runner, bootRunId, pidReads, web } = await bootedRunner(t)
  const scope = { kind: 'lab' } as const

  // BEFORE (bind, then adopt): the scan run has no lab yet, so its sensors find no container to watch.
  await runner.bindExternalServices(
    'scan-bind-first',
    bindingOver(daemon.socketPath),
    scope,
    t.signal,
  )
  runner.adoptLabTarget('scan-bind-first', bootRunId)
  const first = await runner.releaseExternalServices('scan-bind-first')
  assert.equal(first?.ebpf.kind, 'unavailable')
  if (first?.ebpf.kind === 'unavailable') assert.equal(first.ebpf.reason, 'cgroup_unmapped')
  assert.equal(pidReads.length, 0, 'no container was ever mapped')

  // AFTER (adopt, then bind): the booted lab's live containers join the collector.
  runner.adoptLabTarget('scan-adopted', bootRunId)
  await runner.bindExternalServices('scan-adopted', bindingOver(daemon.socketPath), scope, t.signal)
  if (!linux) return
  assert.ok(pidReads.includes(web.id) || pidReads.includes(web.name), JSON.stringify(pidReads))
  const { watchAdd } = await daemon.client
  assert.equal(watchAdd.cgroupIds.length, 1, 'this process cgroup, once')
  const after = await runner.releaseExternalServices('scan-adopted')
  assert.equal(after?.ebpf.kind, 'closed', 'the run release closes its collector')
})

test('E5: a fork app container joins the run collector by watch_add and leaves it by watch_remove', async t => {
  if (!linux) return
  const daemon = await loopbackSensorDaemon(t)
  const journal = new LabPhysicalSensorJournal(1 << 20, () => Date.now(), processHostOrderClock())
  const pids: string[] = []
  const docker = withLivePids(async () => '', pids)
  const sensors = await openRunSensorJournal(
    { ...testRunSensorJournal(journal, daemon.socketPath), signal: t.signal },
    { containers: ['app-a'], docker, fsSentinelRoots: [], attachDbWireJournal: () => () => {} },
  )
  const { watchAdd } = await daemon.client
  const release = await sensors.watchFork('fork-app-1', t.signal)
  assert.deepEqual(
    pids,
    ['app-a', 'app-a', 'fork-app-1', 'fork-app-1'],
    'pid read, cgroup read, pid re-read',
  )
  const add = daemon.requests.filter(r => r.op === 'watch_add')
  assert.equal(add.length, 2)
  assert.deepEqual(add[1]?.cgroupIds, watchAdd.cgroupIds, "the fork container's own cgroup")
  await release()
  await release() // idempotent: one watch_remove
  assert.deepEqual(
    daemon.requests.filter(r => r.op === 'watch_remove').map(r => r.cgroupIds),
    [watchAdd.cgroupIds],
  )
  const report = await sensors.close()
  assert.deepEqual(report.forkCgroups, { watched: 1, unwatched: 1, refused: 0, lastRefusal: null })
  assert.equal(report.ebpf.kind, 'closed')
  // A closed run (or one with no collector) watches nothing and counts the refusal: the fork still serves.
  const after = await sensors.watchFork('fork-app-2', t.signal)
  await after()
  assert.equal(daemon.requests.filter(r => r.op === 'watch_add').length, 2)
})

test('E5: a run whose collector is unavailable refuses fork watches, counted, never thrown', async t => {
  const sensors = await openRunSensorJournal(testRunSensorJournal(), {
    containers: [],
    docker: async () => '',
    fsSentinelRoots: [],
    attachDbWireJournal: () => () => {},
  })
  const release = await sensors.watchFork('fork-app', t.signal)
  await release()
  const report = await sensors.close()
  assert.equal(report.ebpf.kind, 'unavailable')
  assert.equal(report.forkCgroups.refused, 1)
  assert.match(report.forkCgroups.lastRefusal ?? '', /^fork-app: run collector unavailable$/)
})

/** The clone's server command over a scripted live server started as `pid1`. */
async function cloneCommand(
  t: TestContext,
  adapter: ClonedServerAdapter,
  answer: (argv: readonly string[]) => string | undefined,
) {
  const stateDir = mkdtempSync(join(tmpdir(), 'kovo-c2w1-db-'))
  t.after(() => rmSync(stateDir, { recursive: true, force: true }))
  const docker: DockerRunner = async args => {
    const out = answer(args)
    if (out === undefined && args[0] === 'exec') throw new Error(`exec failed: ${args.join(' ')}`)
    return out ?? ''
  }
  const exec = { run: (argv: readonly string[]) => docker([...argv]), readSession: HERMETIC_READS }
  const live = adapter.liveOf({
    ...{ engine: adapter.engine, container: 'app-a-db-1', user: 'app', database: 'app' },
    auth: { kind: 'password_env', password: 'pw' },
  })
  const signal = AbortSignal.timeout(5_000)
  const spec = await inspectClonedServerSpec(adapter, exec, {
    ...{ live, networkName: 'app-a_default', fronts: () => [], signal },
  })
  const supervisor = new ContainerSupervisor({ docker, stateDir, ownerPid: process.pid })
  await freezeServerS0(
    adapter,
    { docker, exec, supervisor },
    {
      ...{ runId: 'run-c2w1', spec, identities: [live], signal },
    },
  )
  return adapter.serverCommand(spec).args
}

const SERVER = { container: 'app-a-db-1', aliases: ['db'] }

test('cloned Postgres: csvlog statement journal with source locations; live logging flags never reach it', async t => {
  const hostile = [
    '-c',
    'log_statement=none',
    '-c',
    'log_destination=stderr',
    '-c',
    'log_min_messages=panic',
  ]
  const engine = pgForkEngine({ network: 'app-a_default', servers: [SERVER], fileSettings: [] })
  const pid1 = ['postgres', ...hostile, '-c', 'work_mem=8MB']
  const args = await cloneCommand(t, PG_ADAPTER, argv =>
    argv.at(-1) === '/proc/1/cmdline' ? `${pid1.join('\u0000')}\u0000` : engine.answer(argv),
  )
  const settings = flagValues(args, '-c')
  for (const flag of hostile.filter(a => a !== '-c')) assert.ok(!settings.includes(flag), flag)
  assert.ok(settings.includes('work_mem=8MB'), 'an unrelated live setting still rides')
  const journal = pgStatementJournalArgs(
    'log_parameter_max_length\nlog_parameter_max_length_on_error',
  )
  const at = args.indexOf(journal[1] ?? '') - 1
  assert.deepEqual(
    args.slice(at, at + journal.length),
    [...journal],
    'the journal follows the live settings',
  )
  for (const owned of ['logging_collector=on', 'log_destination=csvlog', 'log_statement=all'])
    assert.ok(journal.includes(owned), owned)
  assert.ok(
    journal.includes('log_error_verbosity=verbose'),
    'the source-location gate needs verbose rows',
  )
  // The role-override fence clears per-role / per-database journal overrides and aborts if one survives.
  const fence = pgJournalRoleFenceSql()
  for (const name of ['log_statement', 'log_error_verbosity', 'log_min_messages'])
    assert.ok(fence.includes(`'${name}'`), name)
  assert.match(fence, /ALTER ROLE %I IN DATABASE %I RESET %I/)
  assert.match(fence, /RAISE EXCEPTION/)
})

test('cloned MySQL: general_log TABLE journal; live logging flags never reach it', async t => {
  const cmdline = [
    'mysqld',
    '--general-log=0',
    '--log-output=FILE',
    '--sql-log-off=ON',
    '--server_id=7',
  ]
  const engine = mysqlForkEngine({
    network: 'app-a_default',
    servers: [SERVER],
    flavor: 'mysql',
    cmdline,
  })
  const args = await cloneCommand(t, MYSQL_ADAPTER, engine.answer)
  for (const flag of cmdline.slice(1, 4)) assert.ok(!args.includes(flag), flag)
  assert.ok(args.includes('--server_id=7'))
  const own = args.indexOf('--general-log=ON')
  assert.ok(
    own > args.indexOf('--server_id=7'),
    'the journal follows every live flag (the last value wins)',
  )
  assert.equal(args[own + 1], '--log-output=TABLE')
})

test('Warm Fork Pod: a proof round always gets a zero-traffic app heap; explore may reuse a warm one', () => {
  const warm = {
    heapEpoch: 3,
    reset: { kind: 'unbound', reason: 'fork_reset_port_unbound' },
    persistentMounts: 'unmutated',
  } as const
  assert.deepEqual(checkoutWarmPod({ kind: 'proof' }, warm), {
    kind: 'fresh_app',
    stateIsolation: 'clean_s0_heap',
    heapEpoch: 0,
  })
  assert.deepEqual(checkoutWarmPod({ kind: 'explore' }, warm), {
    kind: 'warm',
    stateIsolation: 'db_reset_dirty_heap',
    heapEpoch: 3,
  })
  const spent = resetOrReuseWarmPod(warm, { kind: 'proof' }, { kind: 'read_only' })
  assert.deepEqual(spent, { kind: 'cold_fork', reason: 'proof_round_spent' })
})
