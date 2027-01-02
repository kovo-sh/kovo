/**
 * Kovo is killed while it starts or removes a lab, or the proxy through which the copies of an attached app are reached. After every
 * stop the recovery of the next start runs, and then neither Docker nor the disk may hold anything of the run. The lab runner, the
 * supervisor and the proxy are the product's; only Docker is not there.
 */
import assert from 'node:assert/strict'
import childProcess from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readdirSync, rmSync, writeFileSync } from 'node:fs'
import { syncBuiltinESMExports } from 'node:module'
import { Server } from 'node:net'
import { join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import type { DockerRunner } from '../src/server/lab-proxy.ts'
import { LabRunner } from '../src/server/lab-runner.ts'
import { AttachRunIngress } from '../src/server/runtime/lab/lab-fork-ingress-proxy.ts'
import { ContainerSupervisor } from '../src/server/runtime/sandbox/container-supervisor.ts'
import { bootedLabEngine } from './helpers/booted-lab-engine.ts'
import { fromTest } from './helpers/disposable.ts'
import { CANNED_OK, withForkIngress } from './helpers/fork-ingress-engine.ts'
import { KillSwitch } from './helpers/kill-switch.ts'
import { trackedEngine } from './helpers/tracked-engine.ts'
import { withEnv } from './helpers/with-env.ts'

const RUN = 'run-killed-a'
const SOURCE = /^folder kovo-lab-repo-/
const SOCKETS = /^folder kovo-lab-proxy-/

interface Stop {
  readonly after: string
  readonly atStop: readonly string[]
  readonly left: readonly string[]
}

/** One computer: its Docker, its disk, and the processes of Kovo that come one after the other. */
function computer(t: TestContext, kill: KillSwitch, inner: DockerRunner) {
  const root = mkdtempSync('/tmp/kcl-') // short, so that the paths of the sockets fit
  const [scratch, repoDir, stateDir] = ['t', 'repo', 'state'].map(name => join(root, name)) as [
    ...[string, string, string],
  ]
  for (const dir of [scratch, repoDir]) mkdirSync(dir)
  writeFileSync(join(repoDir, 'server.js'), '')
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1', KOVO_TMPDIR: scratch, TMPDIR: scratch })
  const engine = trackedEngine(kill, inner)
  const owner = (ownerPid: number): ContainerSupervisor => {
    const supervisor = new ContainerSupervisor({
      ...{ docker: engine.docker, stateDir, env: {}, ownerPid, ownerPidNs: null },
      ...{ ownerStartTime: null, isPidAlive: () => false },
    })
    const exitPass = supervisor.reapSyncAll.bind(supervisor)
    supervisor.reapSyncAll = () => {} // a killed process runs no exit pass, and this test none at its end
    return Object.assign(supervisor, { exitPass })
  }
  const names = (dir: string) => (existsSync(dir) ? readdirSync(dir) : [])
  return {
    ...{ root, repoDir, stateDir, engine, owner },
    left: () => [
      ...engine.left(),
      // The empty Docker settings that all image builds of one process share are not the run's.
      ...names(scratch)
        .filter(name => !name.startsWith('kovo-anon-docker-config-'))
        .map(name => `folder ${name}`),
      ...names(stateDir)
        .filter(name => name.endsWith('.json'))
        .map(name => `record ${name}`),
    ],
    [Symbol.dispose]: () => {
      env[Symbol.dispose]()
      rmSync(root, { recursive: true, force: true })
    },
  }
}
type Computer = ReturnType<typeof computer>

interface Case {
  readonly inner: (t: TestContext) => DockerRunner
  /** What is done before the work, in the same process. Returns the work. */
  readonly begin: (on: Computer, owner: ContainerSupervisor) => Promise<() => Promise<unknown>>
}

/** Kills the work of `it` before each of its steps in turn and starts Kovo again. The last stop comes after all of them. */
async function stopsOf(t: TestContext, it: Case): Promise<Stop[]> {
  t.mock.method(console, 'warn', () => {})
  const kill = new KillSwitch(t)
  // The ports of a dead process close with it.
  const ports: Server[] = []
  const { listen } = Server.prototype
  t.mock.method(
    Server.prototype,
    'listen',
    function (this: Server, ...args: Parameters<typeof listen>) {
      ports.push(this)
      return listen.apply(this, args)
    },
  )
  t.after(() => ports.forEach(port => port.close()))
  const stops: Stop[] = []
  for (let at = 0; ; at++) {
    using on = computer(t, kill, it.inner(t))
    const work = await it.begin(on, on.owner(4_001))
    const { wasKilled, after } = await kill.run(on.root, at, work)
    const atStop = on.left()
    await on.owner(4_002).recoverAll()
    stops.push({ after, atStop, left: on.left() })
    if (!wasKilled) break
  }
  t.diagnostic(`${stops.length - 1} stops`)
  return stops
}

const named = (text: string) =>
  text
    .replaceAll(/state\/\.\S+\.tmp/g, 'the record')
    .replaceAll(/[0-9a-f]{8}-[0-9a-f-]{27}|[0-9a-f]{8,}|(?<=-)[A-Za-z0-9]{6}(?=$|[/,])/g, '<id>')
/** One line for each stop after which something that `counts` stays. */
const unrepaired = (stops: readonly Stop[], counts: (thing: string) => boolean): string[] =>
  stops.flatMap(({ after, left }) => {
    const things = left.filter(counts)
    return things.length > 0 ? [named(`after ${after}: ${things.join(', ')}`)] : []
  })
const isNone = (lines: readonly string[]) =>
  assert.equal(
    lines.length,
    0,
    `${lines.length} stops leave something for good:\n${lines.join('\n')}`,
  )

/** The work of `stops` began with a whole lab or proxy, and removes it when nobody kills it. */
function assertRemoves(stops: readonly Stop[]): void {
  assert.ok(stops[0]!.atStop.length > 3, 'there is something to remove')
  assert.deepEqual(stops.at(-1)!.atStop, [])
}

const start = (runner: LabRunner, repoDir: string) =>
  runner.startLabTarget({
    ...{ runId: RUN, environment: 'local-lab', repoDir },
    labConfig: {
      ...{ enabled: true, image: 'node:24-bookworm-slim', startCommand: 'node /app/server.js' },
      ...{ internalPort: 8080, healthPath: '/health' },
    },
  })

const booted = (
  work: (on: Computer, runner: LabRunner, owner: ContainerSupervisor) => Promise<unknown>,
  isUpBefore: boolean,
): Case => {
  let last: ReturnType<typeof bootedLabEngine>
  return {
    inner: t => {
      last = bootedLabEngine(t)
      return last.docker
    },
    begin: async (on, supervisor) => {
      const { docker } = on.engine
      const { listSqliteFiles } = last
      const runner = new LabRunner({ docker, listSqliteFiles, stateDir: on.stateDir, supervisor })
      if (isUpBefore) await start(runner, on.repoDir)
      return () => work(on, runner, supervisor)
    },
  }
}

describe('Kovo is killed while it starts a lab', () => {
  let stops: Stop[] = []
  test('the next start removes what Docker has of it, and the record', async t => {
    stops = await stopsOf(
      t,
      booted((on, runner) => start(runner, on.repoDir), false),
    )
    const all = stops.at(-1)!.atStop.join('\n')
    for (const kind of ['container ', 'network ', 'folder kovo-lab-repo-', 'record '])
      assert.ok(all.includes(kind), `a lab that is up has a ${kind}`)
    isNone(unrepaired(stops, thing => !thing.startsWith('folder ')))
  })
  test('the next start removes the copy of the source', () =>
    isNone(unrepaired(stops, thing => SOURCE.test(thing))))
  test('the next start removes the folder of the sockets', () =>
    isNone(unrepaired(stops, thing => SOCKETS.test(thing))))
})

test('Kovo is killed while it removes a lab: the next start removes the rest', async t => {
  const stops = await stopsOf(
    t,
    booted((_, runner) => runner.stopLabTarget(RUN), true),
  )
  assertRemoves(stops)
  isNone(unrepaired(stops, () => true))
})

test('Kovo is killed in the exit pass: the next start removes the rest', async t => {
  let sync: (argv: readonly string[]) => string = () => ''
  const spawnSync = t.mock.method(childProcess, 'spawnSync', ((_: string, argv: string[]) => ({
    ...{ status: 0, stdout: sync(argv) },
  })) as never)
  syncBuiltinESMExports()
  t.after(() => {
    spawnSync.mock.restore()
    syncBuiltinESMExports()
  })
  const exits = booted(async (on, _, owner) => {
    sync = on.engine.sync
    ;(owner as ContainerSupervisor & { exitPass(): void }).exitPass()
  }, true)
  const stops = await stopsOf(t, exits)
  assertRemoves(stops)
  isNone(unrepaired(stops, () => true))
})

test('the next start is killed too while it removes what was left: the one after it removes the rest', async t => {
  const again = booted(on => on.owner(4_003).recoverAll(), true)
  const stops = await stopsOf(t, again)
  assertRemoves(stops)
  isNone(unrepaired(stops, () => true))
})

const attached = (isOpenBefore: boolean): Case => ({
  inner: t => withForkIngress(fromTest(t), async () => '', CANNED_OK).docker,
  begin: async (on, supervisor) => {
    const exec = {
      run: async () => '',
      listSqliteFiles: async () => assert.fail('no SQLite'),
      readSession: { kind: 'startup_one_shot' },
    } as const
    const { docker } = on.engine
    const ingress = new AttachRunIngress(
      {
        supervisor,
        live: { endpoint: { kind: 'host' }, exec },
        pod: { endpoint: { kind: 'host' }, docker },
      },
      { kind: 'lab_proxy_default' },
      {},
    )
    const open = () => ingress.open(RUN, new AbortController().signal)
    if (isOpenBefore) await open()
    return isOpenBefore ? () => ingress.drop(RUN) : open
  },
})

describe('Kovo is killed while it opens the proxy of an attached app', () => {
  let stops: Stop[] = []
  test('the next start removes what Docker has of it, and the record', async t => {
    stops = await stopsOf(t, attached(false))
    const all = stops.at(-1)!.atStop.join('\n')
    for (const kind of ['container ', 'network ', 'folder ', 'record '])
      assert.ok(all.includes(kind), `an open proxy has a ${kind}`)
    isNone(unrepaired(stops, thing => !thing.startsWith('folder ')))
  })
  test('the next start removes the folder of the sockets', () =>
    isNone(unrepaired(stops, thing => SOCKETS.test(thing))))
})

test('Kovo is killed while it drops that proxy: the next start removes the rest', async t => {
  const stops = await stopsOf(t, attached(true))
  assertRemoves(stops)
  isNone(unrepaired(stops, () => true))
})
