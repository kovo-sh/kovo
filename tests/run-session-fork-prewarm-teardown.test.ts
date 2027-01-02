/**
 * Post-seed `t=0` fork prewarm through the REAL `runRunSession` (`--local-lab --origin` attach mode) over the real
 * shared LabRunner, whose container CLI is a PATH `docker` shim (the engine's outer edge; zero internal mocks): the
 * attached primary and every fork answer on real loopback HTTP servers, and the SQLite DB is in the primary's rootfs, which a freeze commits.
 *
 * - Ordering: the `S_0` freeze starts strictly after the attach boot facts settle (`lab.attach.boot_facts`).
 * - Single flight + hot checkout: ONE `S_0` freeze; Turn 1's `fork()` takes the ready standby with no engine call.
 * - Early abort: a session closing mid-freeze / mid-standby-boot removes `S_0` only after the blocked `commit`
 *   exits, stops + removes the standby container, and leaves no container or `S_0` behind.
 * - Pause / resume: a second session on the same run id prewarms and forks again.
 * - No wasted prewarm: a `--no-llm` session and a remote target trigger no freeze and no fork boot.
 * - No false ready: a prewarm whose universe cannot fork emits `fork_prewarm.unavailable` with its reason.
 * - Round trip: the `fork_prewarm.*` events and one `fork_launch.settled` per fork boot are read back from the run's SQLite store with their fields.
 */
import assert from 'node:assert/strict'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import type { TestContext } from 'node:test'
import { composeRun } from '../src/server/app/compose/compose-run.ts'
import { PersonaAuthManager } from '../src/server/boundary/auth/persona-auth.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import { LAB_PROXY_IMAGE_DEFAULT } from '../src/server/lab-proxy.ts'
import { independentBootOf } from '../src/server/core/ports/fork-entropy.ts'
import { getSharedLabRunner } from '../src/server/lab-runner.ts'
import { runRunSession } from '../src/server/orchestration/run-session.ts'
import type { RunSession, TurnSource } from '../src/server/orchestration/run-session.ts'
import { disposeRunScope } from '../src/server/run-disposers.ts'
import { Store } from '../src/server/store.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { shimListings } from './helpers/sqlite-archives.ts'
import { withEnv } from './helpers/with-env.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'
import { FRESH_STATE } from './helpers/fork-db-ports.ts'
import { placeRun } from './helpers/place-run.ts'
import { sourceDirOf } from './helpers/source-repo.ts'

/** `node proxy.cjs <proxy dir> <fork port>`: the attach proxy container's process. */
const PROXY_PROCESS = `
const fs = require('node:fs'), net = require('node:net'), path = require('node:path')
const [dir, port] = process.argv.slice(2)
net.createServer({ allowHalfOpen: true }, client => {
  client.on('error', () => client.destroy())
  client.once('data', chunk => {
    const end = chunk.indexOf(10)
    const target = path.join(dir, 'fork-' + chunk.subarray(5, end) + '.target')
    if (chunk.subarray(0, 5).toString() !== 'FORK ' || !fs.existsSync(target)) return client.destroy()
    const app = net.connect({ port: Number(port), host: '127.0.0.1', allowHalfOpen: true })
    app.on('error', () => client.destroy())
    app.write(chunk.subarray(end + 1))
    client.pipe(app).pipe(client)
  })
}).listen(path.join(dir, 'fork.sock'))
setInterval(() => fs.existsSync(dir) || process.exit(0), 200)
`

const STARTED_AT = '2026-01-01T00:00:00Z'
/** The engine's id of a container: one for each fork app, and one all others share. The shim runs this source too. */
const engineIdOf = (name: string) =>
  name.startsWith('kovo-lab-fork-')
    ? Buffer.from(name).toString('hex').padEnd(64, '0')
    : 'e'.repeat(64)

/**
 * The `docker` CLI shim: one attached compose container (`cfg.user`, no named volume, SQLite at `/data/app.db`)
 * publishing `cfg.port`. The run's attach proxy is a detached process serving `fork.sock` in its mounted dir (every fork answers from `cfg.forkPort`) until its container is stopped or its
 * dir is gone.
 * Every argv is logged to `calls.jsonl`; while `gate-freeze` exists the `S_0` freeze (the `commit` of the live
 * rootfs) blocks, while `gate-run` exists a fork `run` blocks, and either logs `{exit}` when it leaves (SIGTERM
 * included). Engine reads this fixture does not model exit 1.
 */
function writeDockerShim(dir: string, cfg: { port: number; forkPort: number; user: string }): void {
  const shim = `#!${process.execPath}
const fs = require('node:fs'), path = require('node:path')
const DIR = path.dirname(process.argv[1]), a = process.argv.slice(2)
const log = v => fs.appendFileSync(path.join(DIR, 'calls.jsonl'), JSON.stringify(v) + '\\n')
// Before the call is logged: the test may close the session, and so end this process, as soon as it reads the call.
let leave = code => process.exit(code)
process.on('SIGTERM', () => leave(143))
log(a)
const CFG = ${JSON.stringify(cfg)}
const ID = ${JSON.stringify('c0ffee'.padEnd(64, '0'))}, PROJECT = 'app-a'
const PORTS = { '8080/tcp': [{ HostIp: '127.0.0.1', HostPort: String(CFG.port) }] }
const ENV = ['DATABASE_URL=sqlite:///data/app.db']
const NET = 'app-a_default'
const DOC = {
  Id: ID, Name: '/app-a-web-1', Image: 'sha256:' + 'a'.repeat(64),
  State: { Status: 'running', Running: true, Pid: 4242, StartedAt: '2026-01-01T00:00:00Z' },
  Config: {
    Env: ENV, Entrypoint: null, Cmd: ['node', 'server.js'], WorkingDir: '/', User: CFG.user, Hostname: ID.slice(0, 12),
  },
  HostConfig: { NetworkMode: NET },
  Mounts: [],
  NetworkSettings: { Ports: PORTS, Networks: { [NET]: { NetworkID: 'net-' + NET, Aliases: ['web'] } } },
}
const FROZEN = path.join(DIR, 'paused')
DOC.State.Paused = fs.existsSync(FROZEN)
const engineIdOf = ${engineIdOf.toString()}
const ok = (s = '') => { process.stdout.write(s); process.exit(0) }
const fail = m => { process.stderr.write(m); process.exit(1) }
const blockOn = (gate, what, then) => {
  leave = code => { log({ exit: what, code }); if (code === 0) then(); else process.exit(code) }
  const poll = () => (fs.existsSync(path.join(DIR, gate)) ? setTimeout(poll, 10) : leave(0))
  poll()
}
const fmt = a[0] === 'inspect' ? a[a.indexOf('--format') + 1] : ''
if (a[0] === 'ps') {
  const f = a.indexOf('--filter')
  if (f === -1) ok(ID + '\\n')
  const v = a[f + 1]
  ok(v === 'label=io.podman.compose.project=' + PROJECT || v === 'label=com.docker.compose.project=' + PROJECT ? ID + '\\n' : '')
}
// The engine runs on this host, and lists its one container whole.
if (a[0] === 'image' && a[1] === 'inspect' && a.at(-1) === ${JSON.stringify(LAB_PROXY_IMAGE_DEFAULT)}) ok('sha256:e\\n')
if (a[0] === 'info') ok(JSON.stringify({ Name: require('node:os').hostname(), DockerRootDir: '/var/lib/docker' }) + '\\n')
if (a[0] === 'inspect' && !a.includes('--format') && a.slice(3).join() === ID) ok(JSON.stringify([DOC]) + '\\n')
if (a[0] === 'inspect' && a.at(-1) === ID) {
  if (fmt.startsWith('[{{json .ID}},{{json .NetworkSettings.Ports}}'))
    ok(JSON.stringify([ID, PORTS, { 'com.docker.compose.project': PROJECT }]) + '\\n')
  if (fmt === '{{json .Config.Healthcheck}}') ok('null\\n')
  if (fmt === '{{json .}}')
    ok(JSON.stringify(DOC) + '\\n')
  if (fmt.startsWith('[{{json .Name}}')) ok(JSON.stringify(['/app-a-web-1', ENV, '/', [], null]) + '\\n')
}
// Every fork runs on its own bridge (\`net-<fork>\` records it), which the run's proxy joins.
if (a[0] === 'network' && a[1] === 'inspect') ok(JSON.stringify({ [ID]: { Name: 'app-a-web-1' } }) + '\\n')
if (a[0] === 'network' && a[1] === 'create') ok(a.at(-1) + '-id\\n')
if (a[0] === 'network' && ['connect', 'disconnect', 'rm'].includes(a[1])) ok('')
if (a[0] === 'inspect' && fmt === '{{json .NetworkSettings.Networks}}' && String(a.at(-1)).startsWith('kovo-lab-fork-'))
  ok(JSON.stringify({ [fs.readFileSync(path.join(DIR, 'net-' + a.at(-1)), 'utf8')]: { IPAddress: '10.89.0.10' } }) + '\\n')
const pidOf = name => path.join(DIR, 'pid-' + name)
if (a[0] === 'run' && a.includes('dev.kovo.role=attach-proxy')) {
  const name = a[a.indexOf('--name') + 1]
  const dir = /source=([^,]+),target=.kovo-proxy/.exec(a[a.indexOf('--mount') + 1])[1]
  const proxy = require('node:child_process').spawn(
    process.execPath, [path.join(DIR, 'proxy.cjs'), dir, String(CFG.forkPort)], { detached: true, stdio: 'ignore' })
  fs.writeFileSync(pidOf(name), String(proxy.pid))
  proxy.unref()
  ok('e'.repeat(64) + '\\n')
}
if (fmt === '{{.Name}}\\t{{.State.Status}}')
  ok(a.slice(a.indexOf('--format') + 2).map(n => '/' + n + '\\trunning\\n').join(''))
if (fmt.startsWith('[{{json .ID}},{{json .State.StartedAt}}'))
  ok(JSON.stringify([engineIdOf(String(a.at(-1))), '${STARTED_AT}']) + '\\n')
const argv = a
${shimListings(['/data/app.db'])}
if (a[0] === 'pause') { fs.writeFileSync(FROZEN, ''); ok('') }
if (a[0] === 'unpause') { fs.rmSync(FROZEN); ok('') }
if (a[0] === 'diff') ok('C /data/app.db\\n')
if (a[0] === 'commit') return blockOn('gate-freeze', 'freeze', () => ok('sha256:' + 'e'.repeat(64) + '\\n'))
if (a[0] === 'image' && a[1] === 'rm') ok('')
if (a[0] === 'volume') ok('')
// SQLite looks at a copy of the frozen file, and finds it whole.
if (a[0] === 'run' && a.some(w => /^kovo-lab-sql(read|copy)-/.test(w))) ok('')
if (a[0] === 'exec' && a.some(w => w.startsWith('kovo-lab-sqlread-'))) ok(a.includes('node') ? 'whole\\n' : '')
if (a[0] === 'run' && a.includes('dev.kovo.role=fork'))
  fs.writeFileSync(path.join(DIR, 'net-' + a[a.indexOf('--name') + 1]), a[a.indexOf('--network') + 1])
if (a[0] === 'run' && a.includes('dev.kovo.role=fork')) return blockOn('gate-run', 'fork_run', () => ok('f'.repeat(64) + '\\n'))
if (a[0] === 'container' && (a[1] === 'stop' || a[1] === 'rm')) {
  if (fs.existsSync(pidOf(a.at(-1)))) {
    process.kill(Number(fs.readFileSync(pidOf(a.at(-1)), 'utf8')), 'SIGKILL')
    fs.rmSync(pidOf(a.at(-1)))
  }
  ok('')
}
if (a[0] === 'stats') ok(a.filter(n => n.startsWith('kovo-lab-')).map(n => n + '\\t48MiB / 2GiB\\n').join(''))
fail('unhandled ' + JSON.stringify(a))
`
  writeFileSync(join(dir, 'proxy.cjs'), PROXY_PROCESS)
  writeFileSync(join(dir, 'docker'), shim)
  chmodSync(join(dir, 'docker'), 0o755)
}

type Call = readonly string[] | { readonly exit: string; readonly code: number }

const callsOf = (dir: string): Call[] =>
  existsSync(join(dir, 'calls.jsonl'))
    ? readFileSync(join(dir, 'calls.jsonl'), 'utf8')
        .split('\n')
        .filter(l => l.length > 0)
        .map(l => JSON.parse(l) as Call)
    : []

const isArgv = (c: Call): c is readonly string[] => Array.isArray(c)
const isFreeze = (c: Call): boolean => isArgv(c) && c[0] === 'commit'
const isForkRun = (c: Call): boolean =>
  isArgv(c) && c[0] === 'run' && nameOf(c).startsWith('kovo-lab-fork-')
const nameOf = (c: readonly string[]): string => c[c.indexOf('--name') + 1] ?? ''
/** The image a freeze commits the rootfs to. */
const frozenImage = (c: readonly string[]): string => c.at(-1) ?? ''

/** Every `S_0` a freeze wrote is removed afterwards, and every fork container launched is stopped + removed. */
function assertNothingLeft(calls: readonly Call[]): void {
  const argvs = calls.filter(isArgv)
  for (const s0 of argvs.filter(isFreeze).map(frozenImage))
    assert.ok(
      argvs.some(c => c.join(' ') === `image rm --force ${s0}`),
      `S_0 ${s0} is removed: ${JSON.stringify(argvs)}`,
    )
  for (const name of argvs.filter(isForkRun).map(nameOf)) {
    assert.ok(
      argvs.some(c => c.join(' ') === `container stop --time 0 ${name}`),
      `${name} is stopped`,
    )
    assert.ok(
      argvs.some(c => c.join(' ') === `container rm --force --volumes ${name}`),
      `${name} is removed`,
    )
  }
}

async function until(cond: () => boolean, what: string): Promise<void> {
  for (let round = 0; round < 1_000; round++) {
    if (cond()) return
    await new Promise(resolve => setTimeout(resolve, 10))
  }
  assert.fail(`never observed: ${what}`)
}

interface Harness {
  readonly storage: Store
  readonly runId: string
  readonly shimDir: string
  readonly calls: () => Call[]
  readonly events: () => { kind: string; detail: Record<string, unknown> }[]
  readonly session: <R>(source: TurnSource<R>) => Promise<R>
}

async function harness(
  t: TestContext,
  target: 'attach' | 'remote',
  user = '1000:1000',
): Promise<Harness> {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-fork-prewarm-'))
  const shimDir = join(dir, 'bin')
  mkdirSync(shimDir)
  // The attached primary and every fork's published port answer on real loopback servers.
  const { port } = await listenDisposable(t, (_req, res) => res.end('ok'))
  const { port: forkPort } = await listenDisposable(t, (_req, res) => res.end('ok'))
  writeDockerShim(shimDir, { port, forkPort, user })
  const env = withEnv({
    KOVO_ALLOW_LOCAL_LAB: '1',
    PATH: `${shimDir}:${process.env.PATH ?? ''}`,
    DOCKER_HOST: 'unix:///run/kovo-test/docker.sock',
    KOVO_LAB_STATE_DIR: join(dir, 'lab-state'),
    // No snapshot bundle: a developer host with one would stock a VM clone beside the scripted container boot.
    HOME: dir,
  })
  const storage = new Store(dir)
  // The production singleton `openRunSession` peeks (`--local-lab` creates it before any run opens).
  const labRunner = getSharedLabRunner()
  const { runId } = await setupApprovedRun(
    storage,
    target === 'attach'
      ? {
          environment: 'local-lab',
          seeds: [`http://127.0.0.1:${port}`],
          tier: 2,
          budgetRequests: 10,
        }
      : {
          environment: 'public',
          seeds: ['https://app-a.example.test'],
          tier: 2,
          budgetRequests: 10,
        },
  )
  placeRun(storage, runId, { status: 'running', phase: 'threat_model' })
  t.after(async () => {
    rmSync(join(shimDir, 'gate-freeze'), { force: true })
    rmSync(join(shimDir, 'gate-run'), { force: true })
    await labRunner.disposeAttachForks(runId)
    await labRunner.disposeBootedForks(runId)
    disposeRunScope(runId)
    storage.close()
    rmSync(dir, { recursive: true, force: true })
    env[Symbol.dispose]()
  })
  const session = <R>(source: TurnSource<R>): Promise<R> => {
    const graph = composeRun(
      {
        storage,
        broker: new RequestBroker({ resolve: async () => [] }),
        personaAuth: new PersonaAuthManager(),
        canaryBroker: new CanaryBroker({ storage }),
        profiles: [],
        signal: new AbortController().signal,
        maxDurationMs: 60_000,
        permitted: () => true,
      },
      storage.run(runId),
    )
    return runRunSession(graph, storage.run(runId), source, sourceDirOf(storage, runId))
  }
  return {
    storage,
    runId,
    shimDir,
    calls: () => callsOf(shimDir),
    events: () => storage.eventsAfter(runId, 0, 10_000),
    session,
  }
}

const kindsOf = (h: Harness, prefix: string): string[] =>
  h.events().flatMap(e => (e.kind.startsWith(prefix) ? [e.kind] : []))

const sourceOf = <R>(
  kind: 'llm' | 'null',
  drive: (s: RunSession) => Promise<R>,
): TurnSource<R> => ({
  kind,
  worker: { title: 'fork prewarm probe', objective: 'settle cleanly' },
  prepare: (_g, run) => run,
  drive,
})

/** Turn 1: wait for the ready standby, then check one fork out (the engine calls made meanwhile are returned). */
async function turnOneFork(h: Harness, session: RunSession) {
  await until(
    () => kindsOf(h, 'fork_prewarm.').includes('fork_prewarm.ready'),
    'fork_prewarm.ready',
  )
  assert.equal(session.forkUniverse.kind, 'bound')
  if (session.forkUniverse.kind !== 'bound') throw new Error('unbound fork universe')
  const before = h.calls().length
  const outcome = await session.forkUniverse.port.fork(
    new AbortController().signal,
    'explore',
    FRESH_STATE,
  )
  const during = h.calls().slice(before)
  if (outcome.kind !== 'forked') return { kind: outcome.kind, reason: outcome.reason, during }
  const { entropy, forkId } = outcome.fork
  return { kind: outcome.kind, entropy, forkId, during }
}

test('post-seed prewarm: ONE S_0 freeze after the boot facts, and Turn 1 checks out the hot standby', async t => {
  const h = await harness(t, 'attach')
  const turn = await h.session(sourceOf('llm', session => turnOneFork(h, session)))
  const calls = h.calls()
  const argvs = calls.filter(isArgv)

  // Ordering: the boot facts' healthcheck read (`seedAttachBootFacts`) precedes the first freeze.
  const bootFacts = argvs.findIndex(c => c.includes('{{json .Config.Healthcheck}}'))
  const freezes = argvs.flatMap((c, i) => (isFreeze(c) ? [i] : []))
  assert.ok(bootFacts >= 0, 'the attach boot facts were read')
  assert.equal(
    freezes.length,
    1,
    'ONE S_0 freeze (prewarm and Turn 1 share the single-flight start)',
  )
  assert.ok(freezes[0]! > bootFacts, 'the S_0 freeze starts strictly after the boot facts settle')
  const kinds = h.events().map(e => e.kind)
  assert.ok(kinds.indexOf('lab.attach.boot_facts') < kinds.indexOf('fork_prewarm.started'))

  // Hot checkout: Turn 1 gets the standby the prewarm booted, with no engine call of its own.
  const runs = argvs.filter(isForkRun)
  assert.equal(turn.kind, 'forked')
  // The first fork is the host's own: it compared that one with the live target, and gave it back.
  const parity = h.events().filter(e => e.kind === 'lab.fork.state_parity')
  assert.equal(parity.length, 1)
  const standby = { containerId: engineIdOf(nameOf(runs[1]!)), startedAt: STARTED_AT }
  assert.deepEqual(
    turn.kind === 'forked' && turn.entropy,
    independentBootOf({ engine: { kind: 'host' }, ...standby }, 'restartable_container'),
    'Turn 1 took the hot standby',
  )
  assert.deepEqual(
    turn.during.filter(isFreeze),
    [],
    'no freeze on checkout (its claim may already boot the replacement)',
  )

  // Teardown on session close: the checked-out fork and the S_0 are gone.
  assertNothingLeft(calls)

  // Write -> read round trip through the run's SQLite event store.
  const prewarm = h.events().filter(e => e.kind.startsWith('fork_prewarm.'))
  assert.deepEqual(
    prewarm.map(e => e.kind),
    ['fork_prewarm.started', 'fork_prewarm.ready'],
  )
  assert.deepEqual(prewarm[0]!.detail, { runId: h.runId })
  assert.equal(prewarm[1]!.detail.runId, h.runId)
  assert.equal(typeof prewarm[1]!.detail.elapsedMs, 'number')

  // One launch record per fork, boots the teardown cut off included; the compared fork is the first, the standby Turn 1 took the next.
  const launches = h.events().filter(e => e.kind === 'fork_launch.settled')
  assert.ok(launches.length >= runs.length)
  assert.equal(new Set(launches.map(e => e.detail.forkId)).size, launches.length)
  assert.equal(launches[0]!.detail.forkId, parity[0]!.detail.forkId)
  const { forkId, mode, backend, outcome, phases } = launches[1]!.detail
  assert.deepEqual(
    { forkId, mode, backend, outcome },
    {
      ...{ forkId: turn.kind === 'forked' && turn.forkId, mode: 'attach' },
      ...{ backend: 'sqlite_s0', outcome: 'launched' },
    },
  )
  const stages = phases as { phase: string; startMs: number; ms: number }[]
  assert.deepEqual(stages.map(p => p.phase).sort(), [
    ...['admit', 'app_boot', 'attest', 'expose'],
    ...['health', 'ingress', 'isolation', 'mounts', 'readmit'],
  ])
  assert.ok(stages.every(p => p.startMs >= 0 && p.ms >= 0))
})

test('a session closing mid-freeze removes S_0 only after the blocked commit exits', async t => {
  const h = await harness(t, 'attach')
  writeFileSync(join(h.shimDir, 'gate-freeze'), '')
  await h.session(
    sourceOf('llm', async session => {
      await until(() => h.calls().some(isFreeze), 'the blocked S_0 freeze')
      assert.equal(session.labCopy.state().kind, 'preparing', 'the Root is told while S_0 freezes')
      // The blocked engine call is released a little after close (or killed by teardown, whichever comes first).
      setTimeout(() => rmSync(join(h.shimDir, 'gate-freeze'), { force: true }), 200).unref()
    }),
  )
  const calls = h.calls()
  const exit = calls.findIndex(c => !isArgv(c) && c.exit === 'freeze')
  assert.ok(
    exit >= 0,
    `the blocked freeze exited before the session settled: ${JSON.stringify(calls)}`,
  )
  const s0 = frozenImage(calls.find(isFreeze) as readonly string[])
  const s0Removals = calls.flatMap((c, i) =>
    isArgv(c) && c[0] === 'image' && c.includes(s0) ? [i] : [],
  )
  for (const i of s0Removals) assert.ok(i > exit, 'S_0 is removed only after its commit exited')
  assert.deepEqual(
    calls.filter(isForkRun),
    [],
    'no standby launched for a session that closed mid-freeze',
  )
  assertNothingLeft(calls)
  assert.deepEqual(kindsOf(h, 'fork_prewarm.'), ['fork_prewarm.started', 'fork_prewarm.aborted'])
})

test('a session closing mid-standby-boot stops and removes the standby container', async t => {
  const h = await harness(t, 'attach')
  writeFileSync(join(h.shimDir, 'gate-run'), '')
  await h.session(
    sourceOf('llm', async () => {
      await until(() => h.calls().some(isForkRun), 'the blocked standby boot')
      setTimeout(() => rmSync(join(h.shimDir, 'gate-run'), { force: true }), 200).unref()
    }),
  )
  const calls = h.calls()
  const runs = calls.filter(isForkRun) as (readonly string[])[]
  assert.equal(runs.length, 1, 'ONE standby boot')
  assert.ok(
    calls.some(c => !isArgv(c) && c.exit === 'fork_run'),
    'the blocked standby boot exited',
  )
  assertNothingLeft(calls)
  const [launch, ...others] = h.events().filter(e => e.kind === 'fork_launch.settled')
  assert.deepEqual([launch?.detail.outcome, others.length], ['aborted', 0])
  assert.deepEqual(kindsOf(h, 'fork_prewarm.'), ['fork_prewarm.started', 'fork_prewarm.aborted'])
})

test('pause / resume: a second session on the same run id prewarms and forks again', async t => {
  const h = await harness(t, 'attach')
  const first = await h.session(sourceOf('llm', session => turnOneFork(h, session)))
  const firstCalls = h.calls().length
  const firstEvents = h.events().length
  const second = await h.session(
    sourceOf('llm', async session => {
      await until(
        () =>
          h
            .events()
            .slice(firstEvents)
            .some(e => e.kind === 'fork_prewarm.ready'),
        'the second session ready standby',
      )
      assert.deepEqual(session.labCopy.state(), { kind: 'idle' }, 'a ready copy is no longer told')
      return turnOneFork(h, session)
    }),
  )
  assert.equal(first.kind, 'forked')
  assert.equal(second.kind, 'forked', `the resumed run forks again: ${JSON.stringify(second)}`)
  const resumed = h.calls().slice(firstCalls)
  assert.equal(resumed.filter(isFreeze).length, 1, 'the resumed run freezes its own S_0')
  assert.deepEqual(kindsOf(h, 'fork_prewarm.'), [
    'fork_prewarm.started',
    'fork_prewarm.ready',
    'fork_prewarm.started',
    'fork_prewarm.ready',
  ])
  assertNothingLeft(h.calls())
})

test('no wasted prewarm: a --no-llm session and a remote target never freeze nor boot a fork', async t => {
  const attached = await harness(t, 'attach')
  await attached.session(sourceOf('null', async () => 'settled'))
  const calls = attached.calls()
  assert.ok(
    calls.some(c => isArgv(c) && c.includes('{{json .Config.Healthcheck}}')),
    'attach mode ran',
  )
  assert.deepEqual(
    calls.filter(c => isFreeze(c) || isForkRun(c)),
    [],
    '--no-llm: no freeze, no fork boot',
  )
  assert.deepEqual(kindsOf(attached, 'fork_prewarm.'), [], '--no-llm: no prewarm at all')

  const remote = await harness(t, 'remote')
  const offLab = await remote.session(
    sourceOf('llm', async session => {
      await until(
        () => kindsOf(remote, 'fork_prewarm.').includes('fork_prewarm.unavailable'),
        'the refused prewarm',
      )
      return session.labCopy.state()
    }),
  )
  assert.deepEqual(offLab, { kind: 'idle' }, 'a remote target prepares no copy')
  assert.deepEqual(remote.calls(), [], 'a remote target makes no engine call')
})

test('no false ready: a prewarm that lands on unavailable emits fork_prewarm.unavailable with its reason', async t => {
  // A root primary's SQLite file is unshareable with a non-root fork: the universe start answers `unavailable`.
  const h = await harness(t, 'attach', '0:0')
  const turn = await h.session(
    sourceOf('llm', async session => {
      await until(
        () => kindsOf(h, 'fork_prewarm.').includes('fork_prewarm.unavailable'),
        'fork_prewarm.unavailable',
      )
      if (session.forkUniverse.kind !== 'bound') throw new Error('unbound fork universe')
      return session.forkUniverse.port.fork(new AbortController().signal, 'explore', FRESH_STATE)
    }),
  )
  assert.deepEqual(turn, { kind: 'unavailable', reason: 'sqlite_root_owned' })
  const calls = h.calls()
  assert.deepEqual(
    calls.filter(c => isFreeze(c) || isForkRun(c)),
    [],
    'no S_0, no standby fork',
  )
  // Write -> read round trip through the run's SQLite event store: never `fork_prewarm.ready`.
  const prewarm = h.events().filter(e => e.kind.startsWith('fork_prewarm.'))
  assert.deepEqual(
    prewarm.map(e => e.kind),
    ['fork_prewarm.started', 'fork_prewarm.unavailable'],
  )
  const { detail } = prewarm[1]!
  assert.equal(detail.runId, h.runId)
  assert.equal(detail.reason, 'sqlite_root_owned')
  assert.equal(typeof detail.elapsedMs, 'number')
})
