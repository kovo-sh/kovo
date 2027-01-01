/**
 * Start and Stop of one lab, in every order that once ran into each other: a Start during a stop waits for it and then
 * brings up a whole lab, and the last button pressed is what happens.
 *
 * Real Start / Stop handlers (`labRpc`), `Execution`, `LabRunner` and run store; only the container program is scripted.
 * Every order is forced by a held container command.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { createActionContext } from '../src/server/app/action-context.ts'
import { labRpc } from '../src/server/app/rpc/lab.ts'
import { Execution } from '../src/server/execution.ts'
import type { DockerRunner } from '../src/server/lab-proxy.ts'
import { LabRunner, labRunRecordPath } from '../src/server/lab-runner.ts'
import { projectReposDir } from '../src/server/remediation/github-repo-sync-api.ts'
import { bootedLabEngine } from './helpers/booted-lab-engine.ts'
import { NO_CLONE_HOST, testRunSensorJournal } from './helpers/lab-run-sensor-journal.ts'
import { realRunStore } from './helpers/real-run-store.ts'
import { withEnv } from './helpers/with-env.ts'

const runId = 'run-start-during-stop'
type Argv = readonly string[]
const nameOf = (args: Argv) => args[args.indexOf('--name') + 1] ?? ''
const isNetworkCreate = (args: Argv) => args[0] === 'network' && args[1] === 'create'
const removalOf = (name: string) => (args: Argv) => args[1] === 'rm' && args.at(-1) === name

/** Fails instead of hanging when `work` waits for itself. */
const settles = async (work: Promise<unknown>, what: string) => {
  const late = Promise.withResolvers<never>()
  const timer = setTimeout(() => late.reject(new Error(`${what} never settled`)), 3_000)
  await Promise.race([work, late.promise]).finally(() => clearTimeout(timer))
}

/** A run whose lab is up, started by the real Start handler. */
async function runningLab(t: TestContext) {
  const workspace = mkdtempSync('/tmp/ksp-') // short: the proxy's socket paths must fit under it
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1', KOVO_TMPDIR: workspace, TMPDIR: workspace })
  const engine = bootedLabEngine(t)
  const calls: Argv[] = []
  const holds: {
    matches: (args: Argv) => boolean
    reached: (signal: AbortSignal | undefined) => void
    go: Promise<void>
  }[] = []
  /** The next matching container command waits until `release`. */
  const hold = (matches: (args: Argv) => boolean) => {
    const at = Promise.withResolvers<AbortSignal | undefined>()
    const gate = Promise.withResolvers<void>()
    holds.push({ matches, reached: at.resolve, go: gate.promise })
    return { reached: at.promise, release: gate.resolve }
  }
  const docker: DockerRunner = async (args, signal, role) => {
    calls.push(args)
    const at = holds.findIndex(h => h.matches(args))
    const [held] = at < 0 ? [] : holds.splice(at, 1)
    held?.reached(signal)
    await held?.go
    return engine.docker(args, signal, role)
  }
  const runner = new LabRunner({
    ...{ docker, listSqliteFiles: engine.listSqliteFiles, stateDir: join(workspace, 'state') },
  })
  const closeStore: (() => void)[] = []
  const { store, projectId } = realRunStore(fn => void closeStore.push(fn), {
    runs: [{ id: runId, status: 'complete', phase: 'complete' }],
    project: {
      environment: 'local-lab',
      labConfig: {
        ...{ enabled: true, image: 'node:24-bookworm-slim', startCommand: 'node server.js' },
        ...{ internalPort: 8080, healthPath: '/health' },
      },
    },
  })
  const repo = join(projectReposDir(store.directory, projectId), 'acme', 'api')
  mkdirSync(repo, { recursive: true })
  writeFileSync(join(repo, 'server.js'), '')
  const execution = new Execution(store, { labRunner: runner, deterministicOnly: true })
  t.after(async () => {
    await settles(execution.stop(), 'the shutdown').finally(() => {
      for (const close of closeStore) close()
      env[Symbol.dispose]()
      rmSync(workspace, { recursive: true, force: true })
    })
  })
  const ctx = createActionContext({ store: () => store, execution: () => execution })
  const start = () =>
    labRpc.startRunLab(ctx, { runId }).then(
      () => 'running',
      (error: unknown) => `refused: ${String(error)}`,
    )
  const stop = () => labRpc.stopRunLab(ctx, { runId })
  assert.equal(await start(), 'running')
  const launched = calls.filter(args => args[0] === 'run')
  const sinkhole = nameOf(launched.find(args => args.includes('dev.kovo.role=net-sinkhole')) ?? [])
  const app = runner.getTarget(runId)?.containerName ?? ''
  assert.ok(app !== '' && sinkhole !== '')
  return { runner, calls, hold, start, stop, app, sinkhole, workspace }
}

/** The lab is up, and whole: its launch profile (file sentinel, patch rebuilds) is there too. */
function assertWholeLab({ runner }: Awaited<ReturnType<typeof runningLab>>, started: string) {
  assert.equal(started, 'running', 'the Start brings the lab up')
  assert.ok(runner.getTarget(runId), 'the lab is listed')
  assert.ok(runner.fsSentinelMountFor(runId), 'the lab kept its launch profile')
}

test('a Start after the Stop has finished brings up a whole lab', async t => {
  const lab = await runningLab(t)
  await lab.stop()
  assertWholeLab(lab, await lab.start())
})

test('a Start while the old app container is being removed brings up a whole lab', async t => {
  const lab = await runningLab(t)
  const removal = lab.hold(removalOf(lab.app))
  const stopping = lab.stop()
  await removal.reached
  assert.equal(lab.runner.getTarget(runId), undefined, 'the page already offers Start')
  const starting = lab.start()
  // A boot that did not wait for the stop runs to its end while the old container is still there.
  if (lab.runner.supervisor.isBooting(runId)) await starting
  removal.release()
  await stopping
  assertWholeLab(lab, await starting)
})

test('a Start while the old wire sensors are being removed brings up a whole lab', async t => {
  const lab = await runningLab(t)
  const removal = lab.hold(removalOf(lab.sinkhole))
  const stopping = lab.stop()
  await removal.reached
  const network = lab.hold(isNetworkCreate)
  const starting = lab.start()
  // A boot that did not wait has its launch profile by now; the old stop then goes on to its last steps.
  if (lab.runner.supervisor.isBooting(runId)) await network.reached
  removal.release()
  await stopping
  network.release()
  assertWholeLab(lab, await starting)
})

test('a second Stop is answered only when the lab is really gone', async t => {
  const lab = await runningLab(t)
  const removal = lab.hold(removalOf(lab.app))
  const first = lab.stop()
  await removal.reached
  const answered: string[] = []
  const second = lab.stop().then(() => void answered.push('second'))
  await new Promise<void>(turn => void setImmediate(turn))
  assert.deepEqual(answered, [])
  removal.release()
  await Promise.all([first, second])
  assert.deepEqual(answered, ['second'])
})

test('a Stop cancels the Start that waits for the old lab to go', async t => {
  const lab = await runningLab(t)
  const removal = lab.hold(removalOf(lab.app))
  const stopping = lab.stop()
  await removal.reached
  const starting = lab.start()
  const again = lab.stop()
  assert.match(await starting, /cancelled by a stop request/, 'the Start is answered at once')
  removal.release()
  await Promise.all([stopping, again])
  assert.equal(lab.runner.supervisor.labs.read(runId).kind, 'NotRunning')
  assert.equal(lab.calls.filter(isNetworkCreate).length, 1, 'no second lab was begun')
})

test('a lab that could not be stopped cleanly is not listed, its Stop says why, and it can be started again', async t => {
  const lab = await runningLab(t)
  const stuck = () => {
    throw new Error('a copy is stuck')
  }
  const takeDown = (_: string, removeContainers: () => unknown) => [removeContainers, stuck]
  await assert.rejects(lab.runner.supervisor.stopLab(runId, { takeDown }), /a copy is stuck/)
  assert.equal(lab.runner.getTarget(runId), undefined)
  assert.equal(lab.runner.supervisor.labs.read(runId).kind, 'Failed')
  await lab.stop()
  assertWholeLab(lab, await lab.start())
})

test('a boot that fails before it takes anything leaves no boot behind: Stop answers, and Start works again', async t => {
  const lab = await runningLab(t)
  await lab.stop()
  const record = labRunRecordPath(join(lab.workspace, 'state'), runId)
  writeFileSync(record, '{', { mode: 0o600 })
  assert.match(await lab.start(), /unreadable or untrusted recovery record/)
  assert.equal(readFileSync(record, 'utf8'), '{', 'the record is left as it was')
  assert.equal(lab.runner.supervisor.isBooting(runId), false)
  await lab.stop()
  rmSync(record)
  assertWholeLab(lab, await lab.start())
})

const scratchOf = (workspace: string) =>
  readdirSync(workspace, { recursive: true, encoding: 'utf8' }).filter(path =>
    /(^|\/)kovo-lab-(repo|proxy)-[^/]*$/.test(path),
  )
/** The old lab is gone with all it had, and the cancelled relaunch took nothing. */
function assertAllGone({ runner, calls, app, workspace }: Awaited<ReturnType<typeof runningLab>>) {
  assert.equal(runner.supervisor.labs.read(runId).kind, 'NotRunning')
  assert.ok(calls.some(removalOf(app)), 'the old app container is removed')
  const network = calls.find(isNetworkCreate)?.at(-1)
  assert.ok(calls.some(args => args[0] === 'network' && args[1] === 'rm' && args[2] === network))
  assert.equal(calls.filter(isNetworkCreate).length, 1, 'no second lab was begun')
  assert.equal(runner.supervisor.hasOwnedArtifacts(runId), false)
  assert.deepEqual(scratchOf(workspace), [])
}

test('a Stop while a relaunch lets go of the copies of the old lab ends both, and the old lab is gone', async t => {
  const lab = await runningLab(t)
  assert.equal(scratchOf(lab.workspace).length, 2, 'the check below can see the scratch folders')
  const copying = lab.hold(() => true)
  const copy = lab.runner.forkPortFor(runId, { kind: 'lab' }).prewarm(t.signal)
  const answered = Promise.allSettled([copy])
  const signal = await copying.reached
  assert.ok(signal)
  const disposing = new Promise(resolve =>
    signal.addEventListener('abort', resolve, { once: true }),
  )
  const starting = lab.start()
  await settles(disposing, 'the relaunch')
  assert.equal(lab.runner.supervisor.labs.read(runId).kind, 'Booting')
  const stopping = lab.stop()
  copying.release()
  await settles(stopping, 'the Stop')
  assert.match(await starting, /cancelled by a stop request/)
  await answered
  assertAllGone(lab)
  assertWholeLab(lab, await lab.start())
})

test('a Stop while a recovery removes only the containers also removes the copies, the sensors and the services', async t => {
  const lab = await runningLab(t)
  const closed: string[] = []
  const endpoint = { socketPath: '/nonexistent.sock', loopback: null }
  await lab.runner.bindExternalServices(
    runId,
    {
      ...{ host: NO_CLONE_HOST, canonical: [], sensorJournal: testRunSensorJournal() },
      endpoints: { oidc: endpoint, smtp: endpoint, http: endpoint },
      planeCaptures: {} as never, // nobody reads what they caught
      close: async () => void closed.push('services'),
    },
    { kind: 'lab' },
    t.signal,
  )
  const copying = lab.hold(() => true)
  const copy = lab.runner.forkPortFor(runId, { kind: 'lab' }).prewarm(t.signal)
  const answered = Promise.allSettled([copy])
  const signal = await copying.reached
  assert.ok(signal)
  signal.addEventListener('abort', () => (closed.push('copies'), copying.release()))
  const removal = lab.hold(removalOf(lab.app))
  const recovered = lab.runner.supervisor.recover(runId)
  await removal.reached
  const stops = [lab.stop(), lab.stop()]
  removal.release()
  await settles(Promise.all(stops), 'the Stop')
  assert.deepEqual(closed, ['copies', 'services'], 'each once, before the Stop is answered')
  assert.ok(lab.calls.some(removalOf(lab.sinkhole)), 'the sensors are removed')
  assert.equal(lab.calls.filter(removalOf(lab.app)).length, 1, 'the app container is removed once')
  copying.release()
  await settles(Promise.all([recovered, answered]), 'the recovery')
  assertWholeLab(lab, await lab.start())
})
