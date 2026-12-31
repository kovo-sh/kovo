/**
 * What a `startLabTarget` that does not come up gives back, and in which order, by what it had taken when the stop came
 * (real LabRunner, fake container engine). Each `held` Docker call pins the moment; the stop is `stopLabTarget`.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readdirSync, rmSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import type { DockerRunner, LabConfig } from '../src/server/lab-proxy.ts'
import { LAB_PATHS, LabRunner } from '../src/server/lab-runner.ts'
import { mintLabFsSentinel, removeLabFsSentinel } from '../src/server/runtime/lab/oss-onboarder.ts'
import { forwarderCensus } from '../src/server/runtime/sandbox/container-supervisor-forwarders.ts'
import { bootedLabEngine } from './helpers/booted-lab-engine.ts'
import { withEnv } from './helpers/with-env.ts'

const runId = 'run-one-state-start'
const LAB_CONFIG: LabConfig = {
  enabled: true,
  image: 'node:24-bookworm-slim',
  startCommand: 'node /app/server.js',
  internalPort: 8080,
  healthPath: '/health',
}
const isNetworkCreate = (args: readonly string[]) => args[0] === 'network' && args[1] === 'create'
const isProxyRun = (args: readonly string[]) =>
  args[0] === 'run' && args.includes('dev.kovo.role=proxy')
const isRemoval = (args: readonly string[]) => args[1] === 'rm'

/** One removal Docker was asked for, with what the host still held at that moment. */
interface Removal {
  readonly what: string
  readonly target: string
  readonly listeners: number
  readonly scratch: number
}

function labRunnerOf(t: TestContext) {
  // Short, so that the proxy dir and its socket paths fit under it instead of falling back to the shared `/tmp`.
  const workspace = mkdtempSync('/tmp/kls-')
  const [scratch, repoDir] = [join(workspace, 't'), join(workspace, 'repo')]
  mkdirSync(scratch)
  mkdirSync(repoDir)
  writeFileSync(join(repoDir, 'server.js'), '')
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1', KOVO_TMPDIR: scratch, TMPDIR: scratch })
  const engine = bootedLabEngine(t)
  const listenersBefore = forwarderCensus().listeners
  const scratchDirs = () =>
    readdirSync(scratch).filter(name =>
      [LAB_PATHS.repoPrefix, LAB_PATHS.proxyPrefix].some(prefix => name.startsWith(prefix)),
    )
  const listeners = () => forwarderCensus().listeners - listenersBefore
  const calls: string[][] = []
  const removals: Removal[] = []
  const holds: {
    readonly matches: (args: readonly string[]) => boolean
    readonly reached: () => void
    readonly released: Promise<void>
  }[] = []
  /** The next matching call blocks until its own signal aborts it, or until `release`. */
  const hold = (matches: (args: readonly string[]) => boolean) => {
    const at = Promise.withResolvers<void>()
    const gate = Promise.withResolvers<void>()
    holds.push({ matches, reached: at.resolve, released: gate.promise })
    return { reached: at.promise, release: gate.resolve }
  }
  const docker: DockerRunner = async (args, signal, role) => {
    calls.push(args)
    if (isRemoval(args))
      removals.push({
        ...{ what: args[0] ?? '', target: args.at(-1) ?? '' },
        ...{ listeners: listeners(), scratch: scratchDirs().length },
      })
    const at = holds.findIndex(h => h.matches(args))
    const [held] = at < 0 ? [] : holds.splice(at, 1)
    // A `docker run` / `network create` whose client is killed may still have taken effect.
    const answer = await engine.docker(args, signal, role)
    if (held === undefined) return answer
    const aborted = Promise.withResolvers<never>()
    signal?.addEventListener('abort', () => aborted.reject(signal.reason), { once: true })
    held.reached()
    await Promise.race([held.released, aborted.promise])
    return answer
  }
  const runner = new LabRunner({
    ...{ docker, listSqliteFiles: engine.listSqliteFiles, stateDir: join(workspace, 'state') },
  })
  const fsSentinelMount = mintLabFsSentinel({ baseDir: workspace })
  t.after(async () => {
    await runner.stopAll()
    removeLabFsSentinel(fsSentinelMount)
    env[Symbol.dispose]()
    rmSync(workspace, { recursive: true, force: true })
  })
  const start = (labConfig: LabConfig = LAB_CONFIG) =>
    runner.startLabTarget({
      ...{ runId, environment: 'local-lab', repoDir, fsSentinelMount, labConfig },
    })
  return { runner, calls, removals, hold, start, scratchDirs, listeners, fsSentinelMount }
}

test('a stop during `network create` gives back the port, then the maybe-created network, then the dirs', async t => {
  const lab = labRunnerOf(t)
  const network = lab.hold(isNetworkCreate)
  const boot = assert.rejects(lab.start(), /cancelled by a stop request/)
  await network.reached
  assert.deepEqual([lab.listeners(), lab.scratchDirs().length], [1, 2])
  await lab.runner.stopLabTarget(runId)
  await boot
  const created = lab.calls.find(isNetworkCreate)?.at(-1)
  assert.deepEqual(lab.removals, [{ what: 'network', target: created, listeners: 0, scratch: 2 }])
  assert.deepEqual([lab.listeners(), lab.scratchDirs()], [0, []])
  assert.equal(lab.runner.fsSentinelMountFor(runId), undefined)
  assert.equal(lab.runner.supervisor.isBooting(runId), false)
})

test('a stop during the proxy `docker run` removes the maybe-started proxy, every container, then the network', async t => {
  const lab = labRunnerOf(t)
  const proxy = lab.hold(isProxyRun)
  const boot = assert.rejects(lab.start(), /cancelled by a stop request/)
  await proxy.reached
  await lab.runner.stopLabTarget(runId)
  await boot
  const launched = lab.calls
    .filter(args => args[0] === 'run')
    .map(args => args[args.indexOf('--name') + 1] ?? '')
  const [sinkhole, app, proxyName] = launched
  assert.equal(launched.length, 3)
  assert.deepEqual(
    lab.removals.map(r => r.what),
    ['container', 'container', 'container', 'image', 'network'],
  )
  // The proxy and the app go in one round, the proxy first; the network goes after every container, before the dirs.
  assert.deepEqual(
    lab.removals.filter(r => r.what !== 'image').map(r => r.target),
    [sinkhole, proxyName, app, lab.calls.find(isNetworkCreate)?.at(-1)],
  )
  for (const { listeners, scratch } of lab.removals)
    assert.deepEqual({ listeners, scratch }, { listeners: 0, scratch: 2 })
  assert.deepEqual([lab.listeners(), lab.scratchDirs()], [0, []])
})

test('a restart refused before the old lab is stopped takes nothing from the old lab', async t => {
  const lab = labRunnerOf(t)
  const old = await lab.start()
  const before = lab.calls.length
  await assert.rejects(
    lab.start({ ...LAB_CONFIG, dockerComposeFile: 'absent.yml' }),
    /Compose file not found/,
  )
  assert.equal(lab.calls.length, before, 'no Docker call')
  assert.equal(lab.runner.getTarget(runId), old)
  assert.equal(lab.runner.fsSentinelMountFor(runId), lab.fsSentinelMount)
  assert.deepEqual([lab.listeners(), lab.scratchDirs().length], [1, 2])
})

test('a stop while a restart still stops the old lab: the old lab goes, and no new network is made or removed', async t => {
  const lab = labRunnerOf(t)
  await lab.start()
  const created = lab.calls.find(isNetworkCreate)?.at(-1)
  const removal = lab.hold(isRemoval)
  const boot = assert.rejects(lab.start(), /cancelled by a stop request/)
  await removal.reached
  const stopped = lab.runner.stopLabTarget(runId)
  removal.release()
  await Promise.all([stopped, boot])
  assert.equal(lab.calls.filter(isNetworkCreate).length, 1)
  assert.deepEqual(
    lab.removals.filter(r => r.what === 'network').map(r => r.target),
    [created],
  )
  assert.equal(lab.runner.getTarget(runId), undefined)
  assert.equal(lab.runner.fsSentinelMountFor(runId), undefined)
  assert.deepEqual([lab.listeners(), lab.scratchDirs()], [0, []])
})
