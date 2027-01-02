import assert from 'node:assert/strict'
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { labForkIds } from '../src/server/core/ids/lab-ids.ts'
import { entropyServes, independentBootOf } from '../src/server/core/ports/fork-entropy.ts'
import { InstalledLabCopies } from '../src/server/runtime/lab/lab-fork-adapter-installed.ts'
import { CopyWatch, bindForkColdRestart } from '../src/server/runtime/lab/lab-fork-cold-restart.ts'
import { openForkLifetime } from '../src/server/runtime/lab/lab-fork-lifetime.ts'
import { LaunchedCopy } from '../src/server/runtime/lab/lab-launched-copy.ts'
import { writeLabForkTarget } from '../src/server/runtime/lab/lab-proxy-relay.ts'
import {
  LabPhysicalSensorJournal,
  processHostOrderClock,
} from '../src/server/runtime/lab/physical-sensor-envelope.ts'
import type { SiblingNetnsOwner } from '../src/server/runtime/lab/lab-fork-netns-peers.ts'
import type { DockerRunner } from '../src/server/runtime/lab/lab-proxy-spec.ts'
import { bootedForkLab } from './helpers/booted-fork-lab.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { fakeLabCopyGate } from './helpers/fake-lab-copy-gate.ts'

const APP_ID = 'a'.repeat(64)
const FORK = 'fork-a'
const NETWORK = 'fork-ingress'
const APP_BRIDGES = ['fork-db', 'fork-sidecar'].map(bridge => ({ bridge, aliases: [] }))
const BEFORE = '2026-01-01T00:00:00.123456781Z'
const AFTER = '2026-01-01T00:00:00.123456782Z'
const SIGNAL = new AbortController().signal
const COLD_RESTART = { kind: 'cold_restart_container' } as const

const sibling = (name: string, netnsOwner: SiblingNetnsOwner) => ({
  ...{ live: { id: `id-${name}`, name }, netnsOwner },
})
/** Siblings on networks of their own, or in that of one which has its own: a restart of the app reaches none of them. */
const ELSEWHERE = [
  sibling('store', {
    ...{ kind: 'own', endpoints: [] },
    hostIdentity: { hostname: 'store', domainname: '' },
  }),
  sibling('store-helper', { kind: 'sibling', name: 'store' }),
]

const makeDir = (t: TestContext): string => {
  const dir = mkdtempSync(join(tmpdir(), 'fork-restart-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

async function fixture(
  t: TestContext,
  fault:
    | 'none'
    | 'ingress_detached'
    | 'bridge_detached'
    | 'same_pid'
    | 'same_time'
    | 'timeout'
    | 'exit'
    | 'cancel' = 'none',
  siblings = ELSEWHERE,
) {
  const dir = makeDir(t)
  const targetPath = join(dir, `fork-${FORK}.target`)
  writeLabForkTarget(dir, labForkIds.of(FORK), '172.18.0.2', 8080)
  const handledRoutes: string[] = []
  const http = await listenDisposable(t, (_req, res) => {
    if (existsSync(targetPath)) handledRoutes.push(readFileSync(targetPath, 'utf8'))
    res.writeHead(fault === 'timeout' || fault === 'exit' ? 503 : 200).end()
  })
  const calls: string[][] = []
  const events: string[] = []
  const starting = Promise.withResolvers<void>()
  let running = true
  let started = false
  const docker: DockerRunner = async (argv, signal) => {
    calls.push(argv)
    assert.equal(argv.at(-1), APP_ID)
    if (argv[0] === 'stop') {
      assert.deepEqual(argv, ['stop', '--time', '0', APP_ID])
      assert.equal(existsSync(targetPath), false)
      running = false
      return ''
    }
    if (argv[0] === 'start') {
      assert.deepEqual(argv, ['start', APP_ID])
      assert.equal(running, false)
      if (fault === 'cancel') {
        starting.resolve()
        assert.ok(signal)
        await new Promise<void>((_resolve, reject) => {
          signal.addEventListener('abort', () => reject(signal.reason), { once: true })
        }).finally(() => events.push('start ended'))
      }
      started = running = true
      return ''
    }
    if (argv[0] === 'logs') return ''
    assert.equal(argv[0], 'inspect')
    const format = argv[4]
    if (format === '{{json .Config.Env}}') return '[]'
    if (format === '{{json .State}}') {
      const alive = running && fault !== 'exit'
      return JSON.stringify({
        Running: alive,
        Status: alive ? 'running' : 'exited',
        ExitCode: alive ? 0 : 1,
        OOMKilled: false,
      })
    }
    assert.match(format ?? '', /\.State\.StartedAt.*\.State\.Pid.*\.NetworkSettings\.Networks/)
    const networks: Record<string, { IPAddress: string }> = {
      [NETWORK]: { IPAddress: started ? '172.18.0.8' : '172.18.0.2' },
      'fork-db': { IPAddress: '172.19.0.2' },
      'fork-sidecar': { IPAddress: '172.20.0.2' },
    }
    if (started && fault === 'ingress_detached') delete networks[NETWORK]
    if (started && fault === 'bridge_detached') delete networks['fork-sidecar']
    return JSON.stringify([
      APP_ID,
      started && fault !== 'same_time' ? AFTER : BEFORE,
      started && fault !== 'same_pid' ? 201 : 101,
      running,
      networks,
    ])
  }
  const lifetime = openForkLifetime(labForkIds.of(FORK), async () => {
    events.push('reap')
    return { kind: 'gone', faults: [] }
  })
  t.after(() => lifetime.close())
  const pod = {
    endpoint: { kind: 'host' } as const,
    docker: async () => JSON.stringify([APP_ID, BEFORE]),
  }
  const launched = { runId: 'run-a', forkId: labForkIds.of(FORK), containerName: 'app' }
  const { copy } = await LaunchedCopy.read(pod, { ...launched, siblings: [] }, SIGNAL)
  let process = 'old'
  const watchForkSensors = async (watched: LaunchedCopy) => {
    assert.equal(watched, copy)
    const pid = `${process} PID`
    if (process === 'new') events.push(`watch ${pid}`)
    process = 'new'
    return { kind: 'watched', release: async () => void events.push(`unwatch ${pid}`) } as const
  }
  const watch = await CopyWatch.start(watchForkSensors, copy, SIGNAL)
  const coldRestart = bindForkColdRestart(
    {
      docker,
      containerId: APP_ID,
      forkId: labForkIds.of(FORK),
      isolation: { network: NETWORK, appBridges: APP_BRIDGES },
      siblings,
      proxyDir: dir,
      port: 8080,
      health: {
        origin: `http://127.0.0.1:${http.port}`,
        healthPath: '/health',
        timeoutMs: fault === 'timeout' ? 100 : 2_000,
      },
    },
    lifetime,
    watch,
  )
  return {
    coldRestart,
    calls,
    events,
    handledRoutes,
    lifetime,
    starting: starting.promise,
    targetPath,
  }
}

test('cold restart targets only the fork app ID and attests the healthy new process through its rebound ingress', async t => {
  const { coldRestart, calls, events, handledRoutes, lifetime, targetPath } = await fixture(t)
  const result = await coldRestart(SIGNAL)
  assert.equal(result.kind, 'restarted', JSON.stringify(result))
  assert.deepEqual(result.before, {
    bootId: `${APP_ID}@${BEFORE}`,
    containerId: APP_ID,
    pid: 101,
    startedAt: BEFORE,
  })
  assert.deepEqual(result.after, {
    bootId: `${APP_ID}@${AFTER}`,
    containerId: APP_ID,
    pid: 201,
    startedAt: AFTER,
  })
  assert.ok(result.attestedAtMs >= result.requestedAtMs)
  assert.ok(
    Object.isFrozen(result) && Object.isFrozen(result.before) && Object.isFrozen(result.after),
  )
  const lifecycle = calls.filter(([verb]) => verb !== 'inspect')
  assert.deepEqual(lifecycle, [
    ['stop', '--time', '0', APP_ID],
    ['start', APP_ID],
  ])
  assert.deepEqual(handledRoutes, ['172.18.0.8:8080\n'])
  assert.equal(readFileSync(targetPath, 'utf8'), '172.18.0.8:8080\n')
  await lifetime.close()
  assert.deepEqual(events, ['unwatch old PID', 'watch new PID', 'unwatch new PID', 'reap'])
})

for (const [fault, stage] of [
  ['ingress_detached', 'network'],
  ['bridge_detached', 'network'],
  ['same_time', 'boot'],
  ['same_pid', 'boot'],
  ['timeout', 'health'],
  ['exit', 'health'],
] as const) {
  test(`cold restart fails closed on ${fault}`, async t => {
    const { coldRestart, handledRoutes, targetPath } = await fixture(t, fault)
    const out = await coldRestart(SIGNAL)
    assert.equal(out.kind, 'failed', JSON.stringify(out))
    assert.equal(out.stage, stage)
    if (fault === 'exit') assert.match(out.detail, /stopped before its health check passed/)
    if (fault === 'timeout') assert.match(out.detail, /health check timed out/)
    if (stage !== 'health') assert.deepEqual(handledRoutes, [])
    assert.equal(existsSync(targetPath), false)
  })
}

test('an app whose network other containers joined is not restarted: each is named and nothing is stopped', async t => {
  const joined = ['auth-proxy', 'cache'].map(name => sibling(name, { kind: 'primary' }))
  const f = await fixture(t, 'none', [...ELSEWHERE, ...joined])
  assert.deepEqual(await f.coldRestart(SIGNAL), {
    ...{ kind: 'unsupported', reason: 'shared_network' },
    containers: ['auth-proxy', 'cache'],
  })
  assert.deepEqual(f.calls, [])
  assert.equal(readFileSync(f.targetPath, 'utf8'), '172.18.0.2:8080\n', 'the fork still serves')
  await f.lifetime.close()
  assert.deepEqual(f.events, ['unwatch old PID', 'reap'])
})

test('closing the fork cancels and drains the restart before reaping, with no overlapping lifecycle commands', async t => {
  const active = await fixture(t, 'cancel')
  const other = await fixture(t)
  const restart = active.coldRestart(SIGNAL)
  await active.starting
  const overlap = await active.coldRestart(SIGNAL)
  assert.ok(overlap.kind === 'failed' && overlap.stage === 'busy')
  assert.equal((await other.coldRestart(SIGNAL)).kind, 'restarted')
  await active.lifetime.close()
  assert.equal((await restart).kind, 'aborted')
  assert.deepEqual(active.events, ['start ended', 'unwatch old PID', 'reap'])
  assert.equal((await active.coldRestart(SIGNAL)).kind, 'aborted')
  assert.deepEqual(
    active.calls.map(([verb]) => verb),
    ['inspect', 'stop', 'start'],
  )
})

test('a fork whose new watch fails after a restart says that nobody watches it, and ends each watch once', async t => {
  const ended: number[] = []
  let broken = false
  const { port, router } = await bootedForkLab(t, {
    sensors: {
      watchForkSensors: async () => {
        if (broken) throw new Error('the collector is gone')
        const at = ended.push(0) - 1
        const release = async () => void (ended[at]! += 1)
        return { kind: 'watched', release }
      },
      journal: new LabPhysicalSensorJournal(1 << 20, Date.now, processHostOrderClock()),
      execObserver: {
        status: () => assert.fail('no round asks for it'),
        fence: async () => ({ kind: 'drained' }),
      },
    },
  })
  const out = await port.fork(SIGNAL, COLD_RESTART)
  assert.ok(out.kind === 'forked', JSON.stringify(out))
  const { fork } = out
  assert.equal(fork.sensorWatch(), 'watched')
  broken = true
  const restart = await fork.coldRestart(SIGNAL)
  assert.ok(restart.kind === 'failed', JSON.stringify(restart))
  assert.equal(restart.stage, 'sensors')
  assert.match(restart.detail, /the collector is gone/)
  assert.equal(fork.sensorWatch(), 'refused')
  await fork.dispose()
  await router.disposeAll()
  assert.ok(ended.length > 0)
  assert.deepEqual(new Set(ended), new Set([1]), 'each watch is ended exactly once')
})

test('cold restart checkout excludes canonical, snapshot and installed targets', async t => {
  assert.equal(entropyServes({ kind: 'canonical_live' }, COLD_RESTART), false)
  assert.equal(
    entropyServes(
      {
        kind: 'template_clone',
        templateId: 'template',
        cloneId: 'clone',
        vmgenidUuid: 'generation',
      },
      COLD_RESTART,
    ),
    false,
  )
  const boot = { engine: { kind: 'host' }, containerId: APP_ID, startedAt: BEFORE } as const
  assert.equal(entropyServes(independentBootOf(boot, 'restartable_container'), COLD_RESTART), true)

  const dir = mkdtempSync(join(tmpdir(), 'installed-restart-'))
  const installed = new InstalledLabCopies(2_000, dir)
  t.after(async () => {
    try {
      await installed.disposeAll()
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })
  const gate = await fakeLabCopyGate(t)
  const port = installed.portFor('run-a', gate.at)
  assert.equal((await port.fork(SIGNAL, COLD_RESTART)).kind, 'unavailable')
  assert.deepEqual(gate.asked, [])
  const out = await port.fork(SIGNAL, { kind: 'fresh_state' })
  assert.equal(out.kind, 'forked')
  assert.equal(entropyServes(out.fork.entropy, COLD_RESTART), false)
  assert.deepEqual(await out.fork.coldRestart(SIGNAL), {
    kind: 'unsupported',
    reason: 'installed_copy',
  })
})
