/**
 * A fork checkout reports how long its topology survey waited to start and how long it ran (hermetic, < 2s, no Docker;
 * the engine CLI is the wire boundary): the real admission of `lab-fork-pg-route.ts` under the real `ForkBootMeter`.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { hostname, tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import type { TestContext } from 'node:test'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import { ForkBootMeter } from '../src/server/engine/coding-swarm/fork-boot-meter.ts'
import type { ForkCheckoutSettled } from '../src/server/engine/coding-swarm/fork-boot-meter.ts'
import type { DockerRunner } from '../src/server/lab-proxy.ts'
import { ContainerSupervisor } from '../src/server/lab-runner.ts'
import { LabForkMountCache } from '../src/server/runtime/lab/lab-fork-mount-cache.ts'
import { readmitIsolatedFork } from '../src/server/runtime/lab/lab-fork-pg-route.ts'
import { forkableAtS0 } from './helpers/forkable-at-s0.ts'
import { HERMETIC_READS } from './helpers/hermetic-db-reads.ts'
import { idOf } from './helpers/pg-fork-server-engine.ts'
import { hostForkIo } from '../src/server/runtime/lab/lab-fork-cloned-server.ts'

const RUN = 'run-survey-split'
const NETWORK = 'app-a_default'
const PRIMARY = { name: 'app-a-web-1', id: idOf('app-a-web-1') }
const HOLD_MS = 30

/** Checkouts that ask the real re-admission `surveys` times each, then refuse; every survey's `ps` waits for `hold`. */
function lab(t: TestContext, surveys = 1) {
  const stateDir = mkdtempSync(join(tmpdir(), 'kfss-'))
  t.after(() => rmSync(stateDir, { recursive: true, force: true }))
  const state = { hold: async (): Promise<void> => undefined, started: 0 }
  const doc = {
    ...{ Id: PRIMARY.id, Name: `/${PRIMARY.name}`, Mounts: [], Config: { Labels: {} } },
    State: { Status: 'running', Running: true },
    NetworkSettings: { Networks: { [NETWORK]: { Aliases: ['web'], DNSNames: [] } } },
  }
  const docker: DockerRunner = async argv => {
    if (argv[0] === 'ps') {
      state.started += 1
      await state.hold()
      return PRIMARY.id
    }
    if (argv[0] === 'network') return JSON.stringify({ [PRIMARY.id]: { Name: PRIMARY.name } })
    if (argv[0] === 'info') return JSON.stringify({ Name: hostname(), DockerRootDir: tmpdir() })
    assert.equal(argv[0], 'inspect', argv.join(' '))
    return JSON.stringify(argv.includes('--format') ? doc : [doc])
  }
  const io = hostForkIo({
    docker,
    exec: {
      run: (argv: readonly string[], s: AbortSignal) => docker([...argv], s),
      readSession: HERMETIC_READS,
    },
    supervisor: new ContainerSupervisor({ docker, stateDir, ownerPid: process.pid }),
  })
  const mountCache = new LabForkMountCache()
  const settled: ForkCheckoutSettled[] = []
  const meter = new ForkBootMeter(liveHostRuntime, checkout => void settled.push(checkout))
  const universe = meter.metered({
    kind: 'bound',
    port: {
      forkability: forkableAtS0,
      fork: async signal => {
        const input = {
          ...{ runId: RUN, networkName: NETWORK, otherNetworks: [], primary: PRIMARY },
          ...{ primaryMounts: [], replacedMounts: [], servers: [], mountCache, signal },
          externalBridgePeerIds: new Set<string>(),
        }
        for (let i = 0; i < surveys; i += 1)
          assert.deepEqual(await readmitIsolatedFork(io, input, []), { kind: 'admitted' })
        return { kind: 'unavailable', reason: 'template_retargeting' }
      },
    },
  })
  assert.ok(universe.kind === 'bound')
  const { port } = universe
  const checkout = (
    purpose: 'prove' | 'explore',
    signal: AbortSignal = AbortSignal.timeout(4_000),
  ) => port.fork(signal, purpose, { kind: 'fresh_state' })
  return { state, settled, checkout }
}

/** Hold the first survey until `release`; later ones run through. */
function holdFirst(h: ReturnType<typeof lab>) {
  const reached = Promise.withResolvers<void>()
  const gate = Promise.withResolvers<void>()
  h.state.hold = async () => {
    if (h.state.started > 1) return
    reached.resolve()
    await gate.promise
  }
  return { reached: reached.promise, release: () => gate.resolve() }
}

const splitOf = (settled: readonly ForkCheckoutSettled[], purpose: 'prove' | 'explore') => {
  const checkout = settled.find(c => c.purpose === purpose)
  assert.ok(checkout?.surveyWaitMs !== undefined && checkout.surveyRunMs !== undefined)
  const { waitMs, surveyWaitMs, surveyRunMs } = checkout
  assert.ok(Number.isFinite(surveyWaitMs) && surveyWaitMs >= 0, `${surveyWaitMs}`)
  assert.ok(Number.isFinite(surveyRunMs) && surveyRunMs >= 0, `${surveyRunMs}`)
  return { waitMs, surveyWaitMs, surveyRunMs }
}

const pause = (ms: number) => new Promise<void>(resolve => setTimeout(resolve, ms))

test('a checkout reports the wait and the run of its own survey', async t => {
  const h = lab(t)
  h.state.hold = () => pause(HOLD_MS)
  await h.checkout('prove')
  assert.equal(h.settled.length, 1)
  const { surveyWaitMs, surveyRunMs } = splitOf(h.settled, 'prove')
  assert.ok(surveyRunMs > surveyWaitMs, `${surveyRunMs} / ${surveyWaitMs}`)
})

test('a checkout that asks while a survey runs reports its wait for the next one, apart from the first', async t => {
  const h = lab(t)
  const held = holdFirst(h)
  const first = h.checkout('explore')
  await held.reached
  const second = h.checkout('prove')
  await pause(HOLD_MS)
  assert.equal(h.state.started, 1, 'survey 2 waits for survey 1')
  held.release()
  await Promise.all([first, second])
  assert.equal(h.state.started, 2)
  const ran = splitOf(h.settled, 'explore')
  const joined = splitOf(h.settled, 'prove')
  assert.ok(joined.surveyWaitMs > 0)
  assert.ok(joined.surveyWaitMs > ran.surveyWaitMs, 'only the second waited for a running survey')
  assert.ok(ran.surveyRunMs > joined.surveyRunMs, 'only the first survey was held')
})

test('several surveys of one checkout add up', async t => {
  const h = lab(t, 2)
  h.state.hold = () => pause(HOLD_MS)
  await h.checkout('prove')
  assert.equal(h.state.started, 2)
  const { surveyRunMs } = splitOf(h.settled, 'prove')
  // Timers may fire up to 1 ms early.
  assert.ok(surveyRunMs >= 2 * (HOLD_MS - 1), `${surveyRunMs}`)
})

test('a checkout without a survey, or aborted before its survey started, reports no split', async t => {
  const none = lab(t, 0)
  await none.checkout('prove')
  const h = lab(t)
  const held = holdFirst(h)
  const first = h.checkout('explore')
  await held.reached
  const caller = new AbortController()
  const gone = h.checkout('prove', caller.signal)
  caller.abort(new Error('caller gone'))
  await assert.rejects(gone, /caller gone/)
  held.release()
  await first
  const aborted = h.settled.find(c => c.outcome === 'aborted')
  for (const checkout of [none.settled[0], aborted]) {
    assert.ok(checkout)
    assert.equal('surveyWaitMs' in checkout || 'surveyRunMs' in checkout, false)
  }
})
