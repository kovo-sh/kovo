/**
 * A fork checkout reports how long its topology survey waited to start and how long it ran (hermetic, < 2s, no Docker;
 * the engine CLI is the wire boundary): the real admission of `lab-fork-pg-route.ts` under the real `ForkBootMeter`.
 */
import assert from 'node:assert/strict'
import { subscribe, unsubscribe } from 'node:diagnostics_channel'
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
import {
  admitIsolatedFork,
  readmitIsolatedFork,
} from '../src/server/runtime/lab/lab-fork-pg-route.ts'
import type {
  ForkSurveySettled,
  IsolatedForkInput,
} from '../src/server/runtime/lab/lab-fork-pg-route.ts'
import type { LaunchedForkUniverse } from '../src/server/runtime/lab/lab-fork-coordinator.ts'
import { LabForkPool } from '../src/server/runtime/lab/lab-fork-pool.ts'
import type {
  ForkTemplateKey,
  StartedUniverse,
} from '../src/server/runtime/lab/lab-fork-pool-types.ts'
import { S0Ledger } from '../src/server/runtime/lab/lab-s0-forkability.ts'
import {
  boundForkUniverse,
  FRESH_STATE,
  pooledLaunch,
  testForkSizing,
} from './helpers/fork-db-ports.ts'
import { forkableAtS0 } from './helpers/forkable-at-s0.ts'
import { HERMETIC_READS } from './helpers/hermetic-db-reads.ts'
import { idOf } from './helpers/pg-fork-server-engine.ts'
import { hostForkIo } from '../src/server/runtime/lab/lab-fork-cloned-server.ts'

const RUN = 'run-survey-split'
const NETWORK = 'app-a_default'
const PRIMARY = { name: 'app-a-web-1', id: idOf('app-a-web-1') }
const HOLD_MS = 30

/** The engine CLI the real admission asks; every survey's `ps --all` waits for `hold`. */
function engineOf(t: TestContext) {
  const stateDir = mkdtempSync(join(tmpdir(), 'kfss-'))
  t.after(() => rmSync(stateDir, { recursive: true, force: true }))
  const state = { hold: async (): Promise<void> => undefined, started: 0 }
  const doc = {
    ...{ Id: PRIMARY.id, Name: `/${PRIMARY.name}`, Mounts: [], Config: { Labels: {} } },
    State: { Status: 'running', Running: true },
    NetworkSettings: { Networks: { [NETWORK]: { Aliases: ['web'], DNSNames: [] } } },
  }
  const docker: DockerRunner = async argv => {
    // The listing of running containers a survey also asks for is no start of one.
    if (argv[0] === 'ps' && !argv.includes('--all')) return PRIMARY.id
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
  const inputOf = (signal: AbortSignal): IsolatedForkInput => ({
    ...{ runId: RUN, networkName: NETWORK, otherNetworks: [], primary: PRIMARY },
    ...{ primaryMounts: [], replacedMounts: [], servers: [], mountCache, signal },
    siblings: new Set<string>(),
    externalBridgePeerIds: new Set<string>(),
  })
  return { state, io, inputOf }
}

/** Checkouts that ask the real re-admission `surveys` times each, then refuse. */
function lab(t: TestContext, surveys = 1) {
  const { state, io, inputOf } = engineOf(t)
  const settled: ForkCheckoutSettled[] = []
  const meter = new ForkBootMeter(liveHostRuntime, checkout => void settled.push(checkout))
  const universe = meter.metered({
    kind: 'bound',
    port: {
      forkability: forkableAtS0,
      fork: async signal => {
        for (let i = 0; i < surveys; i += 1)
          assert.deepEqual(await readmitIsolatedFork(io, inputOf(signal), []), { kind: 'admitted' })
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
  assert.ok(surveyWaitMs + surveyRunMs <= waitMs, `${surveyWaitMs} + ${surveyRunMs} > ${waitMs}`)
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

/**
 * Metered checkouts from the real pool: each launch is admitted, then admitted again, and each hand-over re-admits, all
 * through the real survey. A hand-over also waits for `vitality`, long enough for a replacement's surveys to settle.
 */
function pooled(t: TestContext) {
  const { state, io, inputOf } = engineOf(t)
  const gate = { vitality: async (): Promise<void> => undefined }
  const surveys: ForkSurveySettled[] = []
  const onSurvey = (record: unknown): void => void surveys.push(record as ForkSurveySettled)
  subscribe('lab.fork.survey_settled', onSurvey)
  t.after(() => void unsubscribe('lab.fork.survey_settled', onSurvey))
  let launches = 0
  const pool = new LabForkPool<StartedUniverse, ForkTemplateKey, LaunchedForkUniverse>({
    s0: new S0Ledger(),
    originOf: () => 'http://127.0.0.1:3000',
    label: 'lab fork',
    now: () => performance.now(),
    start: async () => ({ kind: 'ready' }),
    exec: io.live.exec,
    survey: async () => ({ kind: 'forkable' }),
    keyOf: () => ({ id: 'template-a' }),
    gradeOf: () => 'independent_boot',
    sizing: testForkSizing(),
    launch: async (_runId, _started, _key, _grade, signal) => {
      const forkId = `f${(launches += 1)}`
      assert.equal((await admitIsolatedFork(io, inputOf(signal))).kind, 'admitted')
      assert.equal((await readmitIsolatedFork(io, inputOf(signal), [])).kind, 'admitted')
      const launched = pooledLaunch(
        {
          ...{ forkId, backend: 'cloned_server', sql: { kind: 'none' } },
          ...{ origin: 'http://127.0.0.1:4100', containerName: forkId },
          fsSentinel: { kind: 'not_armed' },
        },
        async () => undefined,
        s => readmitIsolatedFork(io, inputOf(s), []),
      )
      assert.ok(launched.kind === 'launched')
      const { lease } = launched
      const vitality: typeof lease.vitality = async s => {
        await gate.vitality()
        return lease.vitality(s)
      }
      return { kind: 'launched', lease: { ...lease, vitality } }
    },
    dropStarted: async () => undefined,
  })
  t.after(() => pool.disposeAll())
  const settled: ForkCheckoutSettled[] = []
  const meter = new ForkBootMeter(liveHostRuntime, checkout => void settled.push(checkout))
  const universe = meter.metered(
    boundForkUniverse({
      forkability: forkableAtS0,
      fork: (signal, need) => pool.fork(RUN, signal, need),
      prewarm: signal => pool.prewarm(RUN, signal),
    }),
  )
  assert.ok(universe.kind === 'bound')
  return { state, gate, surveys, settled, pool, port: universe.port }
}

const servedFromOf = (checkout: ForkCheckoutSettled | undefined) =>
  checkout?.outcome === 'delivered' ? checkout.servedFrom : checkout?.outcome

test('a ready checkout counts its own re-admission, never the surveys of the replacement it set off', async t => {
  const h = pooled(t)
  assert.deepEqual(await h.pool.prewarm(RUN, new AbortController().signal), { kind: 'ready' })
  h.surveys.length = 0
  h.state.hold = () => pause(HOLD_MS)
  // The hand-over outlasts both surveys of a replacement: its admission and its re-admission.
  const replaced = Promise.withResolvers<void>()
  const readmissions = () => h.surveys.filter(s => s.ask === 'readmission').length
  const onSurvey = (): void => void (readmissions() >= 2 && replaced.resolve())
  subscribe('lab.fork.survey_settled', onSurvey)
  t.after(() => void unsubscribe('lab.fork.survey_settled', onSurvey))
  h.gate.vitality = () => replaced.promise
  await h.port.fork(AbortSignal.timeout(4_000), 'prove', FRESH_STATE)

  assert.equal(servedFromOf(h.settled[0]), 'ready_standby')
  const replacements = h.surveys.filter(s => s.ask === 'launch')
  const launched = new Set(replacements.map(s => s.asker))
  const [own, ...others] = h.surveys.filter(s => !launched.has(s.asker))
  assert.ok(own?.ask === 'readmission' && others.length === 0)
  assert.ok(
    replacements.some(s => s.startedAt === own.startedAt),
    'the two forks share one survey',
  )
  const { surveyWaitMs, surveyRunMs } = splitOf(h.settled, 'prove')
  assert.equal(surveyWaitMs, own.startedAt - own.askedAt)
  assert.equal(surveyRunMs, own.endedAt - own.startedAt)
})

test('a cold checkout counts every survey of the launch it waited for, and its hand-over', async t => {
  const h = pooled(t)
  h.state.hold = () => pause(HOLD_MS)
  await h.port.fork(AbortSignal.timeout(4_000), 'prove', FRESH_STATE)
  assert.equal(servedFromOf(h.settled[0]), 'cold_launch')
  assert.deepEqual(
    h.surveys.map(s => s.ask),
    ['launch', 'readmission', 'readmission'],
  )
  const { surveyRunMs } = splitOf(h.settled, 'prove')
  assert.ok(surveyRunMs >= 3 * (HOLD_MS - 1), `${surveyRunMs}`)
})

test('checkouts that overlap each other and the stock never report more survey time than they waited', async t => {
  const h = pooled(t)
  const stock = new AbortController()
  assert.deepEqual(await h.pool.prewarm(RUN, stock.signal), { kind: 'ready' })
  h.state.hold = () => pause(HOLD_MS)
  const signal = AbortSignal.timeout(4_000)
  // One takes the standby; the others launch beside the stock.
  await Promise.all([
    h.port.fork(signal, 'explore', FRESH_STATE),
    h.port.fork(signal, 'prove', FRESH_STATE),
    h.port.fork(signal, 'prove', FRESH_STATE),
  ])
  assert.equal(h.settled.length, 3)
  // A queued checkout may be handed its fork in another one's context: it then reports no split.
  const split = h.settled.filter(c => c.surveyWaitMs !== undefined)
  assert.ok(split.some(c => servedFromOf(c) === 'ready_standby'))
  for (const checkout of split) splitOf([checkout], checkout.purpose)
})
