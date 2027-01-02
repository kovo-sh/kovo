/**
 * A primary provider that keeps cutting or stalling streams must not cost every session its own stall, nor narrow the
 * post-loop review while a fallback serves cleanly.
 *   1. the run circuit: two drops / stalls inside the window shift pinned sessions to a healthy same-model sibling;
 *   2. the real turn driver on simulated time: the next pinned session never sends the primary a request;
 *   3. the review pacer behind the real strain feed, then the real run close with a two-provider pool.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { rmSync } from 'node:fs'
import { createServer, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, describe, test, type TestContext } from 'node:test'
import { prepareCalls, serverResponseSink, writeSseReply } from '../scripts/lib/synth-llm/wire.ts'
import type { FaultPlan } from '../scripts/lib/synth-llm/types.ts'
import { composeRun } from '../src/server/app/compose/compose-run.ts'
import { PersonaAuthManager } from '../src/server/boundary/auth/persona-auth.ts'
import { RUN_SHARED_COOLDOWN_POLICY } from '../src/server/core/budgets/run-safety-budgets-llm.ts'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import { createStallCreditedRunTimeHorizon } from '../src/server/engine/coding-swarm/seam-contracts.ts'
import type { Option7TurnRequest } from '../src/server/engine/engine-contracts.ts'
import { createV9TurnDriver } from '../src/server/engine/live-turn-driver.ts'
import { runProviderCircuit } from '../src/server/engine/run-provider-circuit.ts'
import {
  providerStrainOf,
  TIER2_JUDGED_EVENT,
} from '../src/server/orchestration/run-session-judged.ts'
import { disposeRunScope } from '../src/server/run-disposers.ts'
import type { ResolvedModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import {
  ProviderCircuitBreakerRouter,
  type ProviderCircuitFailureKind,
} from '../src/server/runtime/llm/provider-circuit.ts'
import {
  createAttorneyBurstPacer,
  type BurstTelemetry,
} from '../src/server/verify/policy-corroboration/attorney-burst-pacer.ts'
import { ACQUITS, closeScan, onPath, REVOKE, stripped } from './helpers/close-scan.ts'
import { close, liveBinder, SHELL } from './helpers/post-loop-close.ts'
import { brokerOver, NO_NETWORK } from './helpers/real-never-casts.ts'
import { realRunStore } from './helpers/real-run-store.ts'
import { storeScratchDir } from './helpers/store-scratch-root.ts'
import { openPrimedStore } from './helpers/store-template.ts'
import { synthProfile } from './helpers/synth-turn-driver.ts'
import { withEnv } from './helpers/with-env.ts'
import { createSimProvider, createSimTapes } from './sim/sim-provider.ts'
import { createSimRuntime } from './sim/sim-runtime.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'
import { servedBy } from './helpers/served-turn.ts'

const env = withEnv({
  KOVO_OFFLINE: undefined,
  KOVO_NETWORK_FIXTURE: undefined,
  KOVO_PROVIDER_NO_TOKEN_MS: undefined,
})
after(() => env[Symbol.dispose]())

const { stickyCooldownMs } = RUN_SHARED_COOLDOWN_POLICY.failback
const { windowMs } = ProviderCircuitBreakerRouter.DEFAULTS
const PRIMARY = { id: 'primary', model: 'locked' } as const
const FALLBACK = { id: 'fallback', model: 'locked' } as const
const POOL = [PRIMARY, FALLBACK]

/** One independent fault: sent after the last one was observed, and followed by a turn the profile did serve. */
function faulty(router: ProviderCircuitBreakerRouter, clock: { t: number }) {
  return (id: string, kind: ProviderCircuitFailureKind) => {
    const startedAtMs = (clock.t += 1)
    clock.t += 1_000
    router.recordFailure(id, { kind, startedAtMs })
    clock.t += 1
    router.recordSuccess(id, 'another session', { startedAtMs: clock.t })
  }
}

describe('the run circuit', () => {
  function pinnedToPrimary() {
    const clock = { t: 1_000_000 }
    const router = new ProviderCircuitBreakerRouter({
      ...RUN_SHARED_COOLDOWN_POLICY,
      now: () => clock.t,
    })
    router.recordSuccess('primary', 'worker')
    const lead = (pool: readonly { id: string; model: string }[] = POOL) =>
      router.orderCandidates(pool, 'worker').ordered.map(c => c.id)
    return { clock, router, lead, fault: faulty(router, clock) }
  }

  for (const kinds of [
    ['stream_drop', 'stream_drop'],
    ['stall_timeout', 'stream_drop'],
    ['stall_timeout', 'stall_timeout'],
  ] as const)
    test(`${kinds.join(' + ')} move a pinned session until the cooldown ends`, () => {
      const { clock, router, lead, fault } = pinnedToPrimary()
      fault('primary', kinds[0])
      assert.deepEqual(lead(), ['primary', 'fallback'], 'one fault never costs a warm cache')
      fault('primary', kinds[1])
      assert.equal(router.getProviderState('primary'), 'CLOSED', 'the served turns kept it closed')
      const shiftedAtMs = clock.t
      assert.deepEqual(lead(), ['fallback', 'primary'], 'the primary stays the last hop')
      clock.t = shiftedAtMs + stickyCooldownMs - 10
      assert.deepEqual(lead(), ['fallback', 'primary'])
      clock.t += 10
      assert.deepEqual(lead(), ['primary', 'fallback'], 'clean failback')
    })

  test('two faults further apart than the window, or two 429s, keep the pin', () => {
    const apart = pinnedToPrimary()
    apart.fault('primary', 'stream_drop')
    apart.clock.t += windowMs
    apart.fault('primary', 'stream_drop')
    assert.equal(apart.lead()[0], 'primary')
    const limited = pinnedToPrimary()
    limited.fault('primary', 'rate_limited')
    limited.fault('primary', 'rate_limited')
    assert.equal(limited.lead()[0], 'primary')
  })

  test('a strained fallback hands the session back to its pin', () => {
    const { lead, fault } = pinnedToPrimary()
    fault('primary', 'stream_drop')
    fault('primary', 'stream_drop')
    assert.equal(lead()[0], 'fallback')
    fault('fallback', 'stream_drop')
    assert.equal(lead()[0], 'primary')
  })

  test('the shift never changes the model', () => {
    const { lead, fault } = pinnedToPrimary()
    fault('primary', 'stream_drop')
    fault('primary', 'stream_drop')
    const other = { id: 'other', model: 'another model' }
    assert.equal(lead([PRIMARY, other])[0], 'primary')
    assert.equal(lead([PRIMARY, other, FALLBACK])[0], 'fallback')
  })
})

test('live driver: after two cut streams the next pinned session goes straight to the fallback', async t => {
  const dir = storeScratchDir('kovo-p68-sticky-')
  const storage = openPrimedStore(dir)
  t.after(() => {
    storage.close()
    rmSync(dir, { recursive: true, force: true })
  })
  const { runId } = await setupApprovedRun(storage)
  t.after(() => disposeRunScope(runId))
  const cut: FaultPlan = { sse: { kind: 'tcp_reset' } }
  const runtime = createSimRuntime(1)
  const models = new Set<string>()
  const provider = createSimProvider({
    ...{ seed: 1, latency: createSimTapes(1).latency, runtime },
    profiles: [
      { id: 'primary', fault: n => (n === 4 || n === 5 ? cut : undefined) },
      { id: 'fallback', fault: () => undefined },
    ],
    brain: view => {
      models.add(view.model)
      return { kind: 'text', label: 'served', text: 'the turn was served' }
    },
  })
  const signal = new AbortController().signal
  const driver = createV9TurnDriver({
    ...{ runtime, storage, signal, providerSeams: provider.seams },
    ...{ run: storage.run(runId), pool: provider.profiles, secrets: [] },
    metrics: { costUsd: 0, tokens: 0, terminationReason: 'completed' },
    horizon: createStallCreditedRunTimeHorizon({
      ...{ baseDeadlineMs: runtime.wallNow() + 3_600_000, maxDurationMs: 3_600_000 },
      ...{ signal, runtime },
    }),
    ...{ checkRunLimit: () => null, assertRunLimit: () => undefined },
  })
  const send = async (branchId: string, turn: number): Promise<readonly string[]> => {
    const from = provider.requests.length
    const request: Option7TurnRequest = {
      asset: { assetId: 'asset' },
      ...{ branchId, turn, toolNames: ['bash'] },
      messages: [
        { role: 'system', content: 'Verify the operation.' },
        { role: 'user', content: 'Dossier.' },
      ],
    }
    await servedBy(driver(request))
    return provider.requests.slice(from).map(r => r.profileId)
  }
  await runtime.run(async () => {
    for (const worker of ['a', 'b', 'c']) assert.deepEqual(await send(worker, 1), ['primary'])
    assert.deepEqual(await send('a', 2), ['primary', 'fallback'])
    assert.deepEqual(await send('b', 2), ['primary', 'fallback'])
    assert.deepEqual(await send('c', 2), ['fallback'], 'no third request pays for the primary')
    assert.deepEqual(await send('c', 3), ['fallback'])
    await runtime.sleep(stickyCooldownMs, signal)
    assert.deepEqual(await send('d', 1), ['primary'], 'a new session fails back')
    assert.deepEqual(await send('c', 4), ['fallback'], 'a warm one stays')
  })
  assert.deepEqual([...models], ['kovo-synth'])
})

describe('the review pacer behind the run circuit', () => {
  function pass(t: TestContext) {
    const clock = { t: 1_000_000 }
    const { store, addRun } = realRunStore(close => t.after(close))
    const id = randomUUID()
    addRun(id)
    t.after(() => disposeRunScope(id))
    const run = store.run(id)
    const runtime = { ...liveHostRuntime, monotonicNow: () => clock.t }
    const graph = composeRun(
      {
        ...{ storage: store, ...brokerOver(store, NO_NETWORK, { runtime }) },
        ...{ personaAuth: new PersonaAuthManager(), profiles: [], permitted: () => true },
        ...{ signal: new AbortController().signal, maxDurationMs: 60_000 },
      },
      run,
    )
    const pacer = createAttorneyBurstPacer({
      affordable: 16,
      onProviderStrain: providerStrainOf({ run, graph }),
      signal: new AbortController().signal,
    })
    t.after(() => pacer.dispose())
    for (let i = 0; i < 16; i += 1) void pacer.admit(i)
    const circuit = runProviderCircuit(run.id)
    return { clock, circuit, pacer, fault: faulty(circuit, clock) }
  }

  test('primary faults keep the full width while the fallback serves', t => {
    const { circuit, pacer, fault } = pass(t)
    circuit.recordSuccess('fallback')
    for (let i = 0; i < 6; i += 1) fault('primary', i % 2 ? 'stall_timeout' : 'stream_drop')
    assert.equal(pacer.target(), 16)
    assert.deepEqual(pacer.telemetry().backoffs, { stream_drop: 0, stall_timeout: 0 })
  })

  test('a fallback that served nothing inside the window absorbs nothing', t => {
    const { clock, circuit, pacer, fault } = pass(t)
    circuit.recordSuccess('fallback')
    clock.t += windowMs + 1
    fault('primary', 'stream_drop')
    assert.equal(pacer.target(), 8)
  })

  for (const kind of ['stream_drop', 'rate_limited'] as const)
    test(`a fallback struck by ${kind} too: the pass backs off`, t => {
      const { circuit, pacer, fault } = pass(t)
      circuit.recordSuccess('fallback')
      fault('primary', 'stream_drop')
      assert.equal(pacer.target(), 16)
      fault('fallback', kind)
      fault('primary', 'stream_drop')
      assert.equal(pacer.target(), 8)
    })
})

test('real close: a primary cut after the fallback served does not narrow the review again', async t => {
  const s = await closeScan(t)
  s.seal(stripped())
  s.seal(onPath(stripped(), REVOKE))
  assert.ok(ACQUITS.kind === 'submitted')
  const verdict: { name: string; arguments: Record<string, unknown> } = {
    name: 'submit_verdict',
    arguments: { ...(ACQUITS.args as object) },
  }
  /** The other review settled and gave its slot back, so the first fault episode is over. */
  const otherSettled = async (): Promise<void> => {
    while (s.abstained().length === 0) await new Promise(resolve => setTimeout(resolve, 5))
    await new Promise(resolve => setTimeout(resolve, 50))
  }
  const requests = { primary: 0, fallback: 0 }
  const reply = async (res: ServerResponse, seq: number, call: typeof verdict): Promise<void> => {
    const wire = {
      ...{ responseId: `resp_${seq}`, model: 'kovo-synth', text: '' },
      calls: prepareCalls([call], seq),
      usage: { input: 10, output: 5, cached: 0 },
    }
    await writeSseReply(serverResponseSink(res), wire, undefined, { sleep: async () => undefined })
  }
  const cut = (res: ServerResponse): void => {
    res.writeHead(200, { 'content-type': 'text/event-stream' })
    res.write(': open\n\n', () => res.destroy())
  }
  // Primary: cuts one review's first turn, serves the other's once that review ended, then cuts its second turn. That
  // second turn is sent after the first cut was observed, so it is an independent fault.
  const primary = async (res: ServerResponse): Promise<void> => {
    const n = (requests.primary += 1)
    if (n !== 2) return cut(res)
    await otherSettled()
    await reply(res, n, { name: SHELL.name, arguments: { ...SHELL.arguments } })
  }
  const fallback = async (res: ServerResponse): Promise<void> => {
    await reply(res, 100 + (requests.fallback += 1), verdict)
  }
  const local = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1', KOVO_ALLOW_LOCAL_MODEL: '1' })
  const profiles: ResolvedModelProfile[] = []
  for (const [id, handle] of Object.entries({ primary, fallback })) {
    const server = createServer((req, res) => {
      req.resume().on('end', () => void handle(res))
    })
    await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
    t.after(() => {
      server.closeAllConnections()
      server.close()
    })
    const baseUrl = `http://127.0.0.1:${(server.address() as AddressInfo).port}/v1`
    profiles.push(synthProfile({ baseUrlFor: () => baseUrl }, id, id, 100 - profiles.length))
  }
  t.after(() => local[Symbol.dispose]())
  await close(s, liveBinder(profiles), { wallMs: 60_000 })
  const settled = s.storage.eventsAfter(s.runId, 0).find(e => e.kind === TIER2_JUDGED_EVENT.settled)
  assert.ok(settled, 'the pass settled')
  const { burst, faulted } = settled.detail as { burst: BurstTelemetry; faulted: number }
  assert.equal(faulted, 0)
  assert.deepEqual(requests, { primary: 3, fallback: 2 })
  assert.deepEqual(burst.backoffs, { stream_drop: 1, stall_timeout: 0 }, 'only the untried pool')
})
