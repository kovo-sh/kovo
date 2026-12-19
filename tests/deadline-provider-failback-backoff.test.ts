/**
 * Run-scoped sticky / exponential failback backoff for a stalling provider profile (canary-10 v3 deadline profile P1-B:
 * a stalling primary was failed back to 10-22 times per run).
 *
 *   - a first stall episode demotes the primary for 60s; a second consecutive one (flapping) sticky-demotes it for a
 *     bounded 600s window, after which it may be probed again (still a last-resort hop, so routing never loses a
 *     profile; an all-demoted pool leads with the earliest-expiring demotion);
 *   - a post-cooldown recovery that holds stall-free for one escalated cooldown resets the counter; a stall during
 *     that hold still counts as consecutive (intermittent stallers escalate);
 *   - siblings stalling on attempts already in flight count as one episode;
 *   - through the real v9 driver over loopback: the stall is recorded, the demoted primary gets no requests after its
 *     circuit recovers, and a second run starts from a clean ledger (no cross-run state).
 */
import { testRunHorizon } from './helpers/synth-turn-driver.ts'
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, test } from 'node:test'

import { PROVIDER_FAILBACK_BACKOFF_BOUNDS } from '../src/server/core/budgets/run-safety-budgets-llm.ts'
import type { Option7TurnRequest } from '../src/server/engine/engine-contracts.ts'
import {
  createProviderFailbackBackoff,
  PROVIDER_FAILBACK_DEMOTED_COUNTER,
} from '../src/server/engine/live-turn-failback-backoff.ts'
import {
  createV9TurnDriver,
  type V9TurnDriverMetrics,
} from '../src/server/engine/live-turn-driver.ts'
import { runProviderCircuit } from '../src/server/engine/run-provider-circuit.ts'
import { runAllRunDisposers } from '../src/server/run-disposers.ts'
import {
  privateModelProfiles,
  saveModelProfile,
  selectProfilePool,
} from '../src/server/runtime/llm/model-settings.ts'
import { Store } from '../src/server/store.ts'
import { withEnv } from './helpers/with-env.ts'
import { createMockResponsesServer } from './sim/mock-provider.ts'

type Json = Record<string, unknown>
type RecordedEvent = { kind: string; detail: Json }

const POOL = [{ id: 'primary' }, { id: 'backup' }] as const
const REF = { asset: { assetId: 'asset_a' }, turn: 1 }
const BACKOFF_EVENT = 'v9.option7.provider_failback_backoff'
const RECOVERED_EVENT = 'v9.option7.provider_failback_backoff_recovered'

function ledger() {
  const clock = { t: 1_000_000 }
  const events: RecordedEvent[] = []
  const counters: string[] = []
  const backoff = createProviderFailbackBackoff({
    storage: {
      event: (_runId: string, kind: string, _message: string, detail?: Json) =>
        void events.push({ kind, detail: detail ?? {} }),
    } as never,
    run: { id: 'run_unit' },
    policy: PROVIDER_FAILBACK_BACKOFF_BOUNDS,
    now: () => clock.t,
    bumpCounter: key => void counters.push(key),
  })
  const order = (): string[] => backoff.route(POOL, REF).map(c => c.id)
  /** A fresh attempt on the primary that stalls `elapsedMs` after it started. */
  const stall = (elapsedMs = 1_000): void => {
    const startedAt = clock.t
    clock.t += elapsedMs
    backoff.noteFault('primary', 'stall_timeout', startedAt, REF)
  }
  const escalations = () => events.filter(e => e.kind === BACKOFF_EVENT).map(e => e.detail)
  return { clock, events, counters, backoff, order, stall, escalations }
}

test('registered policy: 60s floor, sticky at 2 consecutive stalls for a bounded 600s window', () => {
  assert.deepEqual(
    { ...PROVIDER_FAILBACK_BACKOFF_BOUNDS },
    { floorMs: 60_000, ceilingMs: 240_000, stickyConsecutiveStalls: 2, stickyCooldownMs: 600_000 },
  )
})

test('a flapping primary is sticky-demoted for the bounded window, then probed again', () => {
  const { clock, counters, order, stall, escalations } = ledger()
  assert.deepEqual(order(), ['primary', 'backup'], 'a healthy primary leads')

  stall()
  assert.deepEqual(order(), ['backup', 'primary'], 'demoted, but kept as a last-resort hop')
  assert.equal(counters.at(-1), PROVIDER_FAILBACK_DEMOTED_COUNTER)
  clock.t += 59_000
  assert.deepEqual(order(), ['backup', 'primary'], 'still inside the 60s cooldown')
  clock.t += 1_000
  assert.deepEqual(
    order(),
    ['primary', 'backup'],
    'cooldown elapsed: the primary may be probed again',
  )

  stall() // the post-cooldown probe stalls again: flapping -> sticky
  for (let i = 0; i < 9; i++) {
    clock.t += 66_000
    assert.deepEqual(
      order(),
      ['backup', 'primary'],
      'sticky: every turn skips the flapping primary',
    )
  }
  clock.t += 6_000
  assert.deepEqual(
    order(),
    ['primary', 'backup'],
    'the sticky window is bounded: eligibility restored',
  )

  stall() // a post-window probe that stalls again re-arms the sticky window
  clock.t += 599_000
  assert.deepEqual(order(), ['backup', 'primary'])
  assert.deepEqual(
    escalations().map(d => [
      d.profileId,
      d.consecutiveStalls,
      d.provider_failback_cooldown_ms,
      d.provider_failover_sticky,
    ]),
    [
      ['primary', 1, 60_000, false],
      ['primary', 2, 600_000, true],
      ['primary', 3, 600_000, true],
    ],
  )
})

test('a sticky profile whose post-window recovery holds for the window resets cleanly', () => {
  const { clock, events, backoff, order, stall, escalations } = ledger()
  stall()
  clock.t += 60_000
  stall()
  clock.t += 300_000
  backoff.noteSuccess('primary', clock.t - 1, REF) // last-resort hop inside the sticky window: not a probe
  clock.t += 300_000
  const probeStart = clock.t
  clock.t += 1_000
  backoff.noteSuccess('primary', probeStart, REF) // post-window probe succeeds: recovery starts
  clock.t += 599_000
  assert.equal(
    events.filter(e => e.kind === RECOVERED_EVENT).length,
    0,
    'the reset waits a full sticky window',
  )
  clock.t += 1_000
  assert.deepEqual(order(), ['primary', 'backup'])
  const recovered = events.filter(e => e.kind === RECOVERED_EVENT)
  assert.equal(recovered.length, 1)
  assert.equal(recovered[0]!.detail.priorConsecutiveStalls, 2)
  stall()
  assert.deepEqual(
    escalations().map(d => [d.consecutiveStalls, d.provider_failover_sticky]),
    [
      [1, false],
      [2, true],
      [1, false],
    ],
    'after the reset the next stall restarts at the floor',
  )
})

test('all candidates demoted: the turn still routes, earliest-expiring demotion first (never deadlocks)', () => {
  const { clock, backoff, stall } = ledger()
  stall() // primary: 60s
  clock.t += 60_000
  stall() // primary: sticky 600s (until t+600s)
  const backupStart = clock.t
  clock.t += 1_000
  backoff.noteFault('backup', 'stall_timeout', backupStart, REF) // backup: 60s
  assert.deepEqual(
    backoff.route(POOL, REF).map(c => c.id),
    ['backup', 'primary'],
    'every profile cooling: the soonest-recovering one leads, none is dropped',
  )
  clock.t += 60_000
  assert.deepEqual(
    backoff.route(POOL, REF).map(c => c.id),
    ['backup', 'primary'],
    'backup eligible again',
  )
})

test('a post-cooldown recovery that holds stall-free resets the backoff counter cleanly', () => {
  const { clock, events, backoff, order, stall, escalations } = ledger()
  stall()
  clock.t += 59_000
  backoff.noteSuccess('primary', clock.t - 5_000, REF) // last-resort hop served inside the cooldown: not a probe
  clock.t += 1_000
  const probeStart = clock.t
  clock.t += 2_000
  backoff.noteSuccess('primary', probeStart, REF) // the post-cooldown probe succeeds: recovery starts
  assert.equal(
    events.filter(e => e.kind === RECOVERED_EVENT).length,
    0,
    'the reset waits for the recovery to hold',
  )
  clock.t += 60_000
  assert.deepEqual(order(), ['primary', 'backup'])
  const recovered = events.filter(e => e.kind === RECOVERED_EVENT)
  assert.equal(recovered.length, 1)
  assert.equal(recovered[0]!.detail.priorConsecutiveStalls, 1)
  assert.equal(recovered[0]!.detail.consecutiveStalls, 0)

  stall()
  assert.deepEqual(
    escalations().map(d => [d.consecutiveStalls, d.provider_failback_cooldown_ms]),
    [
      [1, 60_000],
      [1, 60_000],
    ],
    'the next stall restarts at the floor',
  )
})

test('an intermittent primary that stalls again during its recovery hold keeps escalating', () => {
  const { clock, backoff, stall, escalations } = ledger()
  stall()
  clock.t += 60_000
  backoff.noteSuccess('primary', clock.t, REF)
  clock.t += 30_000 // inside the 60s hold
  stall()
  assert.deepEqual(
    escalations().map(d => d.consecutiveStalls),
    [1, 2],
  )
})

test('siblings stalling on attempts already in flight before the escalation count as one episode', () => {
  const { clock, backoff, stall, escalations } = ledger()
  const siblingStart = clock.t
  stall()
  clock.t += 500
  backoff.noteFault('primary', 'stall_timeout', siblingStart, REF)
  backoff.noteFault('primary', 'stall_timeout', siblingStart + 10, REF)
  assert.equal(escalations().length, 1)
})

test('a stall on a fresh last-resort attempt inside the cooldown is new evidence', () => {
  const { clock, stall, escalations } = ledger()
  stall()
  clock.t += 10_000
  stall()
  assert.deepEqual(
    escalations().map(d => d.consecutiveStalls),
    [1, 2],
  )
})

test('fail-available: a demoted profile still routes when it is the only candidate left', () => {
  const { backoff, stall } = ledger()
  stall()
  stall()
  stall()
  assert.deepEqual(
    backoff.route([{ id: 'primary' }], REF).map(c => c.id),
    ['primary'],
  )
  assert.deepEqual(
    backoff.route([{ id: 'other' }, { id: 'primary' }, { id: 'backup' }], REF).map(c => c.id),
    ['other', 'backup', 'primary'],
  )
})

test('two ledgers (two runs) never share backoff state', () => {
  const a = ledger()
  const b = ledger()
  a.stall()
  a.stall()
  a.stall()
  assert.deepEqual(a.order(), ['backup', 'primary'])
  assert.deepEqual(b.order(), ['primary', 'backup'])
  assert.equal(b.events.length, 0)
})

// ---------------------------------------------------------------------------------------------------------------
// Real v9 driver over loopback (accelerated TTFT window).
// ---------------------------------------------------------------------------------------------------------------

const dataDir = mkdtempSync(join(tmpdir(), 'kovo-failback-backoff-'))
const env = withEnv({
  KOVO_DATA_DIR: dataDir,
  KOVO_OFFLINE: undefined,
  KOVO_PROVIDER_NO_TOKEN_MS: undefined,
  KOVO_ALLOW_LOCAL_LAB: '1',
  KOVO_ALLOW_LOCAL_MODEL: '1',
})
after(() => {
  env[Symbol.dispose]()
  rmSync(dataDir, { recursive: true, force: true })
})

const TURN_TIMEOUTS = { firstEventTimeoutMs: 250, idleTimeoutMs: 400, totalTimeoutMs: 3_000 }

/** Reads each request, then never writes a byte (a TTFT stall). */
async function startSilentUpstream() {
  let requests = 0
  const server = createServer(req => {
    req.on('data', () => undefined)
    req.on('end', () => void (requests += 1))
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  return {
    baseUrl: `http://127.0.0.1:${(server.address() as AddressInfo).port}/v1`,
    requests: () => requests,
    close: async () => {
      server.closeAllConnections()
      await new Promise<void>(resolve => server.close(() => resolve()))
    },
  }
}

function captureStore(store: Store, events: RecordedEvent[]): Store {
  return new Proxy(store, {
    get(target, prop) {
      if (prop === 'event') {
        return (_runId: string, kind: string, _message: string, detail?: Json) =>
          void events.push({ kind, detail: detail ?? {} })
      }
      if (prop === 'recordLlmSpend') return () => undefined
      const value = Reflect.get(target, prop, target) as unknown
      return typeof value === 'function'
        ? (value as (...a: unknown[]) => unknown).bind(target)
        : value
    },
  })
}

const workerTurn = (turn: number): Option7TurnRequest =>
  ({
    asset: {
      assetId: 'asset_backoff',
      title: 'asset_backoff',
      score: 50,
      routes: [],
      invariants: [],
      signals: [],
    } as never,
    branchId: 'b_backoff',
    turn,
    toolNames: ['bash'],
    messages: [
      { role: 'system', content: 'Verify the contract.' },
      { role: 'user', content: 'Continue with lead #3.' },
    ],
  }) as Option7TurnRequest

async function savePool(store: Store, primary: string, backup: string): Promise<void> {
  const save = (name: string, endpoint: string, priority: number) =>
    saveModelProfile(
      {
        name,
        endpoint,
        model: `${name}-model`,
        protocol: 'responses',
        key: `sk-${name}-${randomUUID().replace(/-/g, '')}`,
        priority,
        enabled: true,
        contextWindow: 128_000,
        maxTokens: 2048,
        thinkingLevel: 'off',
        roleAffinity: 'any',
        inputCostPerMtok: 0,
        cachedInputCostPerMtok: 0,
        outputCostPerMtok: 0,
      },
      store,
      { skipConnectionCheck: true },
    )
  await save('backoff-primary-fixture', primary, 400)
  await save('backoff-backup-fixture', backup, 300)
}

/** `pool` reuses an earlier run's snapshot (the persisted profile cooldown is a separate, cross-run layer). */
function buildDriver(
  store: Store,
  runId: string,
  events: RecordedEvent[],
  pool = selectProfilePool(privateModelProfiles(store)),
) {
  assert.deepEqual(
    pool.map(p => p.name),
    ['backoff-primary-fixture', 'backoff-backup-fixture'],
  )
  const metrics: V9TurnDriverMetrics = { costUsd: 0, tokens: 0, terminationReason: 'completed' }
  const driver = createV9TurnDriver({
    storage: captureStore(store, events),
    signal: new AbortController().signal,
    run: {
      id: runId,
      projectId: 'project-backoff',
      budgetUsd: 5,
      candidates: [],
      approved: [],
    } as never,
    pool,
    secrets: [],
    metrics,
    horizon: testRunHorizon(Date.now() + 30_000, 60_000),
    maxDurationMs: 60_000,
    turnTimeouts: TURN_TIMEOUTS,
    checkRunLimit: () => null,
    assertRunLimit: () => undefined,
  })
  return { driver, metrics, pool }
}

test('live driver: a stalled primary is demoted past its circuit recovery, and a new run starts clean', async () => {
  const primary = await startSilentUpstream()
  const backup = await createMockResponsesServer({
    strategy: () => ({
      kind: 'tool_calls',
      calls: [{ name: 'complete', arguments: { summary: 'ok' } }],
    }),
  })
  const store = new Store(mkdtempSync(join(dataDir, 'store-')), { autoRecover: false })
  const runA = `run-backoff-a-${randomUUID()}`
  const runB = `run-backoff-b-${randomUUID()}`
  try {
    await savePool(store, primary.baseUrl, backup.baseUrl)
    const eventsA: RecordedEvent[] = []
    const a = buildDriver(store, runA, eventsA)
    assert.equal(
      (await a.driver(workerTurn(1)))[0]?.tool,
      'complete',
      'the backup served the stalled turn',
    )
    assert.equal(primary.requests(), 1)
    const escalation = eventsA.filter(e => e.kind === BACKOFF_EVENT)
    assert.equal(escalation.length, 1)
    assert.equal(escalation[0]!.detail.consecutiveStalls, 1)
    assert.equal(escalation[0]!.detail.provider_failback_cooldown_ms, 60_000)
    assert.equal(escalation[0]!.detail.provider_failover_sticky, false)

    // The run's circuit forgets the stall (as if its cooldown elapsed): the backoff ledger still keeps the primary
    // behind the backup, so the next turn never fails back to it.
    runProviderCircuit(runA).reset()
    assert.equal((await a.driver(workerTurn(2)))[0]?.tool, 'complete')
    assert.equal(primary.requests(), 1, 'no failback request to the demoted primary')
    assert.equal(a.metrics.traceCounters?.[PROVIDER_FAILBACK_DEMOTED_COUNTER], 1)

    // A second run owns a fresh ledger: its primary leads again and its first stall is consecutiveStalls 1.
    const eventsB: RecordedEvent[] = []
    const b = buildDriver(store, runB, eventsB, a.pool)
    await b.driver(workerTurn(1))
    assert.equal(primary.requests(), 2, 'run B tried its primary first')
    assert.deepEqual(
      eventsB.filter(e => e.kind === BACKOFF_EVENT).map(e => e.detail.consecutiveStalls),
      [1],
    )
  } finally {
    runAllRunDisposers(runA)
    runAllRunDisposers(runB)
    store.close()
    await primary.close()
    await backup.close()
  }
})
