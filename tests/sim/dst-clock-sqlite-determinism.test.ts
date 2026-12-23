/**
 * CT-6: durations run on the monotonic clock, and equal-millisecond SQLite rows have one order.
 *
 *   1. The real turn driver, provider pool and run circuit on a `SimRuntime`: a wall jump neither clamps a turn's hard
 *      guard, nor lengthens its latency or a stall, nor ends a cooldown, and the all-cooling event fires at monotonic 0.
 *   2. A run circuit created before the driver defaults to the driver's own (monotonic) axis.
 *   3. Every `ORDER BY <stamp>` read ties on insertion order, whatever index the planner scans.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { after, describe, test, type TestContext } from 'node:test'
import type { FaultPlan } from '../../scripts/lib/synth-llm/types.ts'
import { PROVIDER_ACTIVE_STREAM_DEADLINE_BOUNDS } from '../../src/server/core/budgets/run-safety-budgets-llm.ts'
import { type HostRuntime, liveHostRuntime } from '../../src/server/core/fx/host-runtime.ts'
import { createStallCreditedRunTimeHorizon } from '../../src/server/engine/coding-swarm/seam-contracts.ts'
import type { Option7TurnRequest } from '../../src/server/engine/engine-contracts.ts'
import {
  createV9TurnDriver,
  type V9TurnTimeoutOverrides,
} from '../../src/server/engine/live-turn-driver.ts'
import { runProviderCircuit } from '../../src/server/engine/run-provider-circuit.ts'
import { disposeRunScope } from '../../src/server/run-disposers.ts'
import { collectMutatingReplayLog } from '../../src/server/run-snapshot.ts'
import { OobRelayRepo } from '../../src/server/storage/repos/oob-relay-repo.ts'
import type { Store } from '../../src/server/store.ts'
import { STORE_SCRATCH_ROOT } from '../helpers/store-scratch-root.ts'
import { openPrimedStore } from '../helpers/store-template.ts'
import { withEnv } from '../helpers/with-env.ts'
import { setupApprovedRun } from '../v4-tier-helpers.ts'
import { createSimProvider, createSimTapes } from './sim-provider.ts'
import { createSimRuntime, type SimRuntime } from './sim-runtime.ts'

const env = withEnv({ KOVO_OFFLINE: undefined, KOVO_NETWORK_FIXTURE: undefined })
after(() => env[Symbol.dispose]())

const WALL_JUMP_MS = 120_000
const NEVER = new AbortController().signal

function scratch(t: TestContext): string {
  const dir = mkdtempSync(join(STORE_SCRATCH_ROOT, 'kovo-ct6-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

interface DriverRigOptions {
  readonly runtime: HostRuntime
  /** Clock and timers of the scripted model (its latency is not the driver's). */
  readonly modelRuntime: HostRuntime & Pick<SimRuntime, 'attributeRealTimer'>
  readonly faults: Readonly<Record<string, (n: number) => FaultPlan | undefined>>
  readonly onModelTurn?: (n: number) => void
  readonly turnTimeouts?: V9TurnTimeoutOverrides
  /** Runs before the driver first touches the run's circuit. */
  readonly beforeDriver?: (runId: string) => void
}

function scratchStore(t: TestContext): Store {
  const store = openPrimedStore(scratch(t))
  t.after(() => store.close())
  return store
}

/** The live turn driver on a real store over scripted profiles (priority order = `faults` key order). */
async function driverRig(t: TestContext, o: DriverRigOptions) {
  const storage = scratchStore(t)
  const { runId } = await setupApprovedRun(storage)
  t.after(() => disposeRunScope(runId))
  const events: { readonly kind: string; readonly atMs: number }[] = []
  t.after(
    storage.onRunEvent(
      runId,
      e => void events.push({ kind: e.kind, atMs: o.runtime.monotonicNow() }),
    ),
  )
  let modelTurns = 0
  const provider = createSimProvider({
    seed: 1,
    latency: createSimTapes(1).latency,
    runtime: o.modelRuntime,
    profiles: Object.entries(o.faults).map(([id, fault]) => ({ id, fault })),
    brain: () => {
      o.onModelTurn?.((modelTurns += 1))
      return { kind: 'text', label: 'served', text: 'the turn was served' }
    },
  })
  o.beforeDriver?.(runId)
  const driver = createV9TurnDriver({
    runtime: o.runtime,
    storage,
    providerSeams: provider.seams,
    signal: NEVER,
    run: storage.run(runId),
    pool: provider.profiles,
    secrets: [],
    metrics: { costUsd: 0, tokens: 0, terminationReason: 'completed' },
    horizon: createStallCreditedRunTimeHorizon({
      baseDeadlineMs: o.runtime.wallNow() + 3_600_000,
      maxDurationMs: 3_600_000,
      signal: NEVER,
      runtime: o.runtime,
    }),
    ...(o.turnTimeouts ? { turnTimeouts: o.turnTimeouts } : {}),
    checkRunLimit: () => null,
    assertRunLimit: () => undefined,
  })
  return {
    turn: (branchId: string) => driver(turnRequest(branchId)),
    events,
    served: () => provider.requests.map(r => r.profileId),
    /** The run's shared circuit: the one the driver routes on. */
    circuit: runProviderCircuit(runId),
  }
}

const turnRequest = (branchId: string): Option7TurnRequest => ({
  asset: {
    assetId: 'asset',
    title: 'asset',
    score: 1,
    routes: [],
    invariants: [],
    signals: [],
  } as never,
  branchId,
  turn: 1,
  toolNames: ['bash'],
  messages: [
    { role: 'system', content: 'Verify the operation.' },
    { role: 'user', content: 'Dossier.' },
  ],
})

const steady = (): undefined => undefined

describe('CT-6: a wall jump moves no duration', () => {
  // Past the active-stream window a jumped guard would clamp to its 100ms floor and kill the paused stream.
  const pastStreamWindowMs =
    PROVIDER_ACTIVE_STREAM_DEADLINE_BOUNDS.activeStreamTotalTimeoutMs + WALL_JUMP_MS
  for (const jumpMs of [WALL_JUMP_MS, pastStreamWindowMs])
    test(`a +${jumpMs / 1000}s jump mid-turn neither clamps the hard guard nor counts as latency`, async t => {
      const runtime = createSimRuntime(1)
      const rig = await driverRig(t, {
        runtime,
        modelRuntime: runtime,
        faults: { p1: () => ({ sse: { kind: 'idle_stall', ms: 2_000 } }) },
        onModelTurn: () => runtime.jumpWall(jumpMs),
      })
      const actions = await runtime.run(() => rig.turn('b'))
      runtime.assertClean()
      assert.ok(actions.length > 0)
      assert.deepEqual(rig.served(), ['p1'], 'served by its first and only request')
      const elapsedMs = runtime.monotonicNow()
      assert.ok(elapsedMs >= 2_000, 'the stream did pause')
      assert.equal(rig.circuit.rollingLatencyP99Ms('p1'), elapsedMs)
    })

  test('a +120s jump during one short stall does not trip the circuit', async t => {
    const runtime = createSimRuntime(4)
    const rig = await driverRig(t, {
      runtime,
      modelRuntime: runtime,
      // The first turn is served, so a stall that outlasts its latency by the stall timeout would trip alone.
      faults: {
        p1: n => (n === 1 ? undefined : { http: { kind: 'ttfb_stall', ms: 600_000 } }),
        p2: steady,
      },
      onModelTurn: n => {
        if (n === 2) runtime.jumpWall(WALL_JUMP_MS)
      },
      turnTimeouts: { firstEventTimeoutMs: 5_000 },
    })
    await runtime.run(async () => {
      await rig.turn('b1')
      await rig.turn('b2')
    })
    assert.deepEqual(rig.served(), ['p1', 'p1', 'p2'])
    assert.equal(rig.circuit.getSnapshot().providers['p1']?.windowErrors, 1, 'the stall counted')
    assert.equal(rig.circuit.getProviderState('p1'), 'CLOSED')
  })

  test('a +120s jump does not end a circuit cooldown', async t => {
    const runtime = createSimRuntime(2)
    const rig = await driverRig(t, {
      runtime,
      modelRuntime: runtime,
      faults: { p1: steady, p2: steady },
    })
    await runtime.run(async () => {
      const { circuit } = rig
      for (let i = 0; i < 3; i++) circuit.recordFailure('p1', { kind: 'server', status: 503 })
      const cooldownMs = circuit.cooldownRemainingMs('p1')
      assert.ok(cooldownMs > 0 && cooldownMs < WALL_JUMP_MS, `cooldown ${cooldownMs}ms`)
      runtime.jumpWall(WALL_JUMP_MS)
      assert.equal(circuit.getProviderState('p1'), 'OPEN')
      assert.equal(circuit.cooldownRemainingMs('p1'), cooldownMs)
      await rig.turn('b')
      assert.deepEqual(rig.served(), ['p2'], 'the cooling lead is still routed around')
      await runtime.sleep(cooldownMs, NEVER)
      assert.equal(circuit.getProviderState('p1'), 'HALF_OPEN', 'elapsed time does end it')
    })
    runtime.assertClean()
  })

  test('the all-cooling event fires at monotonic 0', async t => {
    const runtime = createSimRuntime(3)
    const rig = await driverRig(t, {
      runtime,
      modelRuntime: runtime,
      faults: { p1: steady, p2: steady },
    })
    await runtime.run(async () => {
      const { circuit } = rig
      for (const id of ['p1', 'p2'])
        for (let i = 0; i < 3; i++) circuit.recordFailure(id, { kind: 'server', status: 503 })
      await Promise.all([rig.turn('b1'), rig.turn('b2')])
    })
    runtime.assertClean()
    const fired = rig.events.filter(e => e.kind === 'v9.option7.provider_cooldown_all_open')
    assert.deepEqual(
      fired.map(e => e.atMs),
      [0],
      'reported at once, and once for both turns',
    )
  })
})

test('CT-6: a pre-created run circuit counts the live driver failures on one axis', async t => {
  const rig = await driverRig(t, {
    runtime: liveHostRuntime,
    modelRuntime: {
      ...liveHostRuntime,
      sleep: () => Promise.resolve(),
      attributeRealTimer: () => () => undefined,
    },
    faults: { p1: () => ({ http: { kind: 'http_5xx', status: 503 } }), p2: steady },
    beforeDriver: runId =>
      void runProviderCircuit(runId, {
        serverErrorTripThreshold: 2,
        failback: null,
        fallbackPin: null,
      }),
  })
  const { circuit } = rig
  await rig.turn('b1')
  await rig.turn('b2')
  assert.deepEqual(rig.served(), ['p1', 'p2', 'p1', 'p2'])
  // On a wall-clock default the second failure "started" before the first was observed and was dropped.
  assert.equal(circuit.getSnapshot().providers['p1']?.trips, 1)
  assert.equal(circuit.getProviderState('p1'), 'OPEN')
})

describe('CT-6: equal-millisecond rows read back in insertion order', () => {
  const AT = 1_700_000_000_000
  /** Inserted in this order; every id index scans them in reverse. */
  const IDS = ['z', 'm', 'a'] as const

  test('oob-relay-repo subscriptions and callbacks', t => {
    const dir = scratch(t)
    const repo = new OobRelayRepo(dir)
    t.after(() => repo.close())
    // Leave the planner only indexes whose scan order is the reverse of insertion.
    const planner = new DatabaseSync(join(dir, 'oob-relay.sqlite'))
    const indexes = planner
      .prepare("SELECT name FROM sqlite_master WHERE type = 'index' AND sql IS NOT NULL")
      .all() as { name: string }[]
    for (const { name } of indexes) planner.exec(`DROP INDEX ${name}`)
    planner.exec(`
      CREATE INDEX ct6_sub_token ON pending_oob(token, id);
      CREATE INDEX ct6_sub_run ON pending_oob(run_id, id);
      CREATE INDEX ct6_sub_status ON pending_oob(status, id);
      CREATE INDEX ct6_cb_token ON oob_callbacks(token, callback_id);
      CREATE INDEX ct6_cb_canary ON oob_callbacks(canary_id, callback_id);
      CREATE INDEX ct6_cb_run ON oob_callbacks(run_id, callback_id);
    `)
    planner.close()
    for (const id of IDS) {
      repo.insertSubscription({
        ...{ id, runId: 'run', assignmentId: 'w', canaryId: 'canary', token: 'tok' },
        ...{ artifact: id, protocol: 'http', createdAt: AT, immediateMs: 1, windowMs: 1 },
        ...{ expiresAt: AT + 1, allowlist: null },
      })
      repo.insertCallback({
        ...{ callback_id: id, token: 'tok', protocol: 'http', source_ip: '', remote_ip: '' },
        ...{ method: 'GET', path: '/', query: null, artifact: null, run_id: 'run' },
        ...{ assignment_id: 'w', canary_id: 'canary', received_at: AT, claimed_by: null },
        detail: null,
      })
    }
    const subscriptions = {
      token: repo.subscriptionsForToken('tok'),
      pendingOfRun: repo.pendingSubscriptions('run'),
      pending: repo.pendingSubscriptions(),
    }
    for (const [read, rows] of Object.entries(subscriptions))
      assert.deepEqual(
        rows.map(r => r.id),
        IDS,
        read,
      )
    const callbacks = {
      token: repo.callbacksForToken('tok', 2),
      unclaimed: repo.unclaimedCallbacksForToken('tok', 2),
      canary: repo.callbacksForCanary('canary', 2),
      run: repo.callbacksForRun('run', 2),
    }
    for (const [read, rows] of Object.entries(callbacks))
      assert.deepEqual(
        rows.map(r => r.callback_id),
        IDS.slice(0, 2),
        `${read}: LIMIT keeps the first rows received`,
      )
  })

  test('runs-state, store-projects-core and run-snapshot', async t => {
    const store = scratchStore(t)
    const setups = [
      await setupApprovedRun(store),
      await setupApprovedRun(store),
      await setupApprovedRun(store),
    ]
    const runs = setups.map(s => store.run(s.runId))
    store.client.prepare('UPDATE runs SET created_at = ?').run(AT)
    store.client.prepare('UPDATE projects SET created_at = ?').run(AT)
    const newestFirst = runs.toReversed()
    assert.deepEqual(
      store.listRunsForTenant('default').map(r => r.id),
      newestFirst.map(r => r.id),
    )
    assert.deepEqual(
      store.listProjectsForTenant('default').map(p => p.id),
      newestFirst.map(r => r.projectId),
    )

    const run = runs[0]!
    const worker = store.makeWorker(run, 'investigation', run.candidates[0], 'Inspect', 'Verify')
    const insert = store.client.prepare(`
      INSERT INTO broker_exchanges (
        id, run_id, assignment_id, scope_revision, origin, final_origin, redirect_origins, method, path_and_query,
        status, media_type, req_headers, resp_headers, body_preview, body_sha256, duration_ms, created_at, wire_seq
      ) VALUES (?, ?, ?, 1, 'http://127.0.0.1:9', 'http://127.0.0.1:9', '[]', 'POST', ?, 200, '', '{}', '{}', '', '', 1, ?, ?)
    `)
    // Writes flush out of wire order: the wire sequence decides, then insertion.
    for (const [path, wireSeq] of [
      ['/third', 3],
      ['/first', 1],
      ['/second-a', 2],
      ['/second-b', 2],
    ] as const)
      insert.run(`x${path}`, run.id, worker.id, path, AT, wireSeq)
    assert.deepEqual(
      collectMutatingReplayLog(store, run.id, AT).map(e => e.pathAndQuery),
      ['/first', '/second-a', '/second-b', '/third'],
    )
  })
})
