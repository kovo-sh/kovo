/**
 * Engine terminal telemetry survives every exit (Blindspot Audit #3 P0-2 writer, P1-4, P1-6, P1-7 engine, P2-7):
 *   - `seam-counters-checkpoint.ts`: throttled `v9.option7.counters_checkpoint` (sorted counters + refusals) on an
 *     interval while dirty and immediately on the FIRST stop-gate trip; `dispose()` leaks no timer;
 *   - the seam bridge emits a stop-gate checkpoint and `completed` / `failed` carry the structured `stopReason`;
 *   - the coordinator emits the host summary BEFORE the transcript flush, so a flush error never skips it or the
 *     persona-auth unbind, with ONE stop reason (`gate.first ?? ...`) on every exit path;
 *   - `PassiveRunFactsLedger` always emits stop reason, spend, workers stopped and the terminal facts;
 *   - the funnel ledger reports PK collisions, real SQLite `changes`, and a nullable `stop_reason`.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { after, describe, test } from 'node:test'

import { personaAuthHealthFeed } from '../src/server/boundary/transport/persona-auth-custody.ts'
import {
  HOST_SUMMARY_EMITTED_COUNTER,
  HOST_SUMMARY_INVALID_COUNTER,
  PassiveRunFactsLedger,
} from '../src/server/core/coverage/host-run-telemetry.ts'
import type { KovoEngine, KovoScanRuntime } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { codingSwarmEngine } from '../src/server/engine/coding-swarm/coordinator-engine.ts'
import { runCodingSwarmOnSeam } from '../src/server/engine/coding-swarm/index.ts'
import {
  COUNTERS_CHECKPOINT_EVENT,
  COUNTERS_CHECKPOINT_FAILED_COUNTER,
  createCountersCheckpoint,
  type CountersCheckpointDetail,
} from '../src/server/engine/coding-swarm/seam-counters-checkpoint.ts'
import { stopReasonOf } from '../src/server/engine/coding-swarm/types.ts'
import type { MinimalSwarmRuntime } from '../src/server/engine/coding-swarm/worker-loop.ts'
import type { V9Option7ExecutionSeam } from '../src/server/engine/index.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import {
  RunFunnelLedgerRepository,
  type SwarmUnitLedgerRow,
} from '../src/server/storage/repos/run-funnel-ledger.ts'
import { repairKnownSchemaDrift } from '../src/server/storage/store-facade-startup.ts'
import { testKernelPort } from './helpers/kernel-port-test-factory.ts'

const dirs: string[] = []
after(() => {
  for (const d of dirs) rmSync(d, { recursive: true, force: true })
})

const liveTimeouts = (): number =>
  process.getActiveResourcesInfo().filter(r => r === 'Timeout').length

const wait = (ms: number) => new Promise(resolve => setTimeout(resolve, ms))

const ZERO_TERMINAL = {
  provesAuthz: 0,
  provesNonAuthz: 0,
  unprobedSinkLeads: 0,
  tier0Open: 0,
  personaAuthDegradedActive: 0,
}

describe('counters checkpoint writer', () => {
  test('interval checkpoints only while dirty; the first stop-gate trip checkpoints at once', async () => {
    const counters = new Map([['z.last', 1]])
    const refusals = new Map([['BROKER_DENIED', 2]])
    const out: CountersCheckpointDetail[] = []
    const before = liveTimeouts()
    const cp = createCountersCheckpoint({
      intervalMs: 15,
      counters,
      refusals,
      emit: (_m, d) => void out.push(d),
    })
    cp.start()
    await wait(45)
    assert.equal(out.length, 0, 'clean counters never checkpoint')
    counters.set('a.first', 1)
    cp.observe('a.first')
    await wait(45)
    assert.equal(out.length, 1)
    assert.equal(out[0]!.trigger, 'interval')
    assert.deepEqual(Object.keys(out[0]!.engineCounters), ['a.first', 'z.last'], 'sorted')
    assert.deepEqual(out[0]!.brokerRefusals, { BROKER_DENIED: 2 })
    cp.observe('coding_swarm.stop_gate.deadline')
    cp.observe('coding_swarm.stop_gate.run_end')
    const gated = out.filter(d => d.trigger === 'stop_gate')
    assert.equal(gated.length, 1, 'only the FIRST trip')
    assert.equal(gated[0]!.stopGateReason, 'deadline')
    cp.dispose()
    cp.dispose()
    assert.equal(liveTimeouts(), before, 'dispose leaks no timer')
    const n = out.length
    cp.observe('coding_swarm.stop_gate.x')
    await wait(30)
    assert.equal(out.length, n, 'nothing after dispose')
  })

  test('a failed event write is counted on the run counters, never silent', () => {
    const counters = new Map<string, number>()
    const cp = createCountersCheckpoint({
      intervalMs: 1000,
      counters,
      refusals: new Map(),
      emit: () => {
        throw new Error('disk full')
      },
    })
    cp.observe('coding_swarm.stop_gate.usd_budget')
    assert.equal(counters.get(COUNTERS_CHECKPOINT_FAILED_COUNTER), 1)
    cp.dispose()
  })

  test('stopReasonOf reads exactly one coding_swarm.stop.<reason> counter', () => {
    assert.equal(
      stopReasonOf({ 'coding_swarm.stop.deadline': 1, 'coding_swarm.root.stop.x': 1 }),
      'deadline',
    )
    assert.equal(stopReasonOf({ 'coding_swarm.stop_gate.deadline': 1 }), null)
    assert.equal(stopReasonOf({ 'coding_swarm.stop.a': 1, 'coding_swarm.stop.b': 1 }), null)
  })
})

describe('seam bridge: checkpoints + structured stop reason', () => {
  function seamHarness() {
    const dir = mkdtempSync(join(tmpdir(), 'telemetry-seam-'))
    dirs.push(dir)
    const events: { kind: string; detail: Record<string, unknown> }[] = []
    const seam = {
      storage: {
        event: (
          _r: string | null,
          kind: string,
          _m: string,
          detail: Record<string, unknown> = {},
        ) => void events.push({ kind, detail }),
        run: (id: string) => ({ id, approvedPersonaIds: ['victim'], budgetUsd: 5, spentUsd: 0 }),
      },
      v9Transport: async () => ({ status: 200, exchangeId: 'ex-1', headers: {}, bodyText: '' }),
      allowedOrigins: ['http://app.test:8080'],
      principals: [
        {
          id: 'victim',
          tenantId: 'tenant-a',
          role: 'admin',
          privilegeTier: 'high',
          authState: 'active',
          multiTenant: false,
        },
      ],
      swarmRuntime: { factLog: new HostFactLog(), personas: new Map([['victim', {}]]) },
      transcript: { directory: dir, sessionId: 'session-1' },
    }
    return { events, seam: seam as unknown as V9Option7ExecutionSeam }
  }
  const engine = (body: (rt: KovoScanRuntime) => void): KovoEngine => ({
    id: 'telemetry-engine',
    async run(rt, cfg) {
      body(rt)
      return {
        engineId: 'telemetry-engine',
        target: cfg.target,
        confirmedCount: 0,
        nonAuthzConfirmedCount: 0,
        confirmedByOracle: {},
        distinct2xxOps: 0,
        twoXxRate: 0,
        turnsUsed: 0,
        spendUsd: 0,
        elapsedSec: 0,
      }
    },
  })

  test('completed: stop-gate checkpoint before the terminal event, which carries stopReason', async () => {
    const { events, seam } = seamHarness()
    const before = liveTimeouts()
    const ok = await runCodingSwarmOnSeam(
      seam,
      { id: 'telemetry-run-ok' } as never,
      engine(rt => {
        rt.telemetry.recordCounter('coding_swarm.stop_gate.deadline')
        rt.telemetry.recordCounter('coding_swarm.stop.deadline')
      }),
    )
    assert.equal(ok, true)
    const kinds = events.map(e => e.kind)
    const cp = kinds.indexOf(COUNTERS_CHECKPOINT_EVENT)
    assert.ok(cp >= 0 && cp < kinds.indexOf('v9.option7.completed'), kinds.join(','))
    const detail = events[cp]!.detail as unknown as CountersCheckpointDetail
    assert.equal(detail.trigger, 'stop_gate')
    assert.equal(detail.engineCounters['coding_swarm.stop_gate.deadline'], 1)
    const completed = events.find(e => e.kind === 'v9.option7.completed')!
    assert.equal(completed.detail['stopReason'], 'deadline')
    assert.equal(liveTimeouts(), before, 'the bridge leaks no checkpoint timer')
  })

  test('failed: the terminal event carries the measured stopReason', async () => {
    const { events, seam } = seamHarness()
    const ok = await runCodingSwarmOnSeam(
      seam,
      { id: 'telemetry-run-fail' } as never,
      engine(rt => {
        rt.telemetry.recordCounter('coding_swarm.stop.engine_error')
        throw new Error('boom')
      }),
    )
    assert.equal(ok, false)
    const failed = events.find(e => e.kind === 'v9.option7.failed')!
    assert.equal(failed.detail['stopReason'], 'engine_error')
  })
})

describe('coordinator host summary survives every exit', () => {
  function coordinatorRuntime(flush: () => Promise<void>, runId: string) {
    const counters: Record<string, number> = {}
    const rt: MinimalSwarmRuntime = {
      runId,
      allowedOrigins: ['http://127.0.0.1:9'],
      llm: null,
      personas: [],
      broker: { send: async () => ({ status: 200, headers: {}, body: '' }), factLogCount: () => 0 },
      kernel: testKernelPort({
        prove: async () => ({ confirmed: false, oracle: 'bola' }) as never,
        listOracles: () => ['bola'],
      }),
      vault: { listTemplates: () => [], roleDenialCount: () => 0 },
      browser: { navigate: async () => ({ status: 200 }) },
      repo: null,
      telemetry: {
        recordCounter: (name, delta = 1) => void (counters[name] = (counters[name] ?? 0) + delta),
        spendUsd: () => 0.5,
        elapsedSec: () => 1,
      },
      transcript: { recordTurn: () => undefined, flush },
      surface: { read: () => null },
    }
    return { rt, counters }
  }

  test('a transcript flush error never skips the summary or the persona-auth unbind', async () => {
    const runId = `telemetry-flush-${process.pid}`
    const { rt, counters } = coordinatorRuntime(async () => {
      throw new Error('flush failed')
    }, runId)
    await assert.rejects(
      codingSwarmEngine.run(rt, { target: 'http://127.0.0.1:9', budgetUsd: 1 }),
      /flush failed/,
    )
    assert.equal(counters[HOST_SUMMARY_EMITTED_COUNTER], 1)
    assert.equal(counters['host_summary.stop_reason.floor_complete'], 1)
    assert.equal(counters['coding_swarm.stop.floor_complete'], 1)
    assert.equal(counters['host_summary.spend_micro_usd'], 500_000)
    for (const name of [
      'proves.authz',
      'proves.non_authz',
      'frontier.unprobed_sink_leads',
      'frontier.tier0_open',
      'persona_auth.degraded_active',
      'workers_stopped',
    ])
      assert.equal(counters[`host_summary.${name}`], 0, name)
    personaAuthHealthFeed.publish(runId, {
      kind: 'degraded',
      persona: 'member',
      generation: 0,
      reason: 'r',
    })
    assert.equal(counters['coding_swarm.persona_auth.degraded'], undefined, 'feed unbound')
  })

  test('a stop-gate trip is counted once and is the run stop reason', async () => {
    const { rt, counters } = coordinatorRuntime(
      async () => undefined,
      `telemetry-gate-${process.pid}`,
    )
    await codingSwarmEngine.run(rt, { target: 'http://127.0.0.1:9', budgetUsd: 0 })
    assert.equal(counters['coding_swarm.stop_gate.usd_budget'], 1)
    assert.equal(counters['coding_swarm.stop_gate.run_end'], undefined)
    assert.equal(counters['coding_swarm.stop.usd_budget'], 1)
    assert.equal(counters['host_summary.stop_reason.usd_budget'], 1)
  })
})

describe('host summary always emits the terminal facts', () => {
  test('an invalid summary still reports stop reason, spend, workers stopped and terminal facts', () => {
    const counters: Record<string, number> = {}
    const facts = new PassiveRunFactsLedger()
    const summary = facts.emitHostSummary(
      {
        recordCounter: (n, d = 1) => void (counters[n] = (counters[n] ?? 0) + d),
        spendUsd: () => 0.002,
        elapsedSec: () => 1,
      },
      {
        distinct2xxOps: 0,
        stopReason: '',
        terminal: { ...ZERO_TERMINAL, provesAuthz: 3, personaAuthDegradedActive: -1 },
      },
    )
    assert.equal(summary.verified, false)
    assert.equal(counters[HOST_SUMMARY_INVALID_COUNTER], 1)
    assert.equal(counters['host_summary.violation.personaAuthDegradedActive_invalid'], 1)
    assert.equal(counters['host_summary.stop_reason.missing'], 1)
    assert.equal(counters['host_summary.spend_micro_usd'], 2000)
    assert.equal(counters['host_summary.workers_stopped'], 0)
    assert.equal(counters['host_summary.proves.authz'], 3)
    assert.equal(counters['host_summary.persona_auth.degraded_active'], 0)
  })
})

describe('funnel ledger write accounting', () => {
  const row = (unitId: string, stopReason: string | null): SwarmUnitLedgerRow => ({
    unitId,
    hypKey: null,
    track: 't',
    module: 'm',
    tier: 0,
    operationKey: null,
    status: 'completed',
    workerId: 'w1',
    turnsSpent: 1,
    updatedAt: 1,
    stopReason,
  })
  function db(): DatabaseSync {
    const client = new DatabaseSync(':memory:')
    client.exec('CREATE TABLE runs (id TEXT PRIMARY KEY)')
    client.exec("INSERT INTO runs VALUES ('r1')")
    return client
  }

  test('static rows: persisted is SQLite changes, duplicates are collisions', () => {
    const repo = new RunFunnelLedgerRepository(db())
    const r = {
      sinkKey: 's',
      lineKey: 'l',
      rowKind: 'route' as const,
      family: null,
      method: 'GET',
      pathTemplate: '/a',
      opId: 'op',
      operationKey: null,
      sinkFile: 'a.ts',
      sinkLine: 1,
      truncated: false,
    }
    const out = repo.replaceStaticSurfaceRows('r1', [r, r, { ...r, opId: 'op2' }])
    assert.equal(out.persisted, 2)
    assert.equal(out.collisions, 1)
  })

  test('unit rows: nullable stop_reason, intra-batch collisions, real changes', () => {
    const client = db()
    const repo = new RunFunnelLedgerRepository(client)
    const out = repo.upsertSwarmUnits(
      'r1',
      [row('u1', null), row('u1', 'budget'), row('u2', null)],
      3,
    )
    assert.equal(out.persisted, 3)
    assert.equal(out.collisions, 1)
    const rows = client
      .prepare('SELECT unit_id, stop_reason FROM swarm_unit_ledger ORDER BY unit_id')
      .all() as { unit_id: string; stop_reason: string | null }[]
    assert.deepEqual(
      rows.map(r => [r.unit_id, r.stop_reason]),
      [
        ['u1', 'budget'],
        ['u2', null],
      ],
    )
  })

  test('startup repair adds stop_reason to a pre-existing unit ledger', () => {
    const client = new DatabaseSync(':memory:')
    client.exec('CREATE TABLE swarm_unit_ledger (run_id TEXT, unit_id TEXT)')
    repairKnownSchemaDrift(client, false, () => undefined)
    const cols = (
      client.prepare('PRAGMA table_info(swarm_unit_ledger)').all() as { name: string }[]
    ).map(c => c.name)
    assert.ok(cols.includes('stop_reason'))
  })
})
