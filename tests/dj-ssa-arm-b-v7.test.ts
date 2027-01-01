/**
 * Arm B v7: auditors and provers share one live worker pool (Rung 1, `$0`).
 *   1. `liveWorkerSlotsOf` on a roomy host, a host short of memory and two operator-pinned widths;
 *   2. the real `RootOrchestrator`: eight auditors leave eight prover slots of sixteen, and each that exits frees one;
 *   3. the Root reads the fork-reuse guidance in the `spawn_worker` schema and in its static head;
 *   4. the browser teardown fix is part of this branch.
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { describe, it } from 'node:test'
import { SWARM_AGENT_HOST_MEMORY_BOUNDS } from '../src/server/core/budgets/run-safety-budgets-workload.ts'
import {
  FORK_REUSE_LINE,
  SPAWN_WORKER_PI_TOOL,
} from '../src/server/engine/coding-swarm/coordinator-tool-surface.ts'
import {
  RootOrchestrator,
  type RootOrchestrationHost,
} from '../src/server/engine/coding-swarm/root-orchestration.ts'
import {
  liveWorkerSlotsOf,
  maxChildrenOf,
} from '../src/server/engine/coding-swarm/root-worker-slots.ts'
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'
import { SESSION_STATIC_HEAD } from '../src/server/engine/coding-swarm/swarm-prompt-doctrine.ts'
import { moneyLeft } from './helpers/main-part-money.ts'
import { emptySurfaceHost } from './helpers/root-surface-host.ts'

interface Regime {
  readonly provers: number
  readonly auditorLimit: number
  readonly opening: number
  readonly ceiling: number
}

const slotsAt = (r: Regime, activeAuditors: number, activeProvers: number) =>
  liveWorkerSlotsOf({
    ...{ activeChildren: activeAuditors + activeProvers, activeAuditors },
    auditorLimit: r.auditorLimit,
    provers: { maxChildren: r.provers, bound: 'topology' },
    anyHost: { maxChildren: r.opening, ceilingChildren: r.ceiling },
  })

const ROOMY: Regime = { provers: 16, auditorLimit: 16, opening: 14, ceiling: 33 }
const TIGHT: Regime = { provers: 2, auditorLimit: 16, opening: 10, ceiling: 31 }
const PINNED: Regime = { provers: 4, auditorLimit: 16, opening: 4, ceiling: 4 }
const SINGLE: Regime = { provers: 1, auditorLimit: 16, opening: 1, ceiling: 1 }

describe('liveWorkerSlotsOf: one shared pool', () => {
  for (const [label, regime, total] of [
    ['roomy host', ROOMY, 16],
    ['host short of memory', TIGHT, 10],
    ['operator width of 4', PINNED, 4],
    ['operator width of 1', SINGLE, 1],
  ] as const) {
    it(`${label}: no mix of duties runs past ${total}`, () => {
      for (let auditors = 0; auditors <= total; auditors++)
        for (let provers = 0; auditors + provers <= total; provers++) {
          const s = slotsAt(regime, auditors, provers)
          const at = `${auditors} auditors, ${provers} provers`
          assert.equal(s.totalMaxChildren, total, at)
          assert.ok(auditors + s.liveMaxProvers <= total, at)
          assert.ok(provers + s.maxAuditors <= total, at)
          assert.ok(maxChildrenOf(s) <= total, at)
        }
    })
  }

  it('roomy host: prover slots grow one by one as auditors exit', () => {
    const width = [8, 7, 6, 5, 4, 3, 2, 1, 0].map(n => slotsAt(ROOMY, n, 0).liveMaxProvers)
    assert.deepEqual(width, [8, 9, 10, 11, 12, 13, 14, 15, 16])
    assert.equal(slotsAt(ROOMY, 0, 0).maxAuditors, 15)
    assert.equal(maxChildrenOf(slotsAt(ROOMY, 8, 8)), 16)
  })

  it('host short of memory: auditors keep their width, provers stay at what memory holds', () => {
    assert.equal(slotsAt(TIGHT, 0, 0).maxAuditors, 9)
    assert.equal(slotsAt(TIGHT, 0, 2).maxAuditors, 8)
    assert.equal(slotsAt(TIGHT, 8, 0).liveMaxProvers, 2)
    assert.equal(slotsAt(TIGHT, 9, 0).liveMaxProvers, 1)
    // Slots only an auditor could take are not reported as room for a prover.
    assert.equal(maxChildrenOf(slotsAt(TIGHT, 0, 2)), 2)
  })

  it('operator widths: a slot is left for a prover, a single slot goes to either duty', () => {
    assert.equal(slotsAt(PINNED, 0, 0).maxAuditors, 3)
    assert.equal(slotsAt(PINNED, 3, 0).liveMaxProvers, 1)
    assert.equal(slotsAt(SINGLE, 0, 0).maxAuditors, 1)
    assert.equal(slotsAt(SINGLE, 1, 0).liveMaxProvers, 0)
    assert.equal(slotsAt(SINGLE, 0, 1).maxAuditors, 0)
  })

  it('a run that grants no worker grants neither duty', () => {
    const s = slotsAt({ provers: 0, auditorLimit: 16, opening: 0, ceiling: 0 }, 0, 0)
    assert.deepEqual([s.totalMaxChildren, s.liveMaxProvers, s.maxAuditors], [0, 0, 0])
  })
})

/** A Root on a host with memory for sixteen provers and money for far more. */
function sixteenSlotRoot() {
  const auditors = new Set<string>()
  const provers = new Set<string>()
  const active = () => auditors.size + provers.size
  const zero = { authz: 0, nonAuthz: 0 }
  let launchDuty: 'auditor' | 'prover' = 'auditor'
  const host: RootOrchestrationHost = {
    ...emptySurfaceHost(),
    launch: spec => void (launchDuty === 'auditor' ? auditors : provers).add(spec.workerId),
    isRunning: id => auditors.has(id) || provers.has(id),
    stopWorker: () => 'not_running',
    activeChildren: active,
    uncollectedReports: () => 0,
    provesRun: () => zero,
    confirmed: () => zero,
    unresolvedTransportErrorProves: () => 0,
    repeatedRejectClasses: () => [],
    proveRejects: () => ({
      split: {
        policySealed: 0,
        notApplicable: 0,
        noRound: 0,
        hostUnarmed: 0,
        kernelOpen: 0,
        transient: 0,
      },
    }),
    forbiddenShare: () => ({ forbidden: 0, sends: 0 }),
    authenticatedPersonaSends: () => [],
    personaExchanges: () => [],
    spendUsd: () => 0,
    mainPartMoney: () => moneyLeft(50, 0),
    elapsedSec: () => 1,
    counter: () => {},
  }
  const root = new RootOrchestrator({
    cfg: { budgetUsd: 50, deadlineMs: 600_000 },
    board: new SwarmBoard(() => assert.fail('no truncation expected')),
    host,
    rootId: 'root',
    hostMemory: () => ({
      memAvailableBytes: (16 - provers.size) * SWARM_AGENT_HOST_MEMORY_BOUNDS.bytesPerAgent,
      standbyReserveBytes: 0,
    }),
    leadPacket: () => null,
    now: () => 0,
  })
  const spawn = async (duty: 'auditor' | 'prover'): Promise<string> => {
    launchDuty = duty
    const args = JSON.stringify({ area: 'src', brief: 'x', duty })
    const call = { name: 'spawn_worker', arguments: args }
    const out = await root.dispatch({ id: 'c', type: 'function', function: call })
    assert.ok(out.kind === 'output')
    return out.text
  }
  return { root, auditors, provers, active, spawn }
}

describe('RootOrchestrator on a sixteen-slot host', () => {
  it('eight auditors leave eight prover slots, and two that exit free two more at once', async () => {
    const r = sixteenSlotRoot()
    for (let i = 0; i < 8; i++) assert.match(await r.spawn('auditor'), /^spawned /)
    for (let i = 0; i < 8; i++) assert.match(await r.spawn('prover'), /^spawned /)
    const full =
      /refused: active_children=16 max_children=16 active_auditors=8 max_auditors=8 active_provers=8 max_provers=8/
    assert.match(await r.spawn('prover'), full)
    assert.match(await r.spawn('auditor'), /refused: active_auditors=8 max_auditors=8$/)
    assert.match(r.root.hostFacts(), / active_children=16 idle_worker_slots=0 max_children=16 /)

    for (const id of [...r.auditors].slice(0, 2)) r.auditors.delete(id)
    assert.match(r.root.hostFacts(), / active_children=14 idle_worker_slots=2 max_children=16 /)
    for (let i = 0; i < 2; i++) assert.match(await r.spawn('prover'), /^spawned /)
    assert.match(await r.spawn('prover'), /refused: .* active_provers=10 max_provers=10/)
    assert.deepEqual([r.auditors.size, r.provers.size, r.active()], [6, 10, 16])
  })
})

describe('what the Root reads', () => {
  it('the fork-reuse guidance is in the fork_from schema and once in the static head', () => {
    const schema = JSON.stringify(SPAWN_WORKER_PI_TOOL.parameters)
    assert.ok(schema.includes(JSON.stringify(FORK_REUSE_LINE).slice(1, -1)))
    assert.equal(SESSION_STATIC_HEAD.root.split(FORK_REUSE_LINE).length, 2)
    for (const fact of ['activeForks', 'claimedBy', 'priorAttempts', 'kovo-board leads --open'])
      assert.ok(FORK_REUSE_LINE.includes(fact), fact)
  })

  it('spawn_worker describes one shared pool', () => {
    assert.match(SPAWN_WORKER_PI_TOOL.description, /Auditors and provers share the run worker pool/)
    assert.doesNotMatch(SPAWN_WORKER_PI_TOOL.description, /separate slots/)
  })
})

it('the branch holds the browser teardown fix', () => {
  execFileSync('git', ['merge-base', '--is-ancestor', 'd797ee1138a6', 'HEAD'])
})
