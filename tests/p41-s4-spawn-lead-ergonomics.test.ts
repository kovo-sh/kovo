/**
 * Pulse 41 S4 (rung 1, hermetic, < 5s): recoverable refusals on two agent-facing seams.
 *
 *   1. `spawn_worker` with `lead: 0` / `null` / absent is a plain area spawn, through the real `RootOrchestrator`.
 *   2. A non-lead seq >= 1 is refused with the recovery and the board's existing lead seqs (or `none`).
 *   3. A `sandbox_timeout` (prove, explore, settlement deadline) names `kovo-run --timeout-ms`.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'

import { SPAWN_WORKER_PI_TOOL } from '../src/server/engine/coding-swarm/coordinator-tool-surface.ts'
import {
  RootOrchestrator,
  type RootOrchestrationHost,
  type RootWorkerSpec,
} from '../src/server/engine/coding-swarm/root-orchestration.ts'
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import {
  ProveSettlementPhaseEndedError,
  type SettlementPhaseBudget,
  type SettlementPhaseEnd,
} from '../src/server/verify/coding-prove/prove-settlement-clock.ts'
import { settlementTransportRejection } from '../src/server/verify/coding-prove/prove-transport-error.ts'
import { proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

const NOW = 1_000_000

function harness() {
  const board = new SwarmBoard(() => assert.fail('no truncation expected'))
  const launched: RootWorkerSpec[] = []
  const counters: string[] = []
  const host: RootOrchestrationHost = {
    launch: spec => void launched.push(spec),
    isRunning: id => launched.some(s => s.workerId === id),
    stopWorker: () => 'not_running',
    activeChildren: () => 0,
    activeModes: () => ({ finder: 0, prover: 0 }),
    uncollectedReports: () => 0,
    waitForWorkers: async () => ({ text: '{}', reports: 0, openLeads: 0 }),
    provesRun: () => ({ authz: 0, nonAuthz: 0 }),
    confirmed: () => ({ authz: 0, nonAuthz: 0 }),
    unresolvedTransportErrorProves: () => 0,
    repeatedRejectClasses: () => [],
    proveRejects: () => ({
      split: { notApplicable: 0, noRound: 0, hostUnarmed: 0, kernelOpen: 0, transient: 0 },
    }),
    forbiddenShare: () => ({ forbidden: 0, sends: 0 }),
    authenticatedPersonaSends: () => [],
    personaExchanges: () => [],
    openFrontier: () => ({ tier0Open: [] }),
    sourceModulesProgress: () => ({ inspected: 0, total: 0, dirsTouched: 0, dirsTotal: 0 }),
    unprobedRouteFamilies: () => [],
    routeCoverage: () => ({
      redirected_writes: [],
      unprovedLive2xxOps: [],
      routeStrataGaps: [],
      untouchedDirs: [],
      unprobedRoutes: [],
      notFoundOnlyRoutes: [],
      observedLivePrefixes: [],
      unprefixedNotFoundOnly: [],
      thrashRoutes: [],
    }),
    spendUsd: () => 0.25,
    elapsedSec: () => 30,
    counter: name => void counters.push(name),
  }
  const root = new RootOrchestrator({
    cfg: {
      budgetUsd: 20,
      deadlineMs: NOW + 600_000,
      concurrencyTopology: { explicitOverride: 12 },
    },
    board,
    host,
    rootId: 'root',
    hostMemory: { memAvailableBytes: 64 * 1024 ** 3, standbyReserveBytes: 0 },
    leadPacket: () => null,
    now: () => NOW,
  })
  const spawn = async (focus: Record<string, unknown>): Promise<string> => {
    const args = JSON.stringify({ area: 'src/items', brief: 'check the handler', ...focus })
    const out = await root.dispatch({
      id: 'c-spawn',
      type: 'function',
      function: { name: 'spawn_worker', arguments: args },
    })
    return out.kind === 'output' ? out.text : assert.fail('spawn never finishes')
  }
  return { board, launched, counters, spawn }
}

describe('spawn_worker lead focus', () => {
  it('lead 0 / null / undefined is a plain area spawn', async () => {
    const { board, launched, counters, spawn } = harness()
    board.postLead('w9', 'src/items', 'owner check skipped')
    for (const [i, focus] of [{ lead: 0 }, { lead: null }, { lead: undefined }].entries()) {
      const text = await spawn(focus)
      assert.ok(text.startsWith(`spawned w${i + 1} area='src/items'; `), text)
      assert.equal(launched[i]?.mode, 'finder')
      assert.ok(launched[i]?.brief.endsWith('\ncheck the handler'))
      assert.ok(!launched[i]?.brief.includes('[lead]'))
    }
    assert.equal(counters.filter(c => c === 'root.spawn').length, 3)
    assert.ok(!counters.includes('root.spawn.lead_followup'))
  })

  it('a non-lead seq is refused with the recovery and the existing lead seqs', async () => {
    const { board, launched, spawn } = harness()
    board.postNote('w9', 'plain note')
    const none = await spawn({ lead: 1 })
    assert.match(none, /board #1 is not a kovo-board lead/)
    assert.match(none, /omit lead for a plain area spawn; existing board leads: none$/)

    board.postLead('w9', 'src/items', 'owner check skipped')
    board.postNote('w9', 'another note')
    board.postLead('w9', 'src/web', 'role read from the body')
    for (const lead of [1, 99])
      assert.match(
        await spawn({ lead }),
        /omit lead for a plain area spawn; existing board leads: #2, #4$/,
      )
    assert.equal(launched.length, 0)
    assert.match(await spawn({ lead: 4 }), /^spawned w1 .* lead=#4;/)
  })

  it('the tool schema states when to omit lead', () => {
    const { properties } = SPAWN_WORKER_PI_TOOL.parameters as {
      properties: Record<string, unknown>
    }
    assert.deepEqual(properties.lead, {
      type: 'integer',
      minimum: 1,
      description: 'Omit for a plain area spawn; pass ONLY an existing kovo-board lead #N',
    })
  })
})

describe('sandbox_timeout names --timeout-ms', () => {
  const HANG = 'await new Promise(() => {})'
  const hostOf = () =>
    createCodingProveHost({
      ...proveHostTestPorts(),
      runId: 'p41-s4',
      targetOrigin: 'http://127.0.0.1:9',
      personas: [],
      send: async () => ({ status: 200, headers: {}, body: '{}' }),
    })

  it('on a proof round and an explore round', async () => {
    const proof = await hostOf().runProofScript({
      oracle: 'tenancy_canary',
      timeoutMs: 60,
      script: HANG,
    })
    assert.equal(proof.reasonCode, 'sandbox_timeout', JSON.stringify(proof))
    assert.match(proof.hint ?? '', /exceeded 60ms timeout.*kovo-run --timeout-ms <ms>/)

    const explore = await hostOf().runExploreScript({ timeoutMs: 60, script: HANG })
    assert.equal(explore.error?.reasonCode, 'sandbox_timeout', JSON.stringify(explore.error))
    assert.match(explore.error?.message ?? '', /exceeded 60ms timeout.*kovo-run --timeout-ms <ms>/)
  })

  it('on a value whose getter never returns', async () => {
    const script = `return { get x() { for (;;) {} } }`
    const explore = await hostOf().runExploreScript({ timeoutMs: 60, script })
    assert.equal(explore.error?.reasonCode, 'sandbox_timeout', JSON.stringify(explore.error))
    assert.match(explore.error?.message ?? '', /did not format.*--timeout-ms/)
  })

  it('on a settlement deadline the operator timeout bounded, and on no other phase end', () => {
    const hint = (end: SettlementPhaseEnd, budget: SettlementPhaseBudget) =>
      settlementTransportRejection(
        new ProveSettlementPhaseEndedError(end, budget),
        '/items/{id}',
        undefined,
      ).hint
    const operator = { kind: 'operator_timeout', budgetMs: 60 } as const
    assert.match(hint('deadline', operator), /--timeout-ms/)
    assert.doesNotMatch(hint('cancelled', operator), /--timeout-ms/)
    assert.doesNotMatch(hint('deadline', { kind: 'barrier_hold', budgetMs: 60 }), /--timeout-ms/)
    assert.doesNotMatch(hint('hold_lost', { kind: 'hold_lost', reason: 'gone' }), /--timeout-ms/)
  })
})
