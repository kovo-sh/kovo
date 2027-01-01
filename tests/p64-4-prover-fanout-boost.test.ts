/**
 * Prover fan-out boost. Rung 1, hermetic, `$0`:
 *   - a shared-pool run's width follows its budget and host headroom, and no container slot refuses a worker;
 *   - the Root brief sends idle slots to the unproved served routes, by the keys a queue row really has;
 *   - that wording reaches the Root's brief only: the head every child shares does not carry it.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'

import {
  frontierItemsOf,
  renderFrontierItem,
} from '../src/server/engine/coding-swarm/board-frontier.ts'
import {
  resolveBurnBoundMaxSubWorkers,
  resolveMaxSubWorkers,
  resolveSwarmAgentHostCeiling,
  SWARM_AGENT_HOST_MEMORY_BOUNDS,
} from '../src/server/core/budgets/run-safety-budgets-workload.ts'
import { renderRootBrief } from '../src/server/engine/coding-swarm/coordinator-prompts.ts'
import {
  RootOrchestrator,
  type RootOrchestrationHost,
} from '../src/server/engine/coding-swarm/root-orchestration.ts'
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'
import {
  buildWorkerSystemPrompt,
  SESSION_OPENING_TAIL,
} from '../src/server/engine/coding-swarm/swarm-prompt-doctrine.ts'
import type { OpenOperationRow } from '../src/server/engine/coding-swarm/unproved-operations.ts'
import { toCanonicalOrigin } from '../src/server/core/ports/floor-and-load.ts'
import {
  RUN_WORKER_CONCURRENCY_DEFAULTS,
  RUN_WORKER_CONCURRENCY_HARD_CEILINGS,
} from '../src/server/run-safety-budgets.ts'
import { emptySurfaceHost } from './helpers/root-surface-host.ts'
import { moneyLeft } from './helpers/main-part-money.ts'

const TABLES = { RUN_WORKER_CONCURRENCY_DEFAULTS, RUN_WORKER_CONCURRENCY_HARD_CEILINGS }
const SLOT = SWARM_AGENT_HOST_MEMORY_BOUNDS.bytesPerAgent
const NOW = 1_000_000
const TARGET = 'https://app-a.test'

/** The opening topology of a shared-pool run whose host has `slots` container slots free. */
const opening = (budgetUsd: number, slots: number) =>
  resolveMaxSubWorkers(
    undefined,
    budgetUsd,
    resolveSwarmAgentHostCeiling(
      { memAvailableBytes: slots * SLOT, standbyReserveBytes: 0 },
      { containerized: 1, containerless: 0, unopened: 0 },
    ),
    TABLES,
  )

const assertRising = (widths: readonly number[]): void => {
  for (const [i, width] of widths.entries())
    assert.ok(i === 0 || width > widths[i - 1]!, widths.join(' < '))
}

function sharedPoolRoot(slots: number) {
  let running = 0
  const counters: string[] = []
  const host: RootOrchestrationHost = {
    ...emptySurfaceHost(),
    launch: () => void (running += 1),
    isRunning: () => true,
    stopWorker: () => 'not_running',
    activeChildren: () => running,
    workerLeases: () => ({ containerless: running, unopened: 0 }),
    uncollectedReports: () => 0,
    provesRun: () => ({ authz: 0, nonAuthz: 0 }),
    confirmed: () => ({ authz: 0, nonAuthz: 0 }),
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
    mainPartMoney: () => moneyLeft(15, 0),
    elapsedSec: () => 1,
    counter: name => void counters.push(name),
  }
  const root = new RootOrchestrator({
    cfg: { budgetUsd: 15, deadlineMs: NOW + 1_500_000 },
    board: new SwarmBoard(() => assert.fail('no truncation expected')),
    host,
    rootId: 'root',
    hostMemory: () => ({ memAvailableBytes: slots * SLOT, standbyReserveBytes: 0 }),
    leadPacket: () => null,
    now: () => NOW,
  })
  return { root, counters }
}

describe('shared-pool width at $15 / 1500s', () => {
  it('opens one lane per affordable initial lane, past the explicit-override ceiling', () => {
    const { maxChildren, clamped } = opening(15, 256)
    assert.equal(maxChildren, 100)
    assert.equal(clamped, false)
    assert.ok(maxChildren > RUN_WORKER_CONCURRENCY_HARD_CEILINGS.maxWorkerConcurrency)
  })

  it('rises with the budget and with the host headroom', () => {
    assertRising([1, 5, 15, 30].map(usd => opening(usd, 256).maxChildren))
    assertRising([8, 32, 64].map(slots => opening(15, slots).maxChildren))
  })

  it('a cheap realized burn widens the live count with the budget left', () => {
    const live = (budgetLeftUsd: number): number =>
      resolveBurnBoundMaxSubWorkers(
        opening(15, 256),
        { kind: 'measured', usdPerAgentSec: 0.0001 },
        { budgetLeftUsd, secondsLeft: 1000 },
      ).maxChildren
    assertRising([4, 8, 12, 15].map(live))
    assert.ok(live(15) > opening(15, 256).maxChildren)
  })

  it('the Root spawns route-scoped workers past the container slots with no refusal', async () => {
    const { root, counters } = sharedPoolRoot(4)
    for (let i = 0; i < 12; i++) {
      const out = await root.dispatch({
        id: `c${i}`,
        type: 'function',
        function: {
          name: 'spawn_worker',
          arguments: JSON.stringify({
            duty: 'prover',
            area: `api/items-${i}`,
            brief: `prove GET /api/items-${i}`,
          }),
        },
      })
      assert.ok(out.kind === 'output')
      assert.match(out.text, /^spawned /)
    }
    assert.equal(counters.filter(c => c === 'root.spawn').length, 12)
    assert.ok(!counters.includes('root.spawn.refused_full'))
  })
})

describe('Root prove fan-out onto unproved served routes', () => {
  const modes = [
    { kind: 'whitebox', repoRoot: '/repos', liveBaseUrl: TARGET },
    { kind: 'blackbox', liveBaseUrl: TARGET },
  ] as const
  const briefOf = (targetMode: (typeof modes)[number]): string[] =>
    renderRootBrief({
      target: TARGET,
      targetMode,
      maxChildren: 100,
      wireIndex: { path: '/kovo-shared/wire-index.jsonl' },
    }).split('\n')
  const lineOf = (targetMode: (typeof modes)[number]): string => {
    const lines = briefOf(targetMode).filter(line => line.startsWith('Open work: '))
    assert.equal(lines.length, 1)
    return lines[0]!
  }

  it('names the open rows and how a session takes one, with no worker count and no gate', () => {
    const [whitebox, blackbox] = modes
    // With source mounted the open rows are the auditors' leads: no line sends a worker to the operation rows.
    assert.ok(!briefOf(whitebox).some(line => line.includes('kovo-board open')))
    {
      const line = lineOf(blackbox)
      assert.match(line, /kovo-board open lists every row nobody else holds/)
      assert.match(
        line,
        /operation with an outstanding proof family \(answering personas and statuses, coverage;/,
      )
      assert.match(line, /a stopped worker's rows reopen by themselves/)
      assert.doesNotMatch(line.replace(/[23]xx/g, ''), /\d/)
      assert.doesNotMatch(line, /finish_scan/)
    }
  })

  it('an OP row prints every fact the operation row has', () => {
    const row: OpenOperationRow = {
      method: 'GET',
      pathTemplate: '/reports',
      origin: toCanonicalOrigin(TARGET)!,
      wireObservedServedIdParams: [],
      answeringPersonas: { ada: [200, 403] },
      personaCoverage: 'single_persona_2xx',
      actedBasis: { kind: 'served_2xx' },
      redirectLocations: ['/sign-in'],
      proveAttempts: 2,
      proberOwnerPairs: [],
      servedOwners: [{ prober: 'ada', owner: { kind: 'unattested' } }],
      outstandingProofFamilies: ['authz'],
      untriedProofFamilies: ['authz'],
      params: { kind: 'undeclared' },
    }
    const [item] = frontierItemsOf({
      ...{ open: [row], unsentMutating: [], unsentAllowed: [], unsentForms: [] },
      ...{ getOnlyPaths: [], unplacedGraphql: [], dirs: null, tracedSinks: [] },
      ...{ sibling2xxOf: () => [], personas: ['ada'], rankOf: () => null },
      paramsOf: () => ({ kind: 'undeclared' }),
    })
    assert.equal(
      renderFrontierItem(item!, 'open'),
      `OP\tGET /reports @${TARGET}\topen\tanswered=ada:200/403\tcoverage=single_persona_2xx\t` +
        'proveAttempts=2\toutstanding=authz\tredirectsTo=/sign-in\tparams=undeclared',
    )
  })

  it('stays out of every prompt a child reads', () => {
    const child = buildWorkerSystemPrompt(
      {
        allowedOrigins: [TARGET],
        personas: [],
        repo: null,
        kernel: { listOracles: () => [] },
        telemetry: { recordCounter: () => {} },
      },
      `${TARGET}/`,
      'child_prover',
    )
    for (const text of [child, SESSION_OPENING_TAIL.child_prover])
      assert.doesNotMatch(text, /^Open work: |idle_worker_slots/m)
  })
})
