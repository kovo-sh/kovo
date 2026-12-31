/**
 * Phase-1 untouched-surface raw host facts and the zero-prove child notice (Rung 1, hermetic, `$0`):
 *
 *   - the Root footer carries `anchored_dirs=<n>/<total>`, `unsent_operations=<N>` and `live_routes=<N>` (raw facts, never a gate);
 *   - a worker-events push names the same frontier whatever slots are busy;
 *   - a child's prose-only reply is narration (its session ends only by `end_task`); the Turn-0 prompt head is byte-identical.
 */
import assert from 'node:assert/strict'
import { rmSync } from 'node:fs'
import { afterEach, describe, it } from 'node:test'

import {
  RootOrchestrator,
  type RootOrchestrationHost,
} from '../src/server/engine/coding-swarm/root-orchestration.ts'
import { narrationNotice } from '../src/server/engine/coding-swarm/root-session.ts'
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'
import {
  buildWorkerSystemPrompt,
  type WorkerPromptRuntime,
} from '../src/server/engine/coding-swarm/swarm-prompt-doctrine.ts'
import { EMPTY_TALLY, emptySurfaceHost } from './helpers/root-surface-host.ts'
import { pushedFrontier } from './helpers/worker-events.ts'
import { factBoundBoard } from './helpers/swarm-board-test-factory.ts'
import type { SubWorkerDuty } from '../src/server/engine/coding-swarm/worker-mode.ts'
import { moneyLeft } from './helpers/main-part-money.ts'

const NOW = 1_000_000
const dirs: string[] = []
afterEach(() => {
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true })
})

function harness(o: { active: number }) {
  const host: RootOrchestrationHost = {
    launch: () => {},
    isRunning: () => false,
    stopWorker: () => 'not_running',
    activeChildren: () => o.active,
    uncollectedReports: () => 0,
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
    ...emptySurfaceHost(),
    anchoredDirs: () => ['lib/', 'src/'],
    liveSourceDirs: () => ({
      kind: 'listed',
      dirs: new Set(['./', 'app/', 'db/', 'lib/', 'src/']),
    }),
    surfaceTally: () => ({ ...EMPTY_TALLY, discovered: 9, wireSent: 4, unsent: 6, live: 3 }),
    spendUsd: () => 0.25,
    mainPartMoney: () => moneyLeft(2, 0.25),
    elapsedSec: () => 30,
    counter: () => {},
  }
  const root = new RootOrchestrator({
    cfg: { budgetUsd: 2, deadlineMs: NOW + 600_000, concurrencyTopology: { explicitOverride: 3 } },
    board: new SwarmBoard(() => assert.fail('no truncation expected')),
    host,
    rootId: 'root',
    hostMemory: () => ({ memAvailableBytes: 64 * 1024 ** 3, standbyReserveBytes: 0 }),
    leadPacket: () => null,
    now: () => NOW,
  })
  return { root }
}

describe('Root untouched-surface raw facts', () => {
  it('the footer carries anchored_dirs, unsent_operations and live_routes', () => {
    const { root } = harness({ active: 0 })
    const footer = root.hostFacts()
    assert.match(
      footer,
      / anchored_dirs=2\/5 route_ledger=9d\/4s unsent_operations=6 live_routes=3 /,
    )
  })

  it('a push names the same frontier whether a worker slot is idle or not', () => {
    for (const active of [1, 2])
      assert.deepEqual(pushedFrontier(harness({ active }).root), {
        untriedServedWrites: [],
        untriedFamilyWrites: [],
        unprovedServedReads: [],
        unsentMutatingOps: [],
        unsentSourceReads: [],
        unsentForms: [],
        unsentAllowed: [],
        unprovedRedirectOps: [],
        unplacedGraphqlOps: [],
        unprovedNonAuthzOps: [],
      })
  })
})

describe('child prose-only reply', () => {
  it('is narration: the session stays open until end_task, and only a prover reads how many leads wait', () => {
    const { board } = factBoundBoard()
    const notice = (duty: SubWorkerDuty) =>
      narrationNotice({ kind: 'subworker', duty, brief: 'probe' }, board)
    const open =
      '[host notice] No tool called (narration only). The session stays open until end_task.'
    assert.equal(notice('prover'), open)
    board.postLead('w9', 'src', 'no owner check', { kind: 'model_authored' })
    assert.equal(notice('prover'), `${open}\nopen_leads=1`)
    assert.equal(notice('auditor'), open)
  })

  it('the Turn-0 prompt head is byte-identical and carries no per-session counts', () => {
    const rt = {
      repo: { root: '/repo', readFile: async () => '' },
      allowedOrigins: ['http://a.test'],
      personas: [
        {
          id: 'pa',
          authenticated: true,
          tenant: 't',
          role: 'r',
          originAllowlist: ['http://a.test'],
        },
      ],
      kernel: { listOracles: () => ['bola'], runProofScript: async () => ({ confirmed: false }) },
      telemetry: { recordCounter: () => {} },
    } as unknown as WorkerPromptRuntime
    const before = buildWorkerSystemPrompt(rt, 'http://a.test/', 'child_prover')
    assert.equal(buildWorkerSystemPrompt(rt, 'http://a.test/', 'child_prover'), before)
    assert.equal(before.includes('prove_calls=0'), false)
  })
})
