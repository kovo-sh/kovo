/**
 * Phase-1 untouched-surface raw host facts and the zero-prove child notice (Rung 1, hermetic, `$0`):
 *
 *   - the Root footer carries `dirs_touched=<X>/<Y>` and `live_routes=<N>` (raw facts, never a gate);
 *   - `wait_for_workers` closes with the same raw host summary whatever slots are busy;
 *   - a child's prose-only reply gets no Root narration notice (its one warning: `WorkerTurnShape.endWarning`); the Turn-0 prompt head is byte-identical.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, describe, it } from 'node:test'

import { summarizeCoverage } from '../src/server/core/coverage/coverage-summary.ts'
import type { CoverageLedgerSnapshot } from '../src/server/core/coverage/coverage-summary.ts'
import type { ExploreScriptExchange } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { proveDispositionOf } from '../src/server/engine/coding-swarm/prove-rejection-disposition.ts'
import {
  RootOrchestrator,
  type RootOrchestrationHost,
} from '../src/server/engine/coding-swarm/root-orchestration.ts'
import type {
  RootFrontierLead,
  RootHostSummary,
} from '../src/server/engine/coding-swarm/root-surface-facts.ts'
import { narrationNotice } from '../src/server/engine/coding-swarm/root-session.ts'
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'
import {
  buildWorkerSystemPrompt,
  type WorkerPromptRuntime,
} from '../src/server/engine/coding-swarm/swarm-prompt-doctrine.ts'
import { SwarmRouteLedger } from '../src/server/engine/coding-swarm/swarm-route-ledger.ts'

const NOW = 1_000_000
const dirs: string[] = []
afterEach(() => {
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true })
})

const lead = (method: string, pathTemplate: string): RootFrontierLead => ({
  key: `${method} ${pathTemplate}`,
  parentKey: null,
  method,
  pathTemplate,
  oracleFamily: 'cross_tenant_read',
  handlerRef: null,
  attempts: 0,
  outcome: 'open',
})

function harness(o: { active: number }) {
  const summaries: RootHostSummary[] = []
  const host: RootOrchestrationHost = {
    launch: () => {},
    isRunning: () => false,
    stopWorker: () => 'not_running',
    activeChildren: () => o.active,
    activeModes: () => ({ finder: 0, prover: 0 }),
    uncollectedReports: () => 0,
    waitForWorkers: async (_waitSec, hostSummary) => {
      summaries.push(hostSummary())
      return { text: '{}', reports: 0, openLeads: 0 }
    },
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
    openFrontier: () => ({ tier0Open: [lead('GET', '/api/items/:id')] }),
    sourceModulesProgress: () => ({ inspected: 3, total: 9, dirsTouched: 2, dirsTotal: 5 }),
    routeCoverage: () => ({
      sentRoutes: [],
      discoveredRoutes: [],
      untouchedDirs: [],
      liveRoutes: [],
    }),
    spendUsd: () => 0.25,
    elapsedSec: () => 30,
    counter: () => {},
  }
  const root = new RootOrchestrator({
    cfg: { budgetUsd: 2, deadlineMs: NOW + 600_000, concurrencyTopology: { explicitOverride: 3 } },
    board: new SwarmBoard(() => assert.fail('no truncation expected')),
    host,
    rootId: 'root',
    hostMemory: { memAvailableBytes: 64 * 1024 ** 3, standbyReserveBytes: 0 },
    leadPacket: () => null,
    now: () => NOW,
  })
  return { root, summaries }
}

const waitCall = {
  id: 'c-wait',
  type: 'function' as const,
  function: { name: 'wait_for_workers', arguments: '{}' },
}

describe('Root untouched-surface raw facts', () => {
  it('the footer carries dirs_touched and live_routes', () => {
    const { root } = harness({ active: 0 })
    const footer = root.hostFacts()
    assert.match(
      footer,
      / source_modules=3\/9 dirs_touched=2\/5 route_ledger=unbound live_routes=0/,
    )
  })

  it('wait_for_workers carries the same raw summary whether a worker slot is idle or not', async () => {
    for (const active of [1, 2]) {
      const { root, summaries } = harness({ active })
      await root.dispatch(waitCall)
      assert.deepEqual(summaries, [
        {
          activeChildren: active,
          maxChildren: 2,
          unassignedLeads: 0,
          liveRoutes: 0,
          routeCoverageFile: null,
          spendUsd: 0.25,
          budgetUsd: 2,
          secondsLeft: 600,
        },
      ])
    }
  })

  it('dirs_touched rides the ledger summary', () => {
    const snapshot: CoverageLedgerSnapshot = {
      version: 1,
      whiteBox: true,
      obligations: [],
      surfaces: [],
      sourceModules: [
        { rel: 'src/a.ts', inspected: true },
        { rel: 'lib/c.ts', inspected: false },
      ],
      seedsRejected: 0,
      staticAssetSeedsSkipped: 0,
    }
    const ledger = summarizeCoverage(snapshot)
    assert.equal(ledger.sourceModules.dirsTouched, 1)
    assert.equal(ledger.sourceModules.dirsTotal, 2)
    assert.deepEqual(ledger.sourceModules.untouchedDirs, ['lib/'])
  })
})

describe('child prose-only reply', () => {
  it('is no Root narration: a child gets no narration notice', () => {
    assert.equal(narrationNotice({ kind: 'subworker', brief: 'probe', coverage: null }), null)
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
    const before = buildWorkerSystemPrompt(rt, 'http://a.test/', 'child_verify')
    assert.equal(buildWorkerSystemPrompt(rt, 'http://a.test/', 'child_verify'), before)
    assert.equal(before.includes('prove_calls=0'), false)
  })
})
