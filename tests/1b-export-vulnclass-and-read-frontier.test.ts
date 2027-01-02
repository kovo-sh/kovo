/**
 * Two stored / witnessed facts that reach their reader whole (< 5s, `$0`), over the real `Store`, surface ledger, adapter
 * and Root orchestrator:
 *   - a judged lead export (`leads.json` and the RPC) carries its backing lead's stored `vulnClass` and its CWE;
 *   - every `[worker events]` push names the unproved served reads and the single-persona-only served operations beside
 *     the unproved served writes, and none of them holds a `finish_scan`.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it } from 'node:test'
import { createActionContext } from '../src/server/app/action-context.ts'
import {
  buildReviewedLeadsDocument,
  loadRunReviewedLeads,
} from '../src/server/app/export/leads-export.ts'
import { leadsRpc } from '../src/server/app/rpc/leads.ts'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import type { SightingUniverse } from '../src/server/core/coverage/surface-ledger-types.ts'
import { renderWorkerEventsLegend } from '../src/server/engine/coding-swarm/host-facts.ts'
import {
  RootOrchestrator,
  type RootOrchestrationHost,
} from '../src/server/engine/coding-swarm/root-orchestration.ts'
import { RunSurfaceAdapter } from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'
import type { JudgedAssessmentRecord } from '../src/server/storage/repos/policy-corroborated-assessments.ts'
import { storedFindingIdOf } from '../src/server/core/ids/finding-id.ts'
import { canonicalLeadOperationKey } from '../src/server/core/url/lead-operation-key.ts'
import { Store } from '../src/server/store.ts'
import { emptySurfaceHost } from './helpers/root-surface-host.ts'
import { pushedFrontier } from './helpers/worker-events.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'
import { moneyLeft } from './helpers/main-part-money.ts'

const A = 'http://app-a.localhost'
const DIGEST = 'a'.repeat(64)
/** SYNTHETIC: the shape the Tier 2 gate mints. */
const JUDGED = {
  tier: 'judged',
  ciExitPolicy: 0,
  label: 'EXPLICIT_RESTRICTION_VIOLATED',
  reasoning: 'none',
  citedSpans: [
    {
      ...{ spanId: 's1', path: 'src/docs.js', startLine: 1, endLine: 1 },
      ...{ commitSha: 'c'.repeat(40), fileSha256: DIGEST, spanSha256: DIGEST },
    },
  ],
  packetSha256: DIGEST,
} as unknown as JudgedAssessmentRecord

describe('a judged lead export', () => {
  it('carries the stored vulnClass of its own backing lead; a superseded one is not exported', async t => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-cb1-1b-'))
    const storage = new Store(dir)
    t.after(() => {
      storage.close()
      rmSync(dir, { recursive: true, force: true })
    })
    const { runId } = await setupApprovedRun(storage, { seeds: [A] })
    const classes = { '/docs/:id': 'bola', '/admin': 'bfla', '/settled': 'idor' }
    for (const [path, vulnClass] of Object.entries(classes)) {
      const lead = storage.upsertVerificationLead({
        ...{ runId, origin: A, method: 'GET', pathTemplate: path, operationKey: `GET ${path}` },
        ...{ vulnClass, oracle: 'cross_tenant_read', rejectCode: 'missing_victim_canary' },
        ...{ admitClass: 'premise_gap', kisSnapshotId: `kis-${path}` },
      })
      storage.recordPolicyCorroboratedAssessment(runId, lead, JUDGED, null)
    }
    const by = storedFindingIdOf({ id: 'finding-1' })
    const settled = canonicalLeadOperationKey('GET', '/settled')
    storage.supersedeVerificationLeadByOperation(runId, A, settled, by, () => true)
    const reviewed = loadRunReviewedLeads(storage, runId, () => true)
    const doc = buildReviewedLeadsDocument(runId, reviewed)
    const context = createActionContext({ store: () => storage })
    const rpc = leadsRpc.listVerificationLeads(context, { runId })
    for (const { judgedAssessments } of [doc, rpc])
      assert.deepEqual(
        Object.fromEntries(judgedAssessments.map(j => [j.pathTemplate, [j.vulnClass, j.cwe]])),
        { '/docs/:id': ['bola', 'CWE-639'], '/admin': ['bfla', 'CWE-285'] },
      )
  })
})

const LIVE: SightingUniverse = { kind: 'canonical' }

function rootOver() {
  const ledger = new RunSurfaceLedger()
  const adapter = new RunSurfaceAdapter({
    target: A,
    ledger,
    counter: () => {},
    personas: ['mia', 'max'].map(id => ({ id, authenticated: true, role: 'member' })),
    onAnomaly: () => {},
  })
  const opOf = (op: string) => {
    const [method = '', path = ''] = op.split(' ')
    const shared = { attestedOwners: [], wireObservedServedIdParams: [] }
    return { origin: A, method, path, ...shared }
  }
  let n = 0
  const answer = (op: string, persona: string, status: number, universe = LIVE): void => {
    const id = `ex-${++n}`
    const by = {
      persona,
      authenticated: true,
      status,
      locationTemplate: null,
      credentialBearing: { kind: 'none' } as const,
      universe,
    }
    const round = { exchangeId: id, workerId: 'w1', roundId: id, liveExemplar: null }
    assert.equal(ledger.recordExchange({ ...opOf(op), ...by, ...round }).kind, 'recorded')
  }
  const judge = (op: string, persona: string): void => {
    const verdict = { kind: 'kernel_judged', outcome: 'enforced_control' } as const
    const by = { oracle: 'intra_tenant_rbac', persona, reasonCode: 'public_operation_veto' }
    assert.equal(ledger.recordProve({ ...opOf(op), ...by, verdict }).kind, 'recorded')
  }
  const host: RootOrchestrationHost = {
    launch: () => assert.fail('no launch expected'),
    isRunning: () => false,
    stopWorker: () => 'not_running',
    activeChildren: () => 0,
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
    ...emptySurfaceHost(),
    surfaceTally: () => adapter.tally(),
    spendUsd: () => 1,
    mainPartMoney: () => moneyLeft(10, 1),
    elapsedSec: () => 60,
    counter: () => {},
  }
  const root = new RootOrchestrator({
    cfg: { budgetUsd: 10, deadlineMs: 600_000, concurrencyTopology: { explicitOverride: 2 } },
    board: new SwarmBoard(),
    host,
    rootId: 'root',
    hostMemory: () => ({ memAvailableBytes: 64 * 1024 ** 3, standbyReserveBytes: 0 }),
    leadPacket: () => null,
    now: () => 0,
  })
  const call = (name: string, args: object) =>
    root.dispatch({
      id: name,
      type: 'function',
      function: { name, arguments: JSON.stringify(args) },
    })
  const frontier = () => {
    const s = pushedFrontier(root)
    return {
      writes: s.untriedServedWrites,
      reads: s.unprovedServedReads,
    }
  }
  const coverageOf = (path: string) =>
    adapter.tally().open.find(r => r.pathTemplate === path)?.personaCoverage
  return { answer, judge, call, coverageOf, frontier, root }
}

describe('the pushed read frontier', () => {
  it('names an unproved served read until its first verdict, and holds nothing', async () => {
    const { answer, judge, call, frontier } = rootOver()
    assert.deepEqual(frontier(), { writes: [], reads: [] })
    answer('GET /orders/7', 'mia', 200)
    answer('GET /orders/7', 'max', 403)
    for (const persona of ['mia', 'max']) answer('GET /reports', persona, 200)
    answer('PATCH /orders/7', 'mia', 200)
    answer('GET /refused', 'mia', 403)
    answer('GET /missing', 'mia', 404)
    assert.deepEqual(frontier(), {
      writes: ['PATCH /orders/:id'],
      reads: ['GET /orders/:id', 'GET /reports'],
    })
    judge('GET /orders/7', 'mia')
    assert.deepEqual(frontier(), { writes: ['PATCH /orders/:id'], reads: ['GET /reports'] })
    judge('GET /reports', 'mia')
    assert.deepEqual(frontier(), { writes: ['PATCH /orders/:id'], reads: [] }, 'max was served too')
    const done = { disposition: 'inconclusive', summary: 'done' }
    assert.deepEqual(await call('finish_scan', done), { kind: 'finished', ...done })
  })

  it('never pairs a fork answer with a live one', () => {
    const { answer, coverageOf } = rootOver()
    answer('GET /orders/7', 'mia', 200)
    answer('GET /orders/7', 'max', 200, {
      kind: 'fork',
      forkId: 'f1',
      baselineEpoch: { kind: 'unread' },
    })
    assert.deepEqual(coverageOf('/orders/:id'), 'single_persona_2xx')
  })

  it('is documented: the legend names every frontier list', () => {
    const legend = renderWorkerEventsLegend()
    for (const list of Object.keys(pushedFrontier(rootOver().root)))
      assert.ok(legend.includes(`${list} (`), list)
  })
})
