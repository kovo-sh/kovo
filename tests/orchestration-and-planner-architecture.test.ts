/**
 * Run orchestration and planner architecture suite.
 *
 * Consolidates former per-ticket architecture files covering the W3-A2 orchestration leaf moves, the
 * frontier port preview/commit planner integration, and unified assignment budgets + frontier dispatch.
 * Each former file lives in its own `describe` block with its original cases and assertions unchanged.
 */

process.env.KOVO_ALLOW_LOCAL_LAB = '1'
process.env.KOVO_ALLOW_LOCAL_MODEL = '1'

import assert from 'node:assert/strict'
import { existsSync, readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import test, { describe } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  computeDeclarationsAstFingerprint,
  isPureReexportShim,
  loadRepoMoveLedger,
  resolveCanonicalPath,
  validateLedgerEntries,
} from '../scripts/lib/path-aliases.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import { Execution } from '../src/server/execution.ts'
import {
  RunOrchestrationStateStore,
} from '../src/server/orchestration/assignments/exec-dispatch.ts'
import * as canonicalBoard from '../src/server/orchestration/frontier/exec-board.ts'
import { ExecBoardManager } from '../src/server/orchestration/frontier/exec-board.ts'
import type { ExecBoardHost } from '../src/server/orchestration/frontier/exec-board.ts'
import {
  createFrontierPort,
  DefaultFrontierPort,
  normalizeRootViolationEdgeKey,
} from '../src/server/orchestration/frontier/frontier-port.ts'
import type { FrontierRootEdgeClosureRecord } from '../src/server/orchestration/frontier/frontier-port.ts'
import * as canonicalProbePlan from '../src/server/orchestration/frontier/probe-plan.ts'
import * as canonicalPlanner from '../src/server/orchestration/planner/exec-recon-planner.ts'
import type { StepProposal } from '../src/server/orchestration/spi.ts'
import type { WorkerBackend, WorkerSession } from '../src/server/runtime/sandbox/worker-backend.ts'
import type { Run, Store } from '../src/server/store.ts'
import { makeStore, setupApprovedRun } from './v4-tier-helpers.ts'

// Consolidated from tests/arch-w3a2-fsm-cutover.test.ts.
describe('W3-A2 orchestration leaf moves', () => {
  /**
   * W3-A2 — the two D3=A ledger-tracked orchestration leaf moves. Hermetic: no Docker, network, or database.
   */

  const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')

  const MOVES = [
    { from: 'src/server/active-clock.ts', to: 'src/server/orchestration/scope/active-clock.ts', spec: './orchestration/scope/active-clock.ts' },
    { from: 'src/server/exec-exchange.ts', to: 'src/server/orchestration/exec-exchange.ts', spec: './orchestration/exec-exchange.ts' },
  ] as const

  describe('1. Shim retirement for the 2 W3-A2 moves (W4-D)', () => {
    for (const m of MOVES) {
      test(`${m.from} D3=A shim is retired and ${m.to} carries the runtime exports`, async () => {
        assert.equal(existsSync(join(REPO_ROOT, m.from)), false, `${m.from}: D3=A shim must be deleted after W4-D`)
        assert.notEqual(readFileSync(join(REPO_ROOT, m.to), 'utf8'), `export * from '${m.spec}'\n`)
        const canonical = await import(join(REPO_ROOT, m.to)) as Record<string, unknown>
        assert.ok(Object.keys(canonical).length > 0)
      })
    }
  })

  describe('2. Scoped W3-A2 move-ledger entries', () => {
    test('exactly the active-clock + exec-exchange W3 moves, fingerprinted, resolvable, shim-expiring at W4-D', () => {
      const ledger = loadRepoMoveLedger(REPO_ROOT)
      const targets = new Set<string>(MOVES.map(m => m.to))
      const mine = ledger.moves.filter(m => targets.has(m.to))
      assert.deepEqual(mine.map(m => `${m.from}->${m.to}`).sort(), MOVES.map(m => `${m.from}->${m.to}`).sort())
      for (const m of mine) {
        assert.equal(m.wave, 'W3')
        assert.equal(m.kind, 'move')
        assert.equal(m.shimExpiresWave, 'W4-D')
        assert.equal(resolveCanonicalPath(m.from, ledger), m.to)
        assert.equal(m.astFingerprint?.length, 64)
        assert.equal(computeDeclarationsAstFingerprint(join(REPO_ROOT, m.to), m.symbols), m.astFingerprint)
      }
      const validation = validateLedgerEntries(REPO_ROOT, { ...ledger, moves: mine })
      assert.equal(validation.errors.length, 0, validation.errors.join('\n'))
    })
  })
})

// Consolidated from tests/arch-w3b-planner-frontier.test.ts.
describe('frontier port preview/commit and planner frontier', () => {
  /**
   * W3-B — `FrontierPort` preview/commit with
   * Universal Precision Primitive 2 (root-violation edge closure), the `ExecBoardManager` frontier
   * integration, and ledger/shim parity for the surviving W3-B moves (exec-recon-multiorigin deleted in Purge #3).
   *
   * Hermetic: no store, no network, no Docker, no model calls.
   */

  const REPO_ROOT = resolve(import.meta.dirname, '..')
  const LEDGER = loadRepoMoveLedger(REPO_ROOT)

  const W3B_MOVES: ReadonlyArray<readonly [from: string, to: string]> = [
    ['src/server/exec-recon-planner.ts', 'src/server/orchestration/planner/exec-recon-planner.ts'],
    ['src/server/exec-board.ts', 'src/server/orchestration/frontier/exec-board.ts'],
    ['src/server/probe-plan.ts', 'src/server/orchestration/frontier/probe-plan.ts'],
  ]

  function proposal(id: string, extra: Partial<StepProposal> = {}): StepProposal {
    return { id, sourceId: 'test', kind: 'investigation', target: `/t/${id}`, priority: 1, ...extra }
  }

  // ---------------------------------------------------------------------------------------------
  // 1. Move ledger + D3=A shims
  // ---------------------------------------------------------------------------------------------

  test('W3-B move ledger: surviving W3 planner/frontier moves with valid fingerprints, validated against the tree', () => {
    const entries = LEDGER.moves.filter(m => m.wave === 'W3'
      && (m.to.startsWith('src/server/orchestration/planner/') || m.to.startsWith('src/server/orchestration/frontier/')))
    assert.deepEqual(entries.map(e => [e.from, e.to]), W3B_MOVES.map(([f, t]) => [f, t]))
    for (const e of entries) {
      assert.equal(e.kind, 'move')
      assert.equal(e.shimExpiresWave, 'W4-D')
      assert.ok(typeof e.astFingerprint === 'string' && /^[0-9a-f]{64}$/.test(e.astFingerprint), e.from)
      assert.equal(e.astFingerprint, computeDeclarationsAstFingerprint(join(REPO_ROOT, e.to)), `fingerprint drift for ${e.to}`)
      assert.equal(resolveCanonicalPath(e.from, LEDGER), e.to)
    }
    const result = validateLedgerEntries(REPO_ROOT, LEDGER, { currentWave: 'W3' })
    assert.deepEqual(result.errors, [])
    assert.equal(result.ok, true)
  })

  test('W3-B legacy D3=A shims are retired (W4-D); canonical modules carry the runtime bindings', () => {
    for (const [from, to] of W3B_MOVES) {
      assert.equal(existsSync(join(REPO_ROOT, from)), false, `${from}: D3=A shim must be deleted after W4-D`)
      assert.equal(isPureReexportShim(join(REPO_ROOT, to)), false, `${to} must be the real module`)
    }
    for (const canonical of [canonicalPlanner, canonicalBoard, canonicalProbePlan] as ReadonlyArray<Record<string, unknown>>) {
      assert.ok(Object.keys(canonical).length > 0)
    }
  })

  // ---------------------------------------------------------------------------------------------
  // 2. FrontierPort.preview() purity, dedupe, in-flight, caps
  // ---------------------------------------------------------------------------------------------

  test('FrontierPort.preview is pure: identical inputs give deep-equal previews with zero state mutation', () => {
    const port = createFrontierPort({ inFlightIds: ['busy'], maxAccepted: 2 })
    port.closeRootViolationEdge('edge:root', 'finding-1')
    const revision = port.getRevision()
    const closedBefore = port.getClosedRootViolationEdges()
    const batch = [proposal('a'), proposal('busy'), proposal('b', { rootViolationKey: 'edge:root' }), proposal('c'), proposal('d')]
    const first = port.preview(batch)
    const second = port.preview(batch)
    assert.deepEqual(first, second)
    assert.notEqual(first, second)
    assert.equal(port.getRevision(), revision)
    assert.deepEqual(port.getClosedRootViolationEdges(), closedBefore)
    assert.equal(port.isCommitted('a'), false)
    assert.ok(Object.isFrozen(first) && Object.isFrozen(first.accepted) && Object.isFrozen(first.rejected) && Object.isFrozen(first.counts))
    assert.equal(first.revision, revision)
  })

  test('FrontierPort.preview dedupes within-batch, already-committed and in-flight proposals deterministically', () => {
    const inFlight = new Set(['host-busy'])
    const port = createFrontierPort({ getInFlightIds: () => inFlight })
    const committedPreview = port.preview([proposal('done')])
    assert.deepEqual(port.commit(committedPreview, committedPreview.revision), { committed: ['done'], stale: false })
    port.markInFlight('local-busy')

    const preview = port.preview([
      proposal('x'), proposal('x'), proposal('done'), proposal('host-busy'), proposal('local-busy'), proposal('y'),
    ])
    assert.deepEqual(preview.accepted.map(p => p.id), ['x', 'y'])
    assert.deepEqual(preview.rejected, [
      { proposalId: 'x', reason: 'duplicate' },
      { proposalId: 'done', reason: 'duplicate' },
      { proposalId: 'host-busy', reason: 'in_flight' },
      { proposalId: 'local-busy', reason: 'in_flight' },
    ])
    assert.deepEqual(preview.counts, { proposed: 6, accepted: 2, rejected: 4, closedByRootEdge: 0 })

    port.clearInFlight('local-busy')
    inFlight.delete('host-busy')
    assert.deepEqual(port.preview([proposal('host-busy'), proposal('local-busy')]).accepted.map(p => p.id), ['host-busy', 'local-busy'])
  })

  test('FrontierPort.preview enforces maxAccepted as budget_cap without mutating state', () => {
    const port = new DefaultFrontierPort({ maxAccepted: 2, initialRevision: 7 })
    const preview = port.preview([proposal('p1'), proposal('p2'), proposal('p3'), proposal('p1'), proposal('p4')])
    assert.equal(preview.revision, 7)
    assert.deepEqual(preview.accepted.map(p => p.id), ['p1', 'p2'])
    assert.deepEqual(preview.rejected.map(r => [r.proposalId, r.reason]), [['p3', 'budget_cap'], ['p1', 'duplicate'], ['p4', 'budget_cap']])
    assert.equal(preview.counts.proposed, preview.counts.accepted + preview.counts.rejected)
    assert.equal(port.getRevision(), 7)
    assert.deepEqual(createFrontierPort({ maxAccepted: 0 }).preview([proposal('z')]).rejected, [{ proposalId: 'z', reason: 'budget_cap' }])
  })

  // ---------------------------------------------------------------------------------------------
  // 3. FrontierPort.commit() optimistic revision check
  // ---------------------------------------------------------------------------------------------

  test('FrontierPort.commit refuses stale revisions without mutating, commits + bumps revision on match', () => {
    const port = createFrontierPort()
    const preview = port.preview([proposal('a'), proposal('b')])
    assert.deepEqual(port.commit(preview, preview.revision + 1), { committed: [], stale: true })
    assert.equal(port.getRevision(), 0)
    assert.equal(port.isCommitted('a'), false)

    assert.deepEqual(port.commit(preview, 0), { committed: ['a', 'b'], stale: false })
    assert.equal(port.getRevision(), 1)
    assert.deepEqual(port.commit(preview, 0), { committed: [], stale: true }, 'replaying the same preview is stale')
    assert.deepEqual(port.commit(preview, 1), { committed: [], stale: true }, 'preview revision must also match')

    const next = port.preview([proposal('a'), proposal('c')])
    assert.deepEqual(next.rejected, [{ proposalId: 'a', reason: 'duplicate' }])
    assert.deepEqual(port.commit(next, next.revision), { committed: ['c'], stale: false })
    assert.equal(port.getRevision(), 2)
  })

  test('closing a root-violation edge invalidates pre-closure previews (optimistic concurrency)', () => {
    const port = createFrontierPort()
    const before = port.preview([proposal('v1', { rootViolationKey: 'edge:sqli:/api/items' })])
    assert.equal(before.accepted.length, 1)
    port.closeRootViolationEdge('edge:sqli:/api/items', 'finding-primary')
    assert.equal(port.getRevision(), before.revision + 1)
    assert.deepEqual(port.commit(before, before.revision), { committed: [], stale: true })
    assert.equal(port.isCommitted('v1'), false)

    port.closeRootViolationEdge('  EDGE:sqli:/api/items ', 'finding-other')
    assert.equal(port.getRevision(), before.revision + 1, 're-closing an edge is idempotent and does not bump the revision')
    assert.deepEqual(port.getClosedRootViolationEdges(), [['edge:sqli:/api/items', 'finding-primary']], 'first primary finding wins')
    port.closeRootViolationEdge('   ', 'finding-blank')
    assert.equal(port.getClosedRootViolationEdges().length, 1, 'blank edge keys are ignored')
  })

  // ---------------------------------------------------------------------------------------------
  // 4. Primitive 2 frontier closure
  // ---------------------------------------------------------------------------------------------

  test('Primitive 2: a closed root edge blocks lateral-spray variants v2–v5; other edges and keyless proposals pass', () => {
    const port = createFrontierPort()
    const root = 'orders:/api/orders/:id:bola'
    const v1 = port.preview([proposal('v1', { rootViolationKey: root })])
    port.commit(v1, v1.revision)
    port.closeRootViolationEdge(root, 'finding-v1')

    const spray = ['v2', 'v3', 'v4', 'v5'].map(id => proposal(id, { rootViolationKey: id === 'v4' ? `  ORDERS:/api/orders/:id:BOLA ` : root }))
    const preview = port.preview([
      ...spray,
      proposal('other-edge', { rootViolationKey: 'users:/api/users/:id:bola' }),
      proposal('keyless'),
    ])
    assert.deepEqual(preview.accepted.map(p => p.id), ['other-edge', 'keyless'])
    const expectedClosures: FrontierRootEdgeClosureRecord[] = spray.map(p => ({
      proposalId: p.id,
      rootViolationKey: p.rootViolationKey!,
      reason: 'root_violation_edge_closed',
      primaryFindingId: 'finding-v1',
    }))
    assert.deepEqual(preview.closedByRootEdge, expectedClosures)
    assert.deepEqual(preview.rejected, spray.map(p => ({ proposalId: p.id, reason: 'closed_root_edge', rootViolationKey: p.rootViolationKey })))
    assert.deepEqual(preview.counts, { proposed: 6, accepted: 2, rejected: 4, closedByRootEdge: 4 })
    assert.equal(port.isRootViolationEdgeClosed('ORDERS:/api/orders/:id:bola'), true)
  })

  test('normalizeRootViolationEdgeKey trims, collapses whitespace and lowercases; blank keys normalize to empty', () => {
    assert.equal(normalizeRootViolationEdgeKey('  Edge:A \t  B\n'), 'edge:a b')
    assert.equal(normalizeRootViolationEdgeKey('edge:a b'), normalizeRootViolationEdgeKey('EDGE:A   B'))
    assert.equal(normalizeRootViolationEdgeKey('   '), '')
    assert.equal(normalizeRootViolationEdgeKey(undefined as unknown as string), '')
  })

  test('FrontierPort instances have fully isolated state (no shared module singleton)', () => {
    const a = createFrontierPort()
    const b = createFrontierPort()
    a.closeRootViolationEdge('edge:shared', 'finding-a')
    a.markInFlight('step-1')
    const pa = a.preview([proposal('c1')])
    a.commit(pa, pa.revision)
    const preview = b.preview([proposal('c1'), proposal('step-1'), proposal('s', { rootViolationKey: 'edge:shared' })])
    assert.deepEqual(preview.accepted.map(p => p.id), ['c1', 'step-1', 's'])
    assert.equal(b.getRevision(), 0)
    assert.equal(a.getRevision(), 2)
    assert.deepEqual(b.getClosedRootViolationEdges(), [])
  })

  // ---------------------------------------------------------------------------------------------
  // 6. ExecBoardManager integration
  // ---------------------------------------------------------------------------------------------

  function boardFixture(): { board: ExecBoardManager; evicted: string[] } {
    const evicted: string[] = []
    const host = {
      storage: { boardMember: () => null, listChainSteps: () => [], updateChainStep: () => undefined, event: () => undefined } as unknown as Store,
      warm: { evictRun: (runId: string) => { evicted.push(runId) } },
      boardHandleByAssignment: new Map<string, string>(),
      approvedOriginsSet: () => new Set<string>(),
      scheduleWake: () => {},
    } as unknown as ExecBoardHost
    return { board: new ExecBoardManager(host), evicted }
  }

  test('ExecBoardManager owns one isolated FrontierPort per run and evicts it on cleanupRun', () => {
    const { board, evicted } = boardFixture()
    const port = board.frontierPortFor('run-1')
    assert.ok(port instanceof DefaultFrontierPort)
    assert.equal(board.frontierPortFor('run-1'), port)
    assert.notEqual(board.frontierPortFor('run-2'), port)

    const preview = board.frontierPortFor('run-1').preview([proposal('a'), proposal('a')])
    assert.deepEqual(preview.counts, { proposed: 2, accepted: 1, rejected: 1, closedByRootEdge: 0 })
    assert.deepEqual(board.frontierPortFor('run-1').commit(preview, preview.revision), { committed: ['a'], stale: false })
    assert.deepEqual(board.frontierPortFor('run-1').commit(preview, preview.revision), { committed: [], stale: true })
    board.closeRootViolationEdge('run-1', 'edge:x', 'finding-x')
    assert.equal(board.frontierPortFor('run-1').preview([proposal('b', { rootViolationKey: 'edge:x' })]).counts.closedByRootEdge, 1)
    assert.equal(board.frontierPortFor('run-2').preview([proposal('b', { rootViolationKey: 'edge:x' })]).counts.accepted, 1)

    board.cleanupRun('run-1')
    assert.deepEqual(evicted, ['run-1'])
    assert.notEqual(board.frontierPortFor('run-1'), port, 'a fresh port after cleanup')
    assert.equal(board.frontierPortFor('run-1').getRevision(), 0)
  })

  test('ExecBoardManager.postVerificationVerdict closes a root edge only for confirmed verdicts carrying a key + finding', () => {
    const { board } = boardFixture()
    const run = { id: 'run-v' } as Run
    const base = { replaySpecId: 'spec-1', title: 'IDOR on invoices', rootViolationKey: 'edge:invoices' }
    assert.equal(board.postVerificationVerdict(run, { ...base, status: 'dismissed', findingId: 'f-1' }), null)
    assert.equal(board.frontierPortFor('run-v').isRootViolationEdgeClosed('edge:invoices'), false)
    assert.equal(board.postVerificationVerdict(run, { ...base, status: 'confirmed', findingId: null }), null)
    assert.equal(board.frontierPortFor('run-v').isRootViolationEdgeClosed('edge:invoices'), false)
    assert.equal(board.postVerificationVerdict(run, { replaySpecId: 'spec-2', title: 'no key', status: 'confirmed', findingId: 'f-2' }), null)
    assert.deepEqual(board.frontierPortFor('run-v').getClosedRootViolationEdges(), [])

    assert.equal(board.postVerificationVerdict(run, { ...base, status: 'confirmed', findingId: 'f-1' }), null)
    assert.deepEqual(board.frontierPortFor('run-v').getClosedRootViolationEdges(), [['edge:invoices', 'f-1']])
    // Re-posting the same verdict is deduped by the board yet the closure stays idempotent.
    board.postVerificationVerdict(run, { ...base, status: 'confirmed', findingId: 'f-1' })
    assert.equal(board.frontierPortFor('run-v').getRevision(), 1)
  })
})

// Consolidated from tests/arch-o3o5-dispatch.test.ts.
describe('assignment budgets and frontier dispatch', () => {
  /**
   * Move O3 + O5 Architectural Regression Tests:
   *  4. `code_audit_suspect` conversion into Wave-1 steps & typed `ChainHop` ingestion (World Graph planner input).
   *  5. `RunOrchestrationStateStore` single-call atomic cleanup on `disposeRun` (unit + live `Execution`).
   */

  const ORIGIN_A = 'https://app-o3o5.example.invalid'

  function stubBackend(): WorkerBackend {
    return {
      async run() { return { exitCode: 0, stdout: '{}', stderr: '', outputs: {} } },
      async verifyStaticAst(_aid, req) {
        return { verified: false, engine: req.engine, repo: req.repo, file: req.file, startLine: req.startLine, endLine: req.endLine, matchedLines: [], codeExcerpt: '', matchCount: 0, durationMs: 1 }
      },
      async openSession(): Promise<WorkerSession> {
        return {
          stage: async name => `/evidence/${name}`,
          exec: async () => ({ exitCode: 0, stdout: '', stderr: '', outputs: {} }),
          analyze: async () => ({ ok: true }),
          sast: async req => ({ repo: req.repo, enginesRun: [], engineStatus: {}, findings: [], totalFindings: 0, truncated: false, durationMs: 1 }),
          runScript: async req => ({ runtime: req.runtime, exitCode: 0, stdout: '', stderr: '', durationMs: 1, timedOut: false }),
          verifyStaticAst: async req => ({ verified: false, engine: req.engine, repo: req.repo, file: req.file, startLine: req.startLine, endLine: req.endLine, matchedLines: [], codeExcerpt: '', matchCount: 0, durationMs: 1 }),
          close: async () => undefined,
        }
      },
    }
  }

  function makeBroker(): RequestBroker {
    return new RequestBroker({
      resolve: async () => [{ address: '93.184.216.34', family: 4 }],
      transport: async () => ({ status: 200, headers: { 'content-type': 'application/json' }, body: '{"ok":true}' }),
    })
  }

  // ============================================================================
  // 5. RunOrchestrationStateStore single-call cleanup (unit + live Execution)
  // ============================================================================

  test('RunOrchestrationStateStore.disposeRun atomically cancels timers/controllers and evicts all per-run state without touching sibling runs', async (t) => {
    const store = new RunOrchestrationStateStore()
    let timerACanceled = false
    let timerBCanceled = false
    let unsubACalled = false
    const authCtrlA = new AbortController()
    const authCtrlB = new AbortController()
    const laneCtrlA = new AbortController()

    const timersView = store.mapView('plannerTimerCancel')
    const dirtyView = store.setView('plannerDirty')
    const authView = store.mapView('runAuthInFlight')
    const laneView = store.mapView('agenticLaneJob')
    const stallTurnsView = store.mapView('providerStallTurns')
    const prePhaseView = store.prefixedMapView<boolean, 'prePhase0SeededSteps'>('prePhase0SeededSteps', ':')
    const leadsSeededView = store.prefixedSetView('programGraphLeadsSeeded', '\0')

    timersView.set('run-a', () => { timerACanceled = true })
    timersView.set('run-b', () => { timerBCanceled = true })
    dirtyView.add('run-a')
    dirtyView.add('run-b')
    authView.set('run-a', authCtrlA)
    authView.set('run-b', authCtrlB)
    laneView.set('run-a', { controller: laneCtrlA, promise: Promise.resolve(), key: 'run-a:1:1', assignmentId: 'a1' })
    stallTurnsView.set('run-a', 7)
    stallTurnsView.set('run-b', 3)
    prePhaseView.set('run-a:1:1', true)
    prePhaseView.set('run-b:1:1', true)
    leadsSeededView.add('run-a\0hyp-1')
    leadsSeededView.add('run-b\0hyp-2')
    store.ensure('run-a').runLifecycleUnsub = () => { unsubACalled = true }
    store.ensure('run-a').stepIds = new Set(['step-a1'])
    store.ensure('run-a').detLeadConsumedIds = new Set(['fact-a1'])

    const evictedSteps: string[] = []
    const evictedFacts: string[] = []
    const disposed = store.disposeRun('run-a', {
      onStepIds: ids => evictedSteps.push(...ids),
      onDetLeadConsumedIds: ids => evictedFacts.push(...ids),
    })

    assert.equal(disposed, true)
    assert.equal(timerACanceled, true, 'planner timer for run-a must be canceled')
    assert.equal(timerBCanceled, false, 'sibling run-b timer must stay untouched')
    assert.equal(authCtrlA.signal.aborted, true, 'in-flight auth controller for run-a must abort')
    assert.equal(authCtrlB.signal.aborted, false, 'sibling run-b auth controller must stay active')
    assert.equal(laneCtrlA.signal.aborted, true, 'active floor lane controller for run-a must abort')
    assert.equal(unsubACalled, true, 'run-a lifecycle unsubscribe must fire')
    assert.deepEqual(evictedSteps, ['step-a1'])
    assert.deepEqual(evictedFacts, ['fact-a1'])

    assert.equal(store.has('run-a'), false, 'run-a record must be completely deleted in one call')
    assert.equal(store.has('run-b'), true, 'sibling run-b record must remain intact')
    assert.equal(dirtyView.has('run-a'), false)
    assert.equal(stallTurnsView.get('run-a'), undefined)
    assert.equal(prePhaseView.has('run-a:1:1'), false)
    assert.equal(leadsSeededView.has('run-a\0hyp-1'), false)
    assert.equal(dirtyView.has('run-b'), true)
    assert.equal(stallTurnsView.get('run-b'), 3)
    assert.equal(prePhaseView.get('run-b:1:1'), true)
    assert.equal(leadsSeededView.has('run-b\0hyp-2'), true)

    // Live Execution.disposeRun single-call cleanup verification.
    const { storage } = makeStore(t, 'kovo-o3o5-dispose-')
    const { runId } = await setupApprovedRun(storage, { seeds: [ORIGIN_A], tier: 2 })
    const exec = new Execution(storage, {
      broker: makeBroker(),
      backend: stubBackend(),
      deterministicSweep: false,
    })
    t.after(() => exec.stop())

    exec.runState.ensure(runId).providerStallTurns = 5
    exec.runState.ensure(runId).plannerDirty = true
    exec.frontierControllerFor(runId)
    assert.ok(exec.getRunOrchestrationState(runId), 'run orchestration state must exist while run is active')

    await exec.disposeRun(runId, { terminalState: 'canceled', reason: 'o3o5 test cleanup' })
    assert.equal(exec.getRunOrchestrationState(runId), undefined, 'Execution.disposeRun must evict RunOrchestrationState in one call')
    assert.equal(exec.runState.has(runId), false)
  })
})
