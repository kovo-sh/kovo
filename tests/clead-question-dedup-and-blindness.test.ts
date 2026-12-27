/**
 * Rung-1 (<5s, no network, no LLM): one relation decides which review settles which, and the reviewer's facts carry no
 * prior judgment.
 *   QUESTION   a review settles the same contract about the same actors only: a same-tenant role review never silences a
 *              cross-tenant claim on the operation (nor the reverse), and a second class asking the same question never
 *              earns a second row;
 *   BLINDNESS  `ReviewerFacts` is a positive projection: a capsule's verdict, reject code, failed stage and raw claims
 *              have no field in it, at compile time and at run time.
 * The last test drives the real run session (board post -> store -> `startPostLoopReview`): posts alone open no review.
 */
import { UNRECORDED_REVIEW } from '../src/server/observability/post-loop-review.ts'
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { composeRun } from '../src/server/app/compose/compose-run.ts'
import { PersonaAuthManager } from '../src/server/boundary/auth/persona-auth.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import { brandPhase2AbortSignal } from '../src/server/core/lifecycle/phase-signals.ts'
import { bindSwarmLeadPersistence } from '../src/server/engine/live-adapters.ts'
import { startPostLoopReview } from '../src/server/orchestration/run-session-close.ts'
import { startTier2JudgedPass } from '../src/server/orchestration/run-session-judged.ts'
import { createLlmTurnSource } from '../src/server/orchestration/run-session-turn-sources.ts'
import { openRunSession } from '../src/server/orchestration/run-session.ts'
import { projectReposDir } from '../src/server/remediation/github-repo-sync-api.ts'
import { disposeRunScope } from '../src/server/run-disposers.ts'
import { Store } from '../src/server/store.ts'
import {
  reviewerFactsOf,
  type ReviewerFacts,
} from '../src/server/verify/policy-corroboration/blindness.ts'
import {
  reviewTermsOf,
  settledQuestionOf,
  settlesReviewOf,
} from '../src/server/verify/policy-corroboration/verdict-facts-shared.ts'
import type { KernelInputSnapshotV1 } from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { g4SnapshotOf, loadG4Cases } from './fixtures/c111-open-by-design/g4-corpus.mts'
import { ORIGIN } from './helpers/review-lead-premise-fixture.ts'
import { mintSourceEvidence } from './helpers/source-evidence-verdict.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'
import { stubWorkerBackend } from './helpers/worker-backend-stub.ts'
import { evidenceOf } from './helpers/lead-witness.ts'

const ROUTE = 'GET /api/orders/{id}'
const OPERATION = 'GET /api/orders/:id'

test('settlesReviewOf reads the actors within one contract, and the kernel class across two', () => {
  assert.equal(settlesReviewOf('bola', 'intra_tenant_rbac'), false)
  assert.equal(settlesReviewOf('bfla', 'cross_tenant_read'), false)
  assert.equal(settlesReviewOf('access_control', 'bola'), false)
  // TP twins: the same actors, an unscoped claim, and a non-authz route under its kernel class.
  assert.equal(settlesReviewOf('bola', 'cross_tenant_write'), true)
  assert.equal(settlesReviewOf('access_control', 'intra_tenant_rbac'), true)
  assert.equal(settlesReviewOf('bola', 'unspecified'), true)
  assert.equal(settlesReviewOf('sqli', 'query_differential'), true)
  assert.equal(settlesReviewOf('sqli', 'compute_expr'), false)
})

async function openStore(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-clead-question-'))
  const storage = new Store(dir)
  t.after(() => {
    storage.close()
    rmSync(dir, { recursive: true, force: true })
  })
  const { runId } = await setupApprovedRun(storage, { seeds: [ORIGIN] })
  return { storage, runId }
}

/** One contract about the same actors: the predicate the rows of one operation are kept apart by. */
const sameQuestion = (a: string, b: string): boolean => {
  const [left, right] = [a, b].map(c => reviewTermsOf(settledQuestionOf(c)))
  return left!.contract === right!.contract && left!.actor === right!.actor
}

const recorderOf =
  ({ storage, runId }: Awaited<ReturnType<typeof openStore>>) =>
  (vulnClass: string, operationKey = OPERATION) =>
    storage.recordSourceEvidencedFinding(
      runId,
      {
        sourceLeadRef: `post-${vulnClass}`,
        origin: ORIGIN,
        method: 'GET',
        pathTemplate: '/api/orders/:id',
        operationKey,
      },
      {
        ...mintSourceEvidence({ intakeSource: 'board_lead', wireWitness: null }, vulnClass),
        vulnClass,
      },
      'scripted',
      existing => sameQuestion(existing, vulnClass),
    )

test('the store keeps one row per question of an operation, and one per actor scope', async t => {
  const { storage, runId } = await openStore(t)
  const record = recorderOf({ storage, runId })
  const role = record('intra_tenant_rbac')
  assert.deepEqual(record('access_control'), role, 'the first reviewed row is returned unchanged')
  const tenant = record('bola')
  assert.notEqual(tenant.id, role.id, 'a cross-tenant defect keeps its own row')
  assert.equal(record('bola').id, tenant.id, 'a replayed close is idempotent')
  assert.notEqual(record('query_differential').id, role.id)
  assert.notEqual(record('access_control', 'GET /api/teams/:id').id, role.id)
  assert.equal(storage.listSourceEvidencedFindingsForRun(runId).length, 4)
})

test('an unscoped verdict and both scoped ones each keep their row, whatever the completion order', async t => {
  const [unscoped, tenant, role] = ['unspecified', 'bola', 'intra_tenant_rbac'] as const
  for (const order of [
    [unscoped, tenant, role],
    [unscoped, role, tenant],
    [tenant, unscoped, role],
    [role, unscoped, tenant],
    [tenant, role, unscoped],
    [role, tenant, unscoped],
  ]) {
    const opened = await openStore(t)
    const record = recorderOf(opened)
    const ids = order.map(vulnClass => record(vulnClass).id)
    assert.equal(new Set(ids).size, 3, order.join())
    // Dedup guard: the same questions under other names, or replayed, add no row.
    assert.equal(record('cross_tenant_read').id, ids[order.indexOf(tenant)], order.join())
    assert.equal(record('access_control').id, ids[order.indexOf(role)], order.join())
    assert.equal(record(unscoped).id, ids[order.indexOf(unscoped)], order.join())
    const { storage, runId } = opened
    assert.equal(storage.listSourceEvidencedFindingsForRun(runId).length, 3, order.join())
  }
})

const SENTINEL = 'SENTINEL-prior-judgment'

test('blindness: the projected facts carry nothing the kernel concluded', () => {
  for (const c of loadG4Cases()) {
    const snapshot = g4SnapshotOf(c)
    const judged = {
      ...snapshot,
      outcome: SENTINEL,
      reasonCode: SENTINEL,
      failedStage: SENTINEL,
      verdict: { confirmed: false, reasonCode: SENTINEL, rejectedBy: SENTINEL, reason: SENTINEL },
      // A field a later capsule version might add.
      laterField: SENTINEL,
    } as unknown as KernelInputSnapshotV1
    const facts = reviewerFactsOf(judged)
    assert.deepEqual(facts, reviewerFactsOf(snapshot), c.id)
    assert.ok(!JSON.stringify(facts).includes(SENTINEL), c.id)
    assert.ok(
      facts.facts.some(f => f.exchangeId === facts.slots.probe),
      c.id,
    )
  }
})

test('blindness: reviewer facts carrying a prior judgment do not typecheck', () => {
  const snapshot = g4SnapshotOf(loadG4Cases()[0]!)
  const facts = reviewerFactsOf(snapshot)
  // Each line below is a compile-time assertion: `tsc` fails on an unused directive.
  // @ts-expect-error the capsule itself is never the renderer's input
  const capsule: ReviewerFacts = snapshot
  // @ts-expect-error nor its raw claims
  const claims: ReviewerFacts = { ...facts, claims: snapshot.claims }
  // @ts-expect-error nor the kernel verdict
  const verdict: ReviewerFacts = { ...facts, verdict: snapshot.verdict }
  // @ts-expect-error nor its reason code
  const reason: ReviewerFacts = { ...facts, reasonCode: 'x' }
  // @ts-expect-error nor the stage it failed at
  const stage: ReviewerFacts = { ...facts, failedStage: 'x' }
  assert.equal([capsule, claims, verdict, reason, stage].length, 5)
  for (const field of ['claims', 'verdict', 'reasonCode', 'failedStage', 'outcome'])
    assert.ok(!(field in facts), field)
})

test('the live run argues no board post, whichever actors it names, and stores no Tier 3 row', async t => {
  const { storage, runId } = await openStore(t)
  const broker = new RequestBroker({ transport: async () => assert.fail('no network') })
  t.after(async () => {
    await broker.closeTransport()
    disposeRunScope(runId)
  })
  const repo = join(projectReposDir(storage.directory, storage.run(runId).projectId), 'acme', 'app')
  mkdirSync(join(repo, 'src'), { recursive: true })
  writeFileSync(join(repo, 'src/orders.js'), 'export const read = (req, db) => db.get(req.id)\n')
  const identity = ['-c', 'user.email=qa@kovo.test', '-c', 'user.name=qa']
  for (const args of [
    ['init', '-q'],
    ['add', '.'],
    ['commit', '-qm', 'fixture'],
  ])
    execFileSync('git', ['-C', repo, ...identity, ...args], { stdio: 'ignore' })
  storage.updateRun(runId, { status: 'running', phase: 'investigation' })
  const graph = composeRun(
    {
      storage,
      broker,
      backend: stubWorkerBackend(),
      personaAuth: new PersonaAuthManager(),
      canaryBroker: new CanaryBroker({ storage }),
      profiles: [],
      signal: new AbortController().signal,
      maxDurationMs: 60_000,
      permitted: () => true,
    },
    storage.run(runId),
  )
  const session = openRunSession(graph, storage.run(runId), createLlmTurnSource())
  const board = bindSwarmLeadPersistence(storage, storage.run(runId), session.secrets)
  for (const oracle of ['bola', 'intra_tenant_rbac', null])
    board({
      ...{ source: 'board_lead', workerId: 'w1', area: 'src', targetArea: null, mode: 'child' },
      ...{ boardSeq: 1, attachedFrom: null },
      ...{ route: ROUTE, origin: null, routePath: null, oracle, text: `claim ${oracle}` },
    })
  const review = startPostLoopReview(
    session,
    {
      timeline: UNRECORDED_REVIEW,
      leadSet: { kind: 'reconciled', leads: storage.listVerificationLeadsForRun(runId) },
      evidence: evidenceOf(session.graph, runId),
    },
    (s, plan, intake, wall) =>
      startTier2JudgedPass(s, plan, intake, wall, () => assert.fail('no reviewer is bound')),
    brandPhase2AbortSignal(graph.signal),
    Promise.resolve(),
  )
  assert.equal(review, null)
  assert.equal(storage.listBoardLeads(runId).length, 3)
  assert.deepEqual(storage.listSourceEvidencedFindingsForRun(runId), [])
})
