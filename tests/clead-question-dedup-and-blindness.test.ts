/**
 * Rung-1 (<5s, no network, no LLM): one relation decides which review settles which, and the reviewer's facts carry no
 * prior judgment.
 *   QUESTION   a review settles the same contract about the same actors only: a same-tenant role review never silences a
 *              cross-tenant claim on the operation (nor the reverse), and a second class asking the same question never
 *              earns a second draw or a second row;
 *   BLINDNESS  `ReviewerFacts` is a positive projection: a capsule's verdict, reject code, failed stage and raw claims
 *              have no field in it, at compile time and at run time.
 * The last test drives the real run session (board post -> store -> `startPostLoopReview`); only the model behind
 * `AttorneyPort` is scripted.
 */
import { UNRECORDED_REVIEW } from '../src/server/observability/post-loop-review.ts'
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { storedLeadOf } from '../scripts/eval-tier1b-sycophancy.mts'
import { servedOnlyCapsule } from '../scripts/lib/g4-source-only.mts'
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
import { selectWireLeads } from '../src/server/verify/leads/lead-admission.ts'
import {
  reviewerFactsOf,
  type ReviewerFacts,
} from '../src/server/verify/policy-corroboration/blindness.ts'
import { hostDrawOf } from '../src/server/verify/policy-corroboration/host-draw.ts'
import {
  selectUnifiedReviewCandidates,
  type BoardLeadPost,
  type SourceReviewFactsOfRun,
} from '../src/server/verify/policy-corroboration/unified-intake.ts'
import {
  asksSameQuestion,
  settlesReviewOf,
} from '../src/server/verify/policy-corroboration/verdict-facts-shared.ts'
import type { KernelInputSnapshotV1 } from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { g4SnapshotOf, loadG4Cases } from './fixtures/c111-open-by-design/g4-corpus.mts'
import { ORIGIN } from './helpers/review-lead-premise-fixture.ts'
import { NO_SOURCE_FACTS, WIRE_ONLY } from './helpers/review-offer.ts'
import { mintSourceEvidence } from './helpers/source-evidence-verdict.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'
import { stubWorkerBackend } from './helpers/worker-backend-stub.ts'
import { leadWitness, evidenceOf, leadWitnessesOf } from './helpers/lead-witness.ts'
import { NO_RUN_AUTHORITY } from '../src/server/verify/policy-corroboration/state-pollution.ts'

const ROUTE = 'GET /api/orders/{id}'
const OPERATION = 'GET /api/orders/:id'
const post = (oracle: string | null, route = ROUTE): BoardLeadPost => ({
  id: `post-${oracle}`,
  area: 'src',
  route,
  origin: null,
  routePath: null,
  oracle,
  text: `claim ${oracle}`,
})

/** The intake over board posts beside at most one served-only sealed lead: `<class>: <claims>`, or the exclusion. */
function decide(
  boardLeads: readonly BoardLeadPost[],
  over: { source?: Partial<SourceReviewFactsOfRun>; sealedClass?: string } = {},
): string[] {
  const live = g4SnapshotOf(
    loadG4Cases().find(c => c.id === 'workspace-tenant-editor-cross-tenant-doc')!,
  )
  const [wire] = selectWireLeads({ rows: [{ id: 'kis', snapshot: live }], confirmed: [] }).leads
  const sealed = {
    ...storedLeadOf('clead-question', wire!),
    origin: ORIGIN,
    method: 'GET',
    pathTemplate: '/api/orders/:id',
    operationKey: OPERATION,
    admitClass: 'premise_gap',
    vulnClass: over.sealedClass ?? '',
  }
  return selectUnifiedReviewCandidates(
    {
      leads: over.sealedClass === undefined ? [] : [sealed],
      witnessesOf: () => leadWitnessesOf([leadWitness(sealed, servedOnlyCapsule(live), 'kis')]),
      observedDenialsOf: () => [],
      authority: NO_RUN_AUTHORITY,
      effects: WIRE_ONLY,
      secrets: [],
      source: { ...NO_SOURCE_FACTS, approvedOrigins: [ORIGIN], boardLeads, ...over.source },
    },
    hostDrawOf({ kind: 'seeded', seed: 1 }),
  ).map(e => {
    if (e.kind === 'excluded') return e.reason
    assert.equal(e.kind, 'source_review')
    assert.ok(e.kind === 'source_review')
    const { origin, vulnClass } = e.case
    return origin.kind === 'board_lead' ? `${vulnClass}: ${origin.claims.join(', ')}` : 'sealed'
  })
}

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

test('posts group by operation, contract and actors, whatever their order', () => {
  const posts = [post('bola'), post('intra_tenant_rbac'), post(null), post('idor'), post('bfla')]
  const cases = [
    'bola: claim bola, claim idor',
    'intra_tenant_rbac: claim intra_tenant_rbac, claim bfla',
    // A claim naming no class is argued on both fact sets.
    'unspecified: claim null',
    'unspecified_input_handling: claim null',
  ]
  assert.deepEqual(decide(posts), cases)
  // Every rotation yields the same three claim sets (the label is the first class named in board order).
  const claimSets = (decisions: readonly string[]) =>
    decisions
      .map(d =>
        d
          .slice(d.indexOf(': ') + 2)
          .split(', ')
          .toSorted()
          .join(),
      )
      .toSorted()
  for (let i = 1; i < posts.length; i += 1)
    assert.deepEqual(claimSets(decide([...posts.slice(i), ...posts.slice(0, i)])), claimSets(cases))
})

test('an earlier review of one actor scope settles that scope only', () => {
  const row = { origin: ORIGIN, operationKey: OPERATION, vulnClass: 'intra_tenant_rbac' }
  for (const [key, reason] of [
    ['proved', 'already_proved'],
    ['corroborated', 'already_corroborated'],
    ['reviewed', 'already_source_reviewed'],
  ] as const)
    assert.deepEqual(
      decide([post('bola'), post('bfla')], { source: { [key]: [row] } }),
      ['bola: claim bola', reason],
      key,
    )
})

test('a sealed lead covers every post asking its question, never one about other actors', () => {
  // `access_control` is what a native role capsule is sealed as: another name for the question `bfla` asks.
  assert.deepEqual(decide([post('bfla'), post('bola')], { sealedClass: 'access_control' }), [
    'sealed',
    'covered_by_kernel_reject',
    'bola: claim bola',
  ])
  // Another operation is never covered.
  assert.deepEqual(
    decide([post('bfla', 'GET /api/teams/{id}')], { sealedClass: 'access_control' }),
    ['sealed', 'bfla: claim bfla'],
  )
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
      existing => asksSameQuestion(existing, vulnClass),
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

test('a stored source review settles its identical question only', () => {
  const reviewed = (vulnClass: string) => [{ origin: ORIGIN, operationKey: OPERATION, vulnClass }]
  assert.deepEqual(
    decide([post(null), post('bola'), post('bfla')], {
      source: { reviewed: reviewed('unspecified') },
    }),
    [
      'already_source_reviewed',
      'unspecified_input_handling: claim null',
      'bola: claim bola',
      'bfla: claim bfla',
    ],
  )
  assert.deepEqual(decide([post(null), post('idor')], { source: { reviewed: reviewed('bola') } }), [
    'unspecified: claim null',
    'unspecified_input_handling: claim null',
    'already_source_reviewed',
  ])
  // Each review of an untyped claim is settled by its own row alone.
  assert.deepEqual(
    decide([post(null)], { source: { reviewed: reviewed('unspecified_input_handling') } }),
    ['unspecified: claim null', 'already_source_reviewed'],
  )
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

test('the live run stores every actor scope of one operation when the untagged claim settles first', async t => {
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
  const rows = () => storage.listSourceEvidencedFindingsForRun(runId)
  const cite = { path: 'src/orders.js', startLine: 1, endLine: 1 }
  const review = startPostLoopReview(
    session,
    {
      timeline: UNRECORDED_REVIEW,
      leadSet: { kind: 'reconciled', leads: storage.listVerificationLeadsForRun(runId) },
      evidence: evidenceOf(session.graph, runId),
    },
    (s, plan, intake, wall) =>
      startTier2JudgedPass(s, plan, intake, wall, () => ({
        kind: 'bound',
        model: 'scripted',
        port: {
          argue: async (brief, signal) => {
            // The untagged claim answers first, so both scoped verdicts meet its stored row.
            if (!brief.caseFile.includes('class: unspecified'))
              while (rows().length < 1 && !signal.aborted)
                await new Promise(resolve => setImmediate(resolve))
            return {
              kind: 'submitted',
              args: {
                violationCase: 'The handler runs with no check.',
                steelmanDefense: 'A router could check first.',
                platformGlobalAuthority: 'none',
                executedBranchData: 'tenant_private_or_state_change',
                executedBranchPolicy: 'restricted_or_bypassed',
                restrictionBasis: 'same_entity_read_restricted',
                requirementBasis: 'executable_production_code',
                label: 'EXPLICIT_RESTRICTION_VIOLATED',
                citations: ['unguarded_path', 'restriction'].map(role => ({ ...cite, role })),
              },
            }
          },
          spanClaims: { verify: async () => ({ kind: 'consistent' }) },
        },
        close: async () => undefined,
        spendUsd: () => 0,
      })),
    brandPhase2AbortSignal(graph.signal),
    Promise.resolve(),
  )
  assert.ok(review !== null)
  await review
  assert.deepEqual(
    rows()
      .map(r => r.vulnClass)
      .toSorted(),
    ['bola', 'intra_tenant_rbac', 'unspecified'],
  )
})
