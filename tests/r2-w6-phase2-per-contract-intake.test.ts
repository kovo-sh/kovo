/**
 * Rung-1 (<5s, no network, no LLM): a settled operation excludes the post-loop review of its own QUESTION only.
 *   a. a confirm (Tier 1) or a corroboration (Tier 2) of one contract leaves a lead of another contract open;
 *   b. a lead of the settled contract and actors stays excluded, also where the kernel class and the lead's oracle differ in name;
 *   c. a settled row that names no class excludes the whole operation.
 * The last test drives the real run session: sink -> ledger -> store -> `startPostLoopReview`; only the model behind
 * `AttorneyPort` is scripted.
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { composeRun } from '../src/server/app/compose/compose-run.ts'
import { PersonaAuthManager } from '../src/server/boundary/auth/persona-auth.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import { brandPhase2AbortSignal } from '../src/server/core/lifecycle/phase-signals.ts'
import { bindSwarmLeadPersistence } from '../src/server/engine/live-adapters.ts'
import { bindHostReceiptPersistence } from '../src/server/engine/coding-swarm/seam-host-receipt.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { startPostLoopReview } from '../src/server/orchestration/run-session-close.ts'
import { startTier2JudgedPass } from '../src/server/orchestration/run-session-judged.ts'
import { createLlmTurnSource } from '../src/server/orchestration/run-session-turn-sources.ts'
import { openRunSession } from '../src/server/orchestration/run-session.ts'
import { projectReposDir } from '../src/server/remediation/github-repo-sync-api.ts'
import { disposeRunScope } from '../src/server/run-disposers.ts'
import type { JudgedAssessmentRecord } from '../src/server/storage/repos/policy-corroborated-assessments.ts'
import { Store } from '../src/server/store.ts'
import { describeOracles } from '../src/server/verify/coding-prove/prove-oracle-routing.ts'
import { createConfirmedOperationLedger } from '../src/server/verify/leads/lead-admission.ts'
import { hostDrawOf } from '../src/server/verify/policy-corroboration/host-draw.ts'
import {
  selectUnifiedReviewCandidates,
  type BoardLeadPost,
  type SourceReviewFactsOfRun,
} from '../src/server/verify/policy-corroboration/unified-intake.ts'
import { settlesReviewOf } from '../src/server/verify/policy-corroboration/verdict-facts-shared.ts'
import { ORIGIN } from './helpers/review-lead-premise-fixture.ts'
import { NO_SOURCE_FACTS, WIRE_ONLY } from './helpers/review-offer.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'
import { stubWorkerBackend } from './helpers/worker-backend-stub.ts'
import { NO_RUN_AUTHORITY } from '../src/server/verify/policy-corroboration/state-pollution.ts'
import { readRunEvidence } from '../src/server/orchestration/run-evidence.ts'

const post = (oracle: string | null): BoardLeadPost => ({
  id: `post-${oracle}`,
  area: 'src',
  route: 'GET /api/docs/{id}',
  routePath: null,
  oracle,
  text: 'claim',
})

/** The decision on one board lead per oracle: `review`, or why it is excluded. */
const decide = (oracles: readonly (string | null)[], source: Partial<SourceReviewFactsOfRun>) =>
  selectUnifiedReviewCandidates(
    {
      leads: [],
      witnessesOf: () => ({ readable: [], complete: false }),
      observedDenialsOf: () => [],
      authority: NO_RUN_AUTHORITY,
      effects: WIRE_ONLY,
      secrets: [],
      personaLabelOf: () => null,
      source: {
        ...NO_SOURCE_FACTS,
        approvedOrigins: [ORIGIN],
        boardLeads: oracles.map(post),
        ...source,
      },
    },
    hostDrawOf({ kind: 'seeded', seed: 1 }),
  ).map(e => (e.kind === 'excluded' ? e.reason : 'review'))

/** What the run's ledger holds after confirming each class on the operation. */
const proved = (...classes: readonly (string | null)[]) => {
  const ledger = createConfirmedOperationLedger()
  for (const c of classes) ledger.observe(ORIGIN, 'GET', '/api/docs/7', undefined, c)
  return ledger.operations()
}

test('a. a lead of another contract on a settled operation is still reviewed', () => {
  const settled = proved('cross_tenant_read')
  const open = ['compute_expr', 'query_differential']
  assert.deepEqual(decide(open, { proved: settled }), ['review', 'review'])
  assert.deepEqual(decide(open, { corroborated: settled }), ['review', 'review'])
  assert.deepEqual(decide(['bola'], { proved: proved('compute_expr') }), ['review'])
})

test('b. a lead of the settled contract and actors stays excluded', () => {
  for (const oracle of ['bola', 'idor', null]) {
    const settled = proved('cross_tenant_read')
    assert.deepEqual(decide([oracle], { proved: settled }), ['already_proved'])
    assert.deepEqual(decide([oracle], { corroborated: settled }), ['already_corroborated'])
  }
  // A cross-tenant settlement leaves the same-tenant role question open, and the reverse.
  for (const [settled, claimed] of [
    ['cross_tenant_read', 'intra_tenant_rbac'],
    ['bfla', 'bola'],
  ] as const) {
    assert.deepEqual(decide([claimed], { proved: proved(settled) }), ['review'])
    assert.deepEqual(decide([claimed], { corroborated: proved(settled) }), ['review'])
  }
  // A second confirm on the operation never replaces the first one's class.
  assert.deepEqual(
    decide(['bola', 'compute_expr', 'xss_stored'], { proved: proved('bola', 'ssti') }),
    ['already_proved', 'already_proved', 'review'],
  )
})

test('b. every oracle route is settled by the kernel class its own confirm reports', () => {
  for (const { canonical, kernelVulnClass } of describeOracles()) {
    assert.ok(settlesReviewOf(kernelVulnClass, canonical), `${kernelVulnClass} -> ${canonical}`)
    assert.ok(settlesReviewOf(canonical, kernelVulnClass), `${canonical} -> ${kernelVulnClass}`)
  }
  assert.deepEqual(decide(['query_differential'], { proved: proved('sqli') }), ['already_proved'])
  assert.ok(!settlesReviewOf('bola', 'protocol_state'))
  assert.ok(!settlesReviewOf('sqli', 'compute_expr'))
})

test('c. a settled row that names no class excludes the whole operation', () => {
  const oracles = ['bola', 'compute_expr', 'xss_stored']
  const settled = proved(null)
  assert.deepEqual(
    decide(oracles, { proved: settled }),
    oracles.map(() => 'already_proved'),
  )
  assert.deepEqual(
    decide(oracles, { corroborated: settled }),
    oracles.map(() => 'already_corroborated'),
  )
  // A classed confirm beside it opens nothing.
  assert.deepEqual(decide(['xss_stored'], { proved: proved('bola', null) }), ['already_proved'])
})

test('the live run threads the class from the sink and the store into the review', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-per-contract-'))
  const storage = new Store(dir)
  const { runId } = await setupApprovedRun(storage, { seeds: [ORIGIN] })
  const broker = new RequestBroker({ transport: async () => assert.fail('no network') })
  t.after(async () => {
    await broker.closeTransport()
    disposeRunScope(runId)
    storage.close()
    rmSync(dir, { recursive: true, force: true })
  })
  const repo = join(projectReposDir(storage.directory, storage.run(runId).projectId), 'acme', 'app')
  mkdirSync(join(repo, 'src'), { recursive: true })
  writeFileSync(join(repo, 'src/docs.js'), 'export const read = (req, db) => db.get(req.id)\n')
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

  // Tier 1 proved access control on `/api/docs/7`, through the run's own sink.
  const factLog = new HostFactLog({ runId })
  factLog.recordExchange({
    exchangeId: 'ex_probe',
    origin: ORIGIN,
    method: 'GET',
    pathAndQuery: '/api/docs/7',
    status: 200,
    timestampMs: 1_700_000_000_000,
    actor: 'alice',
    actorPrivilege: 'member',
    actorTenant: 'tenant-a',
  })
  const ref = bindHostReceiptPersistence({ sink: session.findingSink, factLog, secrets: [] })({
    oracle: 'cross_tenant_read',
    vulnClass: 'bola',
    confirmed: true,
    reasonCode: 'kernel_confirmed',
    exchangeIds: ['ex_probe'],
    oobEventIds: [],
    target: { kind: 'probe_exchange', exchangeId: 'ex_probe' },
    settlement: 'two_round',
  })
  assert.ok(ref)

  const leadOn = (pathTemplate: string, vulnClass: string) =>
    storage.upsertVerificationLead({
      runId,
      origin: ORIGIN,
      method: 'GET',
      pathTemplate,
      operationKey: `GET ${pathTemplate}`,
      vulnClass,
      oracle: vulnClass,
    })
  // An earlier session's confirm superseded this lead: the lead's class is not the proved one.
  leadOn('/api/files/:id', 'compute_expr')
  storage.supersedeVerificationLeadByOperation(runId, ORIGIN, 'GET /api/files/:id', ref.findingId)
  // An earlier close corroborated this access-control lead (SYNTHETIC verdict).
  const teams = leadOn('/api/teams/:id', 'bola')
  storage.setVerificationLeadDisposition(runId, teams.id, 'dismissed')
  const digest = 'a'.repeat(64)
  storage.recordPolicyCorroboratedAssessment(runId, teams, {
    tier: 'judged',
    ciExitPolicy: 0,
    label: 'EXPLICIT_RESTRICTION_VIOLATED',
    steelmanDefense: 'none',
    citedSpans: [
      {
        ...{ spanId: 's1', path: 'src/docs.js', startLine: 1, endLine: 1 },
        ...{ commitSha: 'c'.repeat(40), fileSha256: digest, spanSha256: digest },
      },
    ],
    packetSha256: digest,
  } as unknown as JudgedAssessmentRecord)

  const board = bindSwarmLeadPersistence(storage, storage.run(runId), session.secrets)
  for (const [route, oracle] of [
    ['GET /api/docs/{id}', 'bola'],
    ['GET /api/docs/{id}', 'compute_expr'],
    ['GET /api/files/{id}', 'xss_stored'],
    ['GET /api/teams/{id}', 'bola'],
    ['GET /api/teams/{id}', 'compute_expr'],
  ] as const)
    board({
      ...{ source: 'board_lead', workerId: 'w1', area: 'src', targetArea: null, mode: 'child' },
      ...{ route, routePath: null, oracle, text: `claim ${oracle}` },
    })

  const cite = { path: 'src/docs.js', startLine: 1, endLine: 1, role: 'unguarded_path' }
  const review = startPostLoopReview(
    session,
    {
      leads: storage
        .listVerificationLeadsForRun(runId)
        .filter(l => l.operatorDisposition !== 'dismissed'),
      evidence: readRunEvidence(session.graph, runId, session.confirmedOperations),
    },
    (s, plan, intake, wall) =>
      startTier2JudgedPass(s, plan, intake, wall, () => ({
        kind: 'bound',
        model: 'scripted',
        port: {
          argue: async () => ({
            kind: 'submitted',
            args: {
              violationCase: 'The handler evaluates the input.',
              steelmanDefense: 'A router could check first.',
              platformGlobalAuthority: 'not_applicable',
              executedBranchData: 'not_applicable',
              executedBranchPolicy: 'not_applicable',
              restrictionBasis: 'not_applicable',
              requirementBasis: 'executable_production_code',
              label: 'EXPLICIT_RESTRICTION_VIOLATED',
              citations: [cite],
            },
          }),
          spanClaims: { verify: async () => ({ kind: 'consistent' }) },
        },
        close: async () => undefined,
        spendUsd: () => 0,
      })),
    brandPhase2AbortSignal(graph.signal),
  )
  assert.ok(review !== null)
  await review
  assert.deepEqual(
    storage
      .listSourceEvidencedFindingsForRun(runId)
      .map(r => `${r.operationKey} ${r.vulnClass}`)
      .toSorted(),
    ['GET /api/docs/:id compute_expr', 'GET /api/teams/:id compute_expr'],
  )
  const settled = storage.eventsAfter(runId, 0).find(e => e.kind === 'policy.tier2_judged.settled')
  assert.deepEqual((settled?.detail as { outcomes: unknown }).outcomes, {
    source_evidenced: 2,
    'source_excluded.already_proved': 2,
    'source_excluded.already_corroborated': 1,
  })
})
