/**
 * Rung-1 (<5s, no network, no LLM): a confirmed operation settles its own QUESTION only.
 *   a. a confirm of one contract leaves a lead of another contract open;
 *   b. a lead of the settled contract and actors is settled, also where the kernel class and the lead's oracle differ in name.
 * The last test drives the real run session: sink -> ledger -> store -> `startPostLoopReview`, over a run that left board
 * posts alone: nothing is argued, and no reviewer is bound.
 */
import { storedFindingIdOf } from '../src/server/core/ids/finding-id.ts'
import { canonicalLeadOperationKey } from '../src/server/core/url/lead-operation-key.ts'
import { UNRECORDED_REVIEW } from '../src/server/observability/post-loop-review.ts'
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
import { settlesReviewOf } from '../src/server/verify/policy-corroboration/verdict-facts-shared.ts'
import { ORIGIN } from './helpers/review-lead-premise-fixture.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'
import { stubWorkerBackend } from './helpers/worker-backend-stub.ts'
import { readRunEvidence } from '../src/server/orchestration/run-evidence.ts'
import { confirmationCovers } from '../src/server/verify/leads/confirmed-operation.ts'
import { placeRun } from './helpers/place-run.ts'
import { sourceDirOf } from './helpers/source-repo.ts'
import { sealedClaim } from './helpers/sealed-claim.ts'

/** What the run's ledger holds after confirming each class on the operation. */
const proved = (...classes: readonly string[]) => {
  const ledger = createConfirmedOperationLedger()
  for (const c of classes) ledger.observe(ORIGIN, 'GET', '/api/docs/7', undefined, c)
  return ledger.operations()
}

/** Whether what the ledger holds settles a lead of each class on the operation. */
const settles = (settled: ReturnType<typeof proved>, ...claimed: readonly string[]) =>
  claimed.map(oracle =>
    settled.some(c =>
      confirmationCovers(
        c,
        { origin: c.origin, operationKey: 'GET /api/docs/:id' },
        sealedClaim(oracle),
      ),
    ),
  )

test('a. a lead of another contract on a settled operation stays open', () => {
  const access = proved('cross_tenant_read')
  assert.deepEqual(settles(access, 'compute_expr', 'query_differential'), [false, false])
  assert.deepEqual(settles(proved('compute_expr'), 'bola'), [false])
})

test('b. a lead of the settled contract and actors is settled', () => {
  assert.deepEqual(settles(proved('cross_tenant_read'), 'bola', 'idor', 'unspecified'), [
    true,
    true,
    true,
  ])
  // A cross-tenant settlement leaves the same-tenant role question open, and the reverse.
  assert.deepEqual(settles(proved('cross_tenant_read'), 'intra_tenant_rbac'), [false])
  assert.deepEqual(settles(proved('bfla'), 'bola'), [false])
  // A second confirm on the operation never replaces the first one's class.
  assert.deepEqual(settles(proved('bola', 'ssti'), 'bola', 'compute_expr', 'xss_stored'), [
    true,
    true,
    false,
  ])
})

test('b. every oracle route is settled by the kernel class its own confirm reports', () => {
  for (const { canonical, kernelVulnClass } of describeOracles()) {
    assert.ok(settlesReviewOf(kernelVulnClass, canonical), `${kernelVulnClass} -> ${canonical}`)
    assert.ok(settlesReviewOf(canonical, kernelVulnClass), `${canonical} -> ${kernelVulnClass}`)
  }
  assert.deepEqual(settles(proved('sqli'), 'query_differential'), [true])
  assert.ok(!settlesReviewOf('bola', 'serial_twin_race'))
  assert.ok(!settlesReviewOf('sqli', 'compute_expr'))
})

test('a live run that left board posts alone skips the review, whatever it settled', async t => {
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
  placeRun(storage, runId, { status: 'running', phase: 'investigation' })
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
  const session = openRunSession(
    graph,
    storage.run(runId),
    createLlmTurnSource(),
    sourceDirOf(storage, runId),
  )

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
  // A row an older build superseded whatever its class: the finding proved access control there, never this lead's class.
  leadOn('/api/files/:id', 'compute_expr')
  storage.supersedeVerificationLeadByOperation(
    runId,
    ORIGIN,
    canonicalLeadOperationKey('GET', '/api/files/:id'),
    storedFindingIdOf({ id: ref.findingId }),
    () => true,
  )
  // An earlier close corroborated this access-control lead (SYNTHETIC verdict).
  const teams = leadOn('/api/teams/:id', 'bola')
  storage.setVerificationLeadDisposition(runId, teams.id, 'dismissed')
  const digest = 'a'.repeat(64)
  storage.recordPolicyCorroboratedAssessment(
    runId,
    teams,
    {
      tier: 'judged',
      ciExitPolicy: 0,
      label: 'EXPLICIT_RESTRICTION_VIOLATED',
      reasoning: 'none',
      citedSpans: [
        {
          ...{ spanId: 's1', path: 'src/docs.js', startLine: 1, endLine: 1 },
          ...{ commitSha: 'c'.repeat(40), fileSha256: digest, spanSha256: digest },
        },
      ],
      packetSha256: digest,
    } as unknown as JudgedAssessmentRecord,
    null,
  )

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
      ...{ boardSeq: 1, attachedFrom: null },
      ...{ route, origin: null, routePath: null, oracle, text: `claim ${oracle}` },
    })

  const review = startPostLoopReview(
    session,
    {
      timeline: UNRECORDED_REVIEW,
      leadSet: {
        kind: 'reconciled',
        leads: storage
          .listVerificationLeadsForRun(runId)
          .filter(l => l.operatorDisposition !== 'dismissed'),
      },
      evidence: readRunEvidence(session.graph, runId, session.confirmedOperations),
    },
    (s, plan, intake, wall) =>
      startTier2JudgedPass(s, plan, intake, wall, () => assert.fail('no reviewer is bound')),
    brandPhase2AbortSignal(graph.signal),
    Promise.resolve(),
  )
  assert.equal(review, null)
  assert.equal(storage.listBoardLeads(runId).length, 5)
  assert.deepEqual(
    session.confirmedOperations.operations().map(o => [o.operationKey, o.vulnClass]),
    [['GET /api/docs/:id', 'bola']],
  )
  assert.deepEqual(storage.listSourceEvidencedFindingsForRun(runId), [])
  const pass = storage.eventsAfter(runId, 0).filter(e => e.kind.startsWith('policy.tier2_judged.'))
  assert.deepEqual(
    pass.map(e => [e.kind, (e.detail as { reason: unknown }).reason]),
    [['policy.tier2_judged.skipped', 'no_open_leads']],
  )
})
