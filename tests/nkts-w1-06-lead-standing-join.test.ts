/**
 * Rung-1 (<5s, no network, no LLM, real `Store`): a reviewed Tier 2 / Tier 3 row is exported, counted and listed only
 * while the `verification_leads` row it was reviewed from still stands.
 *   - true positive: a standing row exports on every surface; a board lead has no backing row to lose;
 *   - clean twin: a lead a later close retracted, or a Tier 1 finding superseded, takes its reviewed row with it.
 */
import { storedFindingIdOf } from '../src/server/core/ids/finding-id.ts'
import { canonicalLeadOperationKey } from '../src/server/core/url/lead-operation-key.ts'
import { UNRECORDED_REVIEW } from '../src/server/observability/post-loop-review.ts'
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { createActionContext } from '../src/server/app/action-context.ts'
import { composeRun } from '../src/server/app/compose/compose-run.ts'
import {
  buildReviewedLeadsDocument,
  loadRunReviewedLeads,
} from '../src/server/app/export/leads-export.ts'
import { countReviewedLeads, leadsRpc } from '../src/server/app/rpc/leads.ts'
import { PersonaAuthManager } from '../src/server/boundary/auth/persona-auth.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import { brandPhase2AbortSignal } from '../src/server/core/lifecycle/phase-signals.ts'
import { bindSwarmLeadPersistence } from '../src/server/engine/live-adapters.ts'
import { readRunEvidence } from '../src/server/orchestration/run-evidence.ts'
import { startPostLoopReview } from '../src/server/orchestration/run-session-close.ts'
import { startTier2JudgedPass } from '../src/server/orchestration/run-session-judged.ts'
import { createLlmTurnSource } from '../src/server/orchestration/run-session-turn-sources.ts'
import { openRunSession } from '../src/server/orchestration/run-session.ts'
import { projectReposDir } from '../src/server/remediation/github-repo-sync-api.ts'
import { disposeRunScope } from '../src/server/run-disposers.ts'
import type { JudgedAssessmentRecord } from '../src/server/storage/repos/policy-corroborated-assessments.ts'
import type {
  StoredVerificationLead,
  VerificationLeadInput,
} from '../src/server/storage/repos/verification-leads.ts'
import { Store } from '../src/server/store.ts'
import { insertSourceEvidencedRow } from './helpers/source-evidenced-row.ts'
import { stubWorkerBackend } from './helpers/worker-backend-stub.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'
import { placeRun } from './helpers/place-run.ts'
import { sourceDirOf } from './helpers/source-repo.ts'

const ORIGIN = 'http://127.0.0.1:4318'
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

async function harness(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-lead-standing-'))
  const storage = new Store(dir)
  t.after(() => {
    storage.close()
    rmSync(dir, { recursive: true, force: true })
  })
  const { runId } = await setupApprovedRun(storage, { seeds: [ORIGIN] })
  const inputOf = (path: string): VerificationLeadInput => ({
    runId,
    origin: ORIGIN,
    method: 'GET',
    pathTemplate: path,
    operationKey: `GET ${path}`,
    vulnClass: 'bola',
    oracle: 'cross_tenant_read',
    rejectCode: 'missing_victim_canary',
    admitClass: 'premise_gap',
    kisSnapshotId: `kis-${path}`,
  })
  const lead = (path: string) => storage.upsertVerificationLead(inputOf(path))
  const tier2 = (l: StoredVerificationLead) =>
    storage.recordPolicyCorroboratedAssessment(runId, l, JUDGED, null)
  const tier3 = (l: StoredVerificationLead) =>
    insertSourceEvidencedRow(storage, runId, {
      ...{ sourceLeadRef: l.id, origin: ORIGIN, method: 'GET', pathTemplate: l.pathTemplate },
      ...{ vulnClass: 'bola', vulnerabilityCase: 'The handler never checks the owner.' },
      wireWitness: {
        kisSnapshotId: l.kisSnapshotId!,
        admitClass: 'premise_gap',
        rejectCode: 'missing_victim_canary',
      },
    })
  const boardTier3 = (path: string, vulnClass: string) =>
    insertSourceEvidencedRow(storage, runId, {
      ...{ sourceLeadRef: `board-${path}`, origin: ORIGIN, method: 'GET', pathTemplate: path },
      ...{ vulnClass, vulnerabilityCase: 'No check.' },
    })
  /** A later close that admits only `kept`: every other open lead is refuted and deleted. */
  const retractAllBut = (...kept: string[]) =>
    storage.reconcileRunLeads(runId, kept.map(inputOf), () => false).retracted
  const supersede = (path: string, findingId: string) =>
    storage.supersedeVerificationLeadByOperation(
      runId,
      ORIGIN,
      canonicalLeadOperationKey('GET', path),
      storedFindingIdOf({ id: findingId }),
      () => true,
    )
  /** The operations each user-facing surface shows, asserted equal across `leads.json`, the RPC and the counts. */
  const surfaces = () => {
    const doc = buildReviewedLeadsDocument(
      runId,
      loadRunReviewedLeads(storage, runId, () => true),
    )
    const rpc = leadsRpc.listVerificationLeads(createActionContext({ store: () => storage }), {
      runId,
    })
    const pathsOf = (rows: readonly { pathTemplate: string }[]) =>
      rows.map(r => r.pathTemplate).toSorted()
    const shown = {
      tier2: pathsOf(doc.judgedAssessments),
      tier3: pathsOf(doc.sourceEvidencedFindings),
      internal: doc.tierCounts.internalInvestigationLeads,
    }
    assert.deepEqual(pathsOf(rpc.judgedAssessments), shown.tier2)
    assert.deepEqual(pathsOf(rpc.sourceEvidencedFindings), shown.tier3)
    assert.deepEqual(rpc.tierCounts, doc.tierCounts)
    assert.deepEqual(countReviewedLeads(storage, runId), {
      judged: shown.tier2.length,
      sourceEvidenced: shown.tier3.length,
    })
    return shown
  }
  return { storage, runId, lead, tier2, tier3, boardTier3, retractAllBut, supersede, surfaces }
}

test('Tier 2: only an assessment whose lead stands is exported, counted and listed', async t => {
  const h = await harness(t)
  for (const path of ['/kept', '/refuted', '/proved']) {
    const row = h.tier2(h.lead(path))
    assert.deepEqual(row.standing, { kind: 'standing', vulnClass: 'bola' })
  }
  assert.deepEqual(h.surfaces(), {
    tier2: ['/kept', '/proved', '/refuted'],
    tier3: [],
    internal: 0,
  })

  assert.equal(h.supersede('/proved', 'finding-1'), 1)
  assert.equal(h.retractAllBut('/kept'), 1)
  const standings = h.storage
    .listPolicyCorroboratedAssessmentsForRun(h.runId)
    .map(a => [a.pathTemplate, a.standing])
  assert.deepEqual(Object.fromEntries(standings), {
    '/kept': { kind: 'standing', vulnClass: 'bola' },
    '/refuted': { kind: 'lead_retracted' },
    '/proved': { kind: 'superseded', vulnClass: 'bola', findingId: 'finding-1' },
  })
  assert.deepEqual(h.surfaces(), { tier2: ['/kept'], tier3: [], internal: 0 })
})

test('Tier 3: a kernel-reject row falls with its lead; a board-lead row never does', async t => {
  const h = await harness(t)
  for (const path of ['/kept', '/refuted', '/proved']) {
    const row = h.tier3(h.lead(path))
    assert.ok(row.intakeSource === 'kernel_reject_unreviewed')
    assert.deepEqual(row.leadStanding, { kind: 'standing' })
  }
  assert.equal('leadStanding' in h.boardTier3('/board', 'bola'), false)
  const before = ['/board', '/kept', '/proved', '/refuted']
  assert.deepEqual(h.surfaces(), { tier2: [], tier3: before, internal: 0 })

  assert.equal(h.supersede('/proved', 'finding-1'), 1)
  assert.equal(h.retractAllBut('/kept'), 1)
  const standings = h.storage
    .listSourceEvidencedFindingsForRun(h.runId)
    .map(f => [f.pathTemplate, f.intakeSource === 'board_lead' ? f.intakeSource : f.leadStanding])
  assert.deepEqual(Object.fromEntries(standings), {
    '/kept': { kind: 'standing' },
    '/refuted': { kind: 'lead_retracted' },
    '/proved': { kind: 'superseded', findingId: 'finding-1' },
    '/board': 'board_lead',
  })
  assert.deepEqual(h.surfaces(), { tier2: [], tier3: ['/board', '/kept'], internal: 0 })
})

test('Tier 3: a row an older build reviewed from an unproved explore lead still falls with that lead', async t => {
  const { storage, runId, surfaces } = await harness(t)
  const inputOf = (path: string): VerificationLeadInput => ({
    ...{ runId, origin: ORIGIN, method: 'GET', pathTemplate: path, operationKey: `GET ${path}` },
    ...{ vulnClass: 'bola', oracle: 'explore_unproved', admitClass: 'explore_unproved' },
    exchangeIds: ['x-probe', 'x-refused'],
  })
  for (const path of ['/kept', '/refuted', '/proved']) {
    const { id } = storage.upsertVerificationLead(inputOf(path))
    // Nothing mints this source any more; a store of an older build still holds it.
    const stored = insertSourceEvidencedRow(storage, runId, {
      ...{ sourceLeadRef: id, origin: ORIGIN, method: 'GET', pathTemplate: path },
      ...{ vulnClass: 'bola', vulnerabilityCase: 'The handler never checks the owner.' },
      intakeSource: 'explore_wire',
    })
    assert.ok(stored.intakeSource === 'explore_wire')
    assert.deepEqual(stored.leadStanding, { kind: 'standing' })
  }
  assert.deepEqual(surfaces().tier3, ['/kept', '/proved', '/refuted'])

  storage.supersedeVerificationLeadByOperation(
    runId,
    ORIGIN,
    canonicalLeadOperationKey('GET', '/proved'),
    storedFindingIdOf({ id: 'finding-1' }),
    () => true,
  )
  assert.equal(storage.reconcileRunLeads(runId, [inputOf('/kept')], () => false).retracted, 1)
  assert.deepEqual(surfaces(), { tier2: [], tier3: ['/kept'], internal: 0 })
})

test('the live close: board posts change no stored row, standing or retracted, and open no review', async t => {
  const h = await harness(t)
  const { storage, runId } = h
  const repo = join(projectReposDir(storage.directory, storage.run(runId).projectId), 'acme', 'app')
  mkdirSync(join(repo, 'src'), { recursive: true })
  writeFileSync(
    join(repo, 'src/docs.js'),
    'export const read = (req, db) => db.get(req.id)\n' +
      'export const list = (req, db) => db.owned(req.user.id)\n',
  )
  const identity = ['-c', 'user.email=qa@kovo.test', '-c', 'user.name=qa']
  for (const args of [
    ['init', '-q'],
    ['add', '.'],
    ['commit', '-qm', 'fixture'],
  ])
    execFileSync('git', ['-C', repo, ...identity, ...args], { stdio: 'ignore' })

  h.tier2(h.lead('/t2-kept'))
  h.tier2(h.lead('/t2-refuted'))
  h.tier2(h.lead('/t2-proved'))
  h.tier3(h.lead('/t3-kept'))
  h.tier3(h.lead('/t3-refuted'))
  const dismissed = h.tier3(h.lead('/t3-dismissed'))
  storage.dismissSourceEvidencedFinding(runId, dismissed.id, null)
  h.supersede('/t2-proved', 'finding-1')
  assert.equal(h.retractAllBut('/t2-kept', '/t3-kept'), 3)

  const broker = new RequestBroker({ transport: async () => assert.fail('no network') })
  t.after(async () => {
    await broker.closeTransport()
    disposeRunScope(runId)
  })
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
  const board = bindSwarmLeadPersistence(storage, storage.run(runId), session.secrets)
  for (const name of [
    't2-kept',
    't2-refuted',
    't2-proved',
    't3-kept',
    't3-refuted',
    't3-dismissed',
  ])
    board({
      ...{ source: 'board_lead', workerId: 'w1', area: 'src', targetArea: null, mode: 'child' },
      ...{ boardSeq: 1, attachedFrom: null, origin: null, routePath: null, oracle: 'bola' },
      ...{ route: `GET /${name}`, text: `claim ${name}` },
    })
  const before = h.surfaces()
  const review = startPostLoopReview(
    session,
    {
      timeline: UNRECORDED_REVIEW,
      leadSet: { kind: 'reconciled', leads: [] },
      evidence: readRunEvidence(session.graph, runId, session.confirmedOperations),
    },
    (s, plan, intake, wall) =>
      startTier2JudgedPass(s, plan, intake, wall, () => assert.fail('no reviewer is bound')),
    brandPhase2AbortSignal(graph.signal),
    Promise.resolve(),
  )
  assert.equal(review, null)
  const skip = storage.eventsAfter(runId, 0).find(e => e.kind === 'policy.tier2_judged.skipped')
  assert.deepEqual(skip?.detail, { reason: 'no_open_leads' })
  assert.deepEqual(h.surfaces(), before)
  assert.deepEqual(before, { tier2: ['/t2-kept'], tier3: ['/t3-kept'], internal: 0 })
})
