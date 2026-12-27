/**
 * Rung-1 (<5s, no network, no LLM, real `Store`): a reviewed Tier 2 / Tier 3 row is exported, counted and listed only
 * while the `verification_leads` row it was reviewed from still stands.
 *   - true positive: a standing row exports on every surface; a board lead has no backing row to lose;
 *   - clean twin: a lead a later close retracted, or a Tier 1 finding superseded, takes its reviewed row with it;
 *   - recall: an orphaned row never silences, nor swallows the verdict of, a later review of the same question.
 */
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
import { mintSourceEvidence } from './helpers/source-evidence-verdict.ts'
import { stubWorkerBackend } from './helpers/worker-backend-stub.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

const ORIGIN = 'http://127.0.0.1:4318'
const DIGEST = 'a'.repeat(64)
/** SYNTHETIC: the shape the Tier 2 gate mints. */
const JUDGED = {
  tier: 'judged',
  ciExitPolicy: 0,
  label: 'EXPLICIT_RESTRICTION_VIOLATED',
  steelmanDefense: 'none',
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
  const subjectOf = (path: string, sourceLeadRef: string) => {
    const { origin, method, pathTemplate, operationKey } = inputOf(path)
    return { sourceLeadRef, origin, method, pathTemplate, operationKey }
  }
  const tier2 = (l: StoredVerificationLead) =>
    storage.recordPolicyCorroboratedAssessment(runId, l, JUDGED)
  const tier3 = (l: StoredVerificationLead) => {
    const verdict = mintSourceEvidence(
      {
        intakeSource: 'kernel_reject_unreviewed',
        wireWitness: {
          leadId: l.id,
          kisSnapshotId: l.kisSnapshotId!,
          admitClass: 'premise_gap',
          rejectCode: 'missing_victim_canary',
        },
      },
      'The handler never checks the owner.',
    )
    return storage.recordSourceEvidencedFinding(
      runId,
      subjectOf(l.pathTemplate, l.id),
      { ...verdict, vulnClass: 'bola' },
      'test-model',
      () => false,
    )
  }
  const boardTier3 = (path: string, vulnClass: string, conflictsWith = () => false) =>
    storage.recordSourceEvidencedFinding(
      runId,
      subjectOf(path, `board-${path}`),
      {
        ...mintSourceEvidence({ intakeSource: 'board_lead', wireWitness: null }, 'No check.'),
        vulnClass,
      },
      'test-model',
      conflictsWith,
    )
  /** A later close that admits only `kept`: every other open lead is refuted and deleted. */
  const retractAllBut = (...kept: string[]) =>
    storage.reconcileRunLeads(runId, kept.map(inputOf)).retracted
  const supersede = (path: string, findingId: string) =>
    storage.supersedeVerificationLeadByOperation(
      runId,
      ORIGIN,
      `GET ${path}`,
      findingId,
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
    const { id, origin, method, pathTemplate, operationKey } = storage.upsertVerificationLead(
      inputOf(path),
    )
    const verdict = mintSourceEvidence(
      { intakeSource: 'board_lead', wireWitness: null },
      'The handler never checks the owner.',
    )
    const row = storage.recordSourceEvidencedFinding(
      runId,
      { sourceLeadRef: id, origin, method, pathTemplate, operationKey },
      { ...verdict, vulnClass: 'bola' },
      'test-model',
      () => false,
    )
    // Nothing mints this source any more; a store of an older build still holds it.
    storage.client
      .prepare("UPDATE source_evidenced_findings SET intake_source = 'explore_wire' WHERE id = ?")
      .run(row.id)
    const stored = storage.listSourceEvidencedFindingsForRun(runId).find(f => f.id === row.id)
    assert.ok(stored?.intakeSource === 'explore_wire')
    assert.deepEqual(stored.leadStanding, { kind: 'standing' })
  }
  assert.deepEqual(surfaces().tier3, ['/kept', '/proved', '/refuted'])

  storage.supersedeVerificationLeadByOperation(
    runId,
    ORIGIN,
    'GET /proved',
    'finding-1',
    () => true,
  )
  assert.equal(storage.reconcileRunLeads(runId, [inputOf('/kept')]).retracted, 1)
  assert.deepEqual(surfaces(), { tier2: [], tier3: ['/kept'], internal: 0 })
})

test('a new Tier 3 verdict replaces an orphaned row, never a standing or a dismissed one', async t => {
  const h = await harness(t)
  const kept = h.tier3(h.lead('/kept'))
  const orphan = h.tier3(h.lead('/refuted'))
  const related = h.tier3(h.lead('/related'))
  const dismissed = h.tier3(h.lead('/dismissed'))
  h.storage.dismissSourceEvidencedFinding(h.runId, dismissed.id, 'by design')
  h.retractAllBut('/kept')

  assert.equal(h.boardTier3('/kept', 'bola').id, kept.id, 'a standing row answers the question')
  const same = h.boardTier3('/refuted', 'bola')
  assert.notEqual(same.id, orphan.id)
  const other = h.boardTier3('/related', 'idor', () => true)
  assert.notEqual(other.id, related.id)
  const triaged = h.boardTier3('/dismissed', 'bola')
  assert.deepEqual([triaged.id, triaged.operatorNote], [dismissed.id, 'by design'])
  assert.deepEqual(
    h.storage
      .listSourceEvidencedFindingsForRun(h.runId)
      .map(f => f.id)
      .toSorted(),
    [kept.id, same.id, other.id, dismissed.id].toSorted(),
  )
  assert.deepEqual(h.surfaces().tier3, ['/kept', '/refuted', '/related'])
})

test('the live review: only a standing row settles its question; a retracted one is argued again', async t => {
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
  const cite = { path: 'src/docs.js', startLine: 1, endLine: 1, role: 'unguarded_path' }
  const review = startPostLoopReview(
    session,
    {
      timeline: UNRECORDED_REVIEW,
      leadSet: { kind: 'reconciled', leads: [] },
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
              violationCase: 'The handler reads any id.',
              steelmanDefense: 'A router could check first.',
              platformGlobalAuthority: 'none',
              executedBranchData: 'tenant_private_or_state_change',
              executedBranchPolicy: 'restricted_or_bypassed',
              restrictionBasis: 'same_entity_read_restricted',
              requirementBasis: 'executable_production_code',
              label: 'EXPLICIT_RESTRICTION_VIOLATED',
              citations: [cite, { ...cite, startLine: 2, endLine: 2, role: 'restriction' }],
            },
          }),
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
  const settled = storage.eventsAfter(runId, 0).find(e => e.kind === 'policy.tier2_judged.settled')
  assert.deepEqual((settled?.detail as { outcomes: unknown }).outcomes, {
    source_evidenced: 2,
    'source_excluded.already_proved': 1,
    'source_excluded.already_corroborated': 1,
    'source_excluded.already_source_reviewed': 2,
  })
  assert.deepEqual(h.surfaces(), {
    tier2: ['/t2-kept'],
    tier3: ['/t2-refuted', '/t3-kept', '/t3-refuted'],
    internal: 0,
  })
})
