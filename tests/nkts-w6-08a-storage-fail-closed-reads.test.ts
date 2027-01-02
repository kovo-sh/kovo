/**
 * Rung-1 (<5s, no network, real `Store`): stored rows a reader cannot use are named, never silently dropped or trusted.
 *   - report: each confirmed finding left out of a saved report leaves a gap line (superseded ones and advisories do not);
 *   - report: saved access evidence that cannot be read is named as unreadable, not as evidence without a result;
 *   - leads: a corrupt lead row never rolls back a close's healthy leads, and a rewritten one is reported;
 *   - Tier 2: an assessment whose stored spans are empty or incomplete is never read as judged.
 */
import assert from 'node:assert/strict'
import { mkdirSync, rmSync } from 'node:fs'
import { test, type TestContext } from 'node:test'
import type { Finding } from '../src/domain.ts'
import type { JudgedAssessmentRecord } from '../src/server/storage/repos/policy-corroborated-assessments.ts'
import type { RunsFacadeHost } from '../src/server/storage/repos/runs-host.ts'
import {
  includedReportFindings,
  selectReportFindings,
  type RetainedAccessVerification,
} from '../src/server/storage/repos/runs-report.ts'
import { artifactShardFile } from '../src/server/storage/store-session-files.ts'
import type { VerificationLeadInput } from '../src/server/storage/repos/verification-leads.ts'
import type { Store } from '../src/server/store.ts'
import { makeStore, setupApprovedRun } from './v4-tier-helpers.ts'
import { placeWorker } from './helpers/place-worker.ts'

const ORIGIN = 'http://127.0.0.1:4319'
const OTHER = 'http://127.0.0.1:4320'
const DIGEST = 'a'.repeat(64)

async function setup(t: TestContext) {
  const { storage } = makeStore(t)
  const { runId } = await setupApprovedRun(storage, { seeds: [ORIGIN] })
  return { storage, runId }
}

interface Row {
  readonly id: string
  readonly checkId?: string
  readonly kind?: 'exploit' | 'multi_step_chain'
  readonly sourceOrigins?: readonly string[]
  readonly finding?: Partial<Finding>
}

function insertFinding(storage: Store, runId: string, row: Row): void {
  const run = storage.run(runId)
  const finding = {
    id: row.id,
    origin: ORIGIN,
    title: row.id,
    status: 'confirmed',
    severity: 'high',
    category: 'broken-access-control',
    cwe: 'CWE-639',
    reason: 'synthetic',
    remediation: 'synthetic',
    evidenceIds: ['ev-live'],
    scopeRevision: run.scopeRevision,
    ...row.finding,
  }
  // The report selection only reads rows; the confirmation-evidence write gate is pinned elsewhere.
  storage.client.exec('DROP TRIGGER IF EXISTS findings_confirmation_evidence_insert')
  storage.client
    .prepare(
      `INSERT INTO findings (id, run_id, asset_id, goal_revision, check_id, case_id, finding_kind, provenance,
         verification_class, source_origins, status, severity, cwe, origin, triage_status, finding)
       VALUES (?, ?, ?, ?, ?, ?, ?, 'agent_only', 'runtime_confirmed', ?, ?, 'high', 'CWE-639', ?, 'open', ?)`,
    )
    .run(
      row.id,
      runId,
      run.approved[0]!,
      run.goalRevision,
      row.checkId ?? 'chain',
      row.id,
      row.kind ?? 'exploit',
      JSON.stringify(row.sourceOrigins ?? [ORIGIN]),
      finding.status,
      finding.origin,
      JSON.stringify(finding),
    )
}

test('report selection: every exclusion is named, and only a dropped confirmed finding leaves a gap', async t => {
  const { storage, runId } = await setup(t)
  const run = storage.run(runId)
  const receipt = (caseId: string, observed: string): Partial<Finding> => ({
    evidenceIds: ['src', 'rcpt'],
    check: { id: 'access-policy', caseId, observed, expected: 'deny' } as unknown as NonNullable<
      Finding['check']
    >,
  })
  const access = (id: string, observed: string): Row => ({
    id,
    checkId: 'access-policy',
    finding: receipt(id, observed),
  })
  for (const row of [
    { id: 'kept' },
    { id: 'kept-chain', kind: 'multi_step_chain', finding: { evidenceIds: ['old'] } },
    access('kept-access', 'allow'),
    { id: 'superseded', finding: { supersededByFindingId: 'kept' } },
    { id: 'off-scope', finding: { origin: OTHER } },
    { id: 'bad-hop', sourceOrigins: [ORIGIN, OTHER] },
    { id: 'tainted', finding: { chainFactIds: ['fact-tainted'] } },
    { id: 'no-proof', finding: { evidenceIds: [] } },
    { id: 'stale', finding: { evidenceIds: ['old'] } },
    { id: 'stale-pending', finding: { evidenceIds: ['old'], status: 'pending' } },
    access('mismatch', 'something else'),
  ] satisfies Row[])
    insertFinding(storage, runId, row)

  const checks = ['kept-access', 'mismatch'].map(caseId => ({
    caseId,
    status: 'gap',
    observed: 'allow',
    expected: 'deny',
  }))
  const retained = {
    ...{ origin: ORIGIN, sourceId: 'src', receiptId: 'rcpt', evidenceId: 'derived', checks },
  } as unknown as RetainedAccessVerification
  const selections = selectReportFindings(
    { session: { db: storage.db } } as unknown as RunsFacadeHost,
    run,
    new Set([ORIGIN]),
    origin => origin === ORIGIN,
    new Set(['fact-tainted']),
    new Set(['ev-live']),
    new Map([[run.approved[0]!, retained]]),
  )
  assert.deepEqual(
    Object.fromEntries(
      selections.map(s =>
        s.kind === 'included' ? [s.finding.id, 'included'] : [s.findingId, s.reason],
      ),
    ),
    {
      kept: 'included',
      'kept-chain': 'included',
      'kept-access': 'included',
      superseded: 'inactive',
      'off-scope': 'scope_unapproved',
      'bad-hop': 'provenance_disallowed',
      tainted: 'tainted_chain_fact',
      'no-proof': 'no_evidence',
      stale: 'evidence_not_current',
      'stale-pending': 'evidence_not_current',
      mismatch: 'access_receipt_mismatch',
    },
  )
  const gaps: string[] = []
  const included = includedReportFindings(selections, gaps)
  assert.deepEqual(included.map(f => f.id).toSorted(), ['kept', 'kept-access', 'kept-chain'])
  assert.deepEqual(included.find(f => f.id === 'kept-access')?.evidenceIds, ['src', 'derived'])
  assert.deepEqual(gaps.map(g => g.split(' ')[2]).toSorted(), [
    'bad-hop',
    'mismatch',
    'no-proof',
    'off-scope',
    'stale',
    'tainted',
  ])
})

test('writeReport saves the gap line of an omitted confirmed finding, and none when all are carried', async t => {
  const { storage, runId } = await setup(t)
  const omissions = () => {
    storage.writeReport(storage.run(runId), true)
    const { body } = storage.runDetail(runId).reports[0]!
    return {
      findings: body.findings.map(f => f.id),
      gaps: body.gaps.filter(g => g.startsWith('Confirmed finding ')),
    }
  }
  insertFinding(storage, runId, { id: 'kept', kind: 'multi_step_chain' })
  assert.deepEqual(omissions(), { findings: ['kept'], gaps: [] })
  insertFinding(storage, runId, { id: 'dropped' })
  assert.deepEqual(omissions(), {
    findings: ['kept'],
    gaps: [
      'Confirmed finding dropped was omitted: its evidence is not current for this goal and scope revision.',
    ],
  })
})

const NOT_SUPPORTED = 'The saved verification does not support a separate access policy result.'
const UNREADABLE = 'The saved access policy evidence could not be read.'

/** Access evidence is only retained for a public HTTPS origin. */
const PUBLIC = 'https://app.example.test'

/** A verified access policy gap whose analysis also read `OTHER`, an origin that is not approved. */
async function accessReview(t: TestContext) {
  const { storage } = makeStore(t)
  const { runId } = await setupApprovedRun(storage, { environment: 'public', seeds: [PUBLIC] })
  const run = storage.run(runId)
  const asset = run.candidates.find(c => c.origin === PUBLIC)
  const analysis = storage.makeWorker(run, 'investigation', asset, 'Analysis', 'Analyze', {
    sourceOrigins: [OTHER],
  })
  const worker = storage.makeWorker(run, 'verification', asset, 'Verification', 'Verify', {
    input: analysis,
  })
  const snapshot = {
    ...{ origin: PUBLIC, recordedAt: '2026-01-01T00:00:00.000Z' },
    expected: [{ caseId: 'case-1', role: 'viewer', capability: 'export', decision: 'deny' }],
    observed: [{ caseId: 'case-1', decision: 'allow' }],
  }
  const source = storage.addArtifact(
    ...([run, analysis, 'access-policy', 'Access policy'] as const),
    JSON.stringify({ origin: PUBLIC, snapshot, intentReviews: [] }),
  )
  const check = { id: 'access-policy', caseId: 'case-1', status: 'gap' } as const
  const saveReceipt = (origin: string) =>
    storage.addArtifact(
      ...([run, worker, 'verification', 'Verification'] as const),
      JSON.stringify({
        ...{ origin, inputEvidence: [source.id], exitStatus: 0, checks: [check] },
        comparisons: [
          { id: 'access-policy:case-1', observed: 'allow', baseline: { allowed: ['deny'] } },
        ],
      }),
    )
  placeWorker(storage, analysis.id, { status: 'complete' })
  placeWorker(storage, worker.id, {
    status: 'complete',
    checks: [
      { ...check, title: 'Case 1', observed: 'allow', expected: 'deny', reason: 'synthetic' },
    ],
  })
  const report = () => {
    storage.writeReport(storage.run(runId), true)
    const { body } = storage.runDetail(runId).reports[0]!
    const saved = body.coverage[0]!.checks?.find(c => c.id === 'access-policy')
    return {
      status: saved?.status,
      reason: saved?.reason,
      unreadableGap: body.gaps.includes(`${PUBLIC} · ${UNREADABLE}`),
    }
  }
  const file = (id: string) => artifactShardFile(storage.directory, runId, id)
  return { source, saveReceipt, report, file }
}

test('writeReport keeps a readable access result and says when its receipt supports none', async t => {
  const kept = await accessReview(t)
  kept.saveReceipt(PUBLIC)
  const { status, reason, unreadableGap } = kept.report()
  assert.deepEqual([status, unreadableGap], ['gap', false])
  assert.ok(reason !== NOT_SUPPORTED && reason !== UNREADABLE)

  const foreign = await accessReview(t)
  foreign.saveReceipt(OTHER)
  assert.deepEqual(foreign.report(), {
    status: 'inconclusive',
    reason: NOT_SUPPORTED,
    unreadableGap: false,
  })
})

for (const record of ['receipt', 'source'] as const) {
  for (const fault of ['missing', 'unreadable'] as const) {
    test(`writeReport reports a ${fault} access ${record} file as unreadable`, async t => {
      const review = await accessReview(t)
      const receipt = review.saveReceipt(PUBLIC)
      const file = review.file(record === 'receipt' ? receipt.id : review.source.id)
      rmSync(file)
      // A directory in the file's place makes the read itself fail (EISDIR), also for root.
      if (fault === 'unreadable') mkdirSync(file)
      const warn = t.mock.method(console, 'warn', () => {})
      assert.deepEqual(review.report(), {
        status: 'inconclusive',
        reason: UNREADABLE,
        unreadableGap: true,
      })
      const logged = warn.mock.calls.filter(call => String(call.arguments[0]).includes('EISDIR'))
      assert.equal(logged.length, fault === 'unreadable' ? 1 : 0)
    })
  }
}

const leadInput = (runId: string, path: string): VerificationLeadInput => ({
  ...{ runId, origin: ORIGIN, method: 'GET', pathTemplate: path, operationKey: `GET ${path}` },
  ...{ vulnClass: 'bola', oracle: 'cross_tenant_read', exchangeIds: [`x-${path}`] },
})

test('reconcileRunLeads: corrupt stale rows are retracted, corrupt admitted rows rewritten and named', async t => {
  const { storage, runId } = await setup(t)
  const put = (path: string) => storage.upsertVerificationLead(leadInput(runId, path))
  const corrupt = (id: string, column: string, text: string) =>
    storage.client.prepare(`UPDATE verification_leads SET ${column} = ? WHERE id = ?`).run(text, id)
  const [healthy, badIds, badEvidence, stale] = ['/ok', '/ids', '/evidence', '/stale'].map(put)
  corrupt(badIds!.id, 'exchange_ids_json', '{}')
  corrupt(badEvidence!.id, 'evidence_json', '[]')
  corrupt(stale!.id, 'exchange_ids_json', '{not json')
  assert.throws(() => storage.listVerificationLeadsForRun(runId), {
    code: 'invariant.verification_lead_json',
  })

  const paths = ['/ok', '/ids', '/evidence', '/new']
  const admitted = paths.map(path => leadInput(runId, path))
  const out = storage.reconcileRunLeads(runId, admitted, () => false)
  assert.deepEqual(
    out.leads.map(l => [l.pathTemplate, l.exchangeIds, l.attemptCount]),
    paths.map(path => [path, [`x-${path}`], 1]),
  )
  assert.deepEqual(
    out.leads.slice(0, 3).map(l => l.id),
    [healthy!.id, badIds!.id, badEvidence!.id],
  )
  assert.equal(out.retracted, 1)
  assert.deepEqual(out.malformedExisting, [
    { leadId: badIds!.id, column: 'exchange_ids_json' },
    { leadId: badEvidence!.id, column: 'evidence_json' },
  ])
  // Clean twin: the repaired store replays with nothing to report.
  const replay = storage.reconcileRunLeads(runId, admitted, () => false)
  assert.deepEqual([replay.retracted, replay.malformedExisting], [0, []])
  assert.deepEqual(replay.leads, out.leads)
})

test('a stored judged assessment reads only with complete, non-empty cited spans', async t => {
  const { storage, runId } = await setup(t)
  const span = {
    ...{ spanId: 's1', path: 'src/docs.js', startLine: 1, endLine: 2 },
    ...{ commitSha: 'c'.repeat(40), fileSha256: DIGEST, spanSha256: DIGEST },
  }
  const judged = {
    ...{ tier: 'judged', ciExitPolicy: 0, label: 'EXPLICIT_RESTRICTION_VIOLATED' },
    ...{ reasoning: 'none', citedSpans: [span], packetSha256: DIGEST },
  } as unknown as JudgedAssessmentRecord
  const lead = storage.upsertVerificationLead(leadInput(runId, '/docs'))
  const row = storage.recordPolicyCorroboratedAssessment(runId, lead, judged, null)
  assert.deepEqual(row.citedSpans, [span])

  const { spanSha256: _dropped, ...incomplete } = span
  for (const [stored, code] of [
    ['[]', 'invariant.policy_corroborated_spans'],
    ['{}', 'invariant.policy_corroborated_spans'],
    [JSON.stringify([span, incomplete]), 'invariant.policy_corroborated_spans'],
    ['[', 'invariant.policy_corroborated_json'],
  ] as const) {
    storage.client
      .prepare('UPDATE policy_corroborated_assessments SET cited_spans_json = ? WHERE id = ?')
      .run(stored, row.id)
    assert.throws(() => storage.listPolicyCorroboratedAssessmentsForRun(runId), { code }, stored)
  }
})
