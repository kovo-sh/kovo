/**
 * dj-tier-taxonomy-v1 S3 (Rung 1, `<2s`, `$0`, zero internal mocks): the operator leads RPC and the browser lead model
 * project every tier apart from Tier 1. A real `Store` holds a runtime-confirmed finding (Tier 1), a corroborated
 * stored lead (Tier 1.5 Judged), a sealed kernel-rejected lead (Tier 2), an unproved explore lead and a needs_review
 * finding (Tier 3). `leadsRpc.listVerificationLeads` -> `projectRunLeads` / `groupLeadsByTier` -> `buildVerdict`:
 *   - the judged lead is returned once, as a redacted Tier 1.5 assessment, never again among `leads`;
 *   - Tier 2 sorts before Tier 3 and keeps its KIS snapshot + missing fact; every tier stays out of `confirmed`.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { buildVerdict } from '../src/components/run/model.ts'
import type { Detail } from '../src/components/run/model.ts'
import type { DeclarativeReplaySpec } from '../src/replay-spec.ts'
import type { VerificationLead } from '../src/lead.ts'
import { groupLeadsByTier, projectRunLeads } from '../src/report-summary.ts'
import { createActionContext } from '../src/server/app/action-context.ts'
import { leadsRpc } from '../src/server/app/rpc/leads.ts'
import { resolveTier2JudgedBudget } from '../src/server/run-safety-budgets.ts'
import type { VerificationLeadInput } from '../src/server/storage/repos/verification-leads.ts'
import { Store } from '../src/server/store.ts'
import {
  selectUnprovedExploreLeads,
  selectWireLeads,
} from '../src/server/verify/leads/lead-admission.ts'
import {
  settleTier2Assessment,
  type JudgedAssessment,
} from '../src/server/verify/policy-corroboration/verdict.ts'
import { g4SnapshotOf, loadG4Cases } from './fixtures/c111-open-by-design/g4-corpus.mts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

const SECRET = 'q7Z-tier-s3-persona-token-9xK'
const ORIGIN = 'http://127.0.0.1:9'

function kernelLeads(): readonly VerificationLead[] {
  const ids = ['notes-get-note-cross-tenant', 'claims-adjuster-region-lookup']
  const cases = loadG4Cases().filter(c => ids.includes(c.id))
  const { leads } = selectWireLeads({
    rows: cases.map(c => ({ id: c.id, snapshot: g4SnapshotOf(c) })),
    confirmed: [],
    maxLeads: resolveTier2JudgedBudget({}).maxCalls,
  })
  assert.equal(leads.length, 2, 'both sealed attempts admit as kernel-reject leads')
  return leads
}

function exploreLead(): VerificationLead {
  let seq = 0
  const ex = (persona: string, status: number, path: string) => ({
    id: `bx-${++seq}`,
    origin: ORIGIN,
    finalOrigin: ORIGIN,
    method: 'GET',
    pathAndQuery: path,
    personaHandle: persona,
    status,
  })
  const { leads } = selectUnprovedExploreLeads({
    rows: [
      ex('admin_a', 200, '/api/admin/users'),
      ex('member_a', 403, '/api/admin/users'),
      ex('member_a', 200, '/api/orgs/7/billing'),
      ex('member_b', 403, '/api/orgs/7/billing'),
    ],
    attempted: [],
    confirmed: [],
    maxLeads: 16,
  })
  assert.equal(leads.length, 1)
  return leads[0]!
}

/** The run-close lead -> `verification_leads` mapping (`run-session-leads.ts#leadRowInput`). */
function rowOf(runId: string, lead: VerificationLead): VerificationLeadInput {
  const space = lead.operationKey.indexOf(' ')
  return {
    runId,
    origin: lead.origin,
    operationKey: lead.operationKey,
    vulnClass: lead.family,
    oracle: lead.oracle,
    method: lead.operationKey.slice(0, space),
    pathTemplate: lead.operationKey.slice(space + 1),
    rejectCode: lead.reasonCode,
    admitClass: lead.admitClass,
    witnessKind: lead.witnesses.map(w => w.kind).join(','),
    exchangeIds: [
      ...new Set([lead.probeExchangeId, ...lead.witnesses.flatMap(w => w.exchangeIds)]),
    ],
    kisSnapshotId: lead.kisSnapshotId,
    missingFact: lead.missingFact,
  }
}

function judgedVerdict(operation: string): JudgedAssessment {
  const verdict = settleTier2Assessment({
    operation,
    packetSha256: 'a'.repeat(64),
    wireGate: { ok: true },
    outcome: {
      kind: 'replied',
      reply: {
        violationCase: 'The member reads another tenant record.',
        steelmanDefense: `The route might be public; bearer ${SECRET} is unrelated.`,
        executedBranchPolicy: 'restricted_or_bypassed',
        restrictionBasis: 'same_entity_read_restricted',
        label: 'EXPLICIT_RESTRICTION_VIOLATED',
        citations: [{ path: 'src/notes.ts', startLine: 3, endLine: 9 }],
      },
      checks: [
        {
          kind: 'verified',
          span: {
            spanId: 'span-1',
            path: 'src/notes.ts',
            startLine: 3,
            endLine: 9,
            commitSha: 'c'.repeat(40),
            fileSha256: 'f'.repeat(64),
            spanSha256: 'e'.repeat(64),
            text: 'if (note.tenantId !== user.tenantId) throw forbidden()',
          },
        },
      ],
    },
  })
  assert.equal(verdict.tier, 'judged')
  return verdict as JudgedAssessment
}

function confirmedSpec(): DeclarativeReplaySpec {
  return {
    version: 1,
    kind: 'http_chain',
    origin: ORIGIN,
    title: 'Confirmed cross-account read',
    category: 'broken-access-control',
    cwe: 'CWE-639',
    severity: 'high',
    severityRationale: 'Authorization boundary bypass',
    impact: 'Cross-account record exposure',
    remediation: 'Enforce ownership checks',
    recheckInstructions: 'Replay control vs variant',
    assertionsJq: '.status == 200',
    spaCatchallControl: false,
    steps: [
      {
        id: 'probe-1',
        role: 'probe',
        description: 'Read foreign record',
        request: {
          origin: ORIGIN,
          method: 'GET',
          pathAndQuery: '/api/records/1',
          followRedirects: false,
        },
      },
    ],
  } as unknown as DeclarativeReplaySpec
}

async function harness(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-tier-s3-'))
  const storage = new Store(dir)
  t.after(() => {
    storage.close()
    rmSync(dir, { recursive: true, force: true })
  })
  const { run } = await setupApprovedRun(storage, {
    environment: 'local-lab',
    seeds: [ORIGIN],
    personas: [{ handle: 'member_a', roleLabel: 'Member', authKind: 'bearer', secret: SECRET }],
  })
  return { storage, run }
}

test('leads RPC + run model: Tier 1.5 once and redacted, Tier 2 before Tier 3, Tier 1 confirmed isolated', async t => {
  const { storage, run } = await harness(t)
  const runId = run.id
  const asset = run.candidates[0]!
  const worker = storage.makeWorker(run, 'investigation', asset, 'Tier worker', 'Verify controls')

  // Tier 1: a runtime-confirmed finding.
  const confirmedId = randomUUID()
  const spec = storage.createReplaySpec(run, worker, confirmedId, confirmedSpec(), [ORIGIN], {
    verifiedInline: true,
    lastVerificationDiff: {
      verdict: 'confirmed',
      verificationTier: 'runtime_confirmed',
      controlPassed: true,
      assertionSummary: { observed: 'confirmed', expected: 'confirmed' },
      stepStatuses: [{ id: 'probe-1', role: 'probe', status: 200, bodyLen: 48 }],
      retriesRemaining: 0,
    },
  })
  const evidence = storage.addArtifact(
    run,
    worker,
    'replay',
    'Confirmed replay',
    '{"verdict":"confirmed"}',
  )
  storage.upsertChainFinding(
    run,
    asset.id,
    {
      id: confirmedId,
      origin: ORIGIN,
      title: 'Confirmed cross-account read',
      status: 'confirmed',
      severity: 'high',
      category: 'broken-access-control',
      cwe: 'CWE-639',
      reason: 'Foreign record returned',
      remediation: 'Enforce ownership checks',
      evidenceIds: [evidence.id],
      scopeRevision: run.scopeRevision,
      verificationTier: 'runtime_confirmed',
      fingerprintHash: `fp-conf-${confirmedId}`,
    },
    spec.id,
    [ORIGIN],
  )
  // Tier 3: a finding-backed needs_review lead.
  const reviewId = randomUUID()
  const reviewSpec = storage.createReplaySpec(run, worker, reviewId, confirmedSpec(), [ORIGIN])
  storage.upsertChainFinding(
    run,
    asset.id,
    {
      id: reviewId,
      origin: ORIGIN,
      title: 'Needs-review billing read',
      status: 'needs_review',
      severity: 'medium',
      category: 'broken-access-control',
      cwe: 'CWE-285',
      reason: 'Replay did not confirm',
      remediation: 'Check role',
      evidenceIds: [],
      exchangeIds: ['ex-review'],
      scopeRevision: run.scopeRevision,
      fingerprintHash: `fp-review-${reviewId}`,
    },
    reviewSpec.id,
    [ORIGIN],
  )

  const [tier2Lead, judgedLead] = kernelLeads()
  const stored = {
    tier2: storage.upsertVerificationLead(rowOf(runId, tier2Lead!)),
    judged: storage.upsertVerificationLead(rowOf(runId, judgedLead!)),
    explore: storage.upsertVerificationLead(rowOf(runId, exploreLead())),
  }
  storage.recordPolicyCorroboratedAssessment(
    runId,
    stored.judged,
    judgedVerdict(judgedLead!.operationKey),
  )

  const ctx = createActionContext({ store: () => storage })
  const res = leadsRpc.listVerificationLeads(ctx, { runId })

  // Tier 1.5: placed once, advisory, redacted under the export policy.
  assert.equal(res.judgedAssessments.length, 1)
  const [j] = res.judgedAssessments
  assert.deepEqual(
    [j!.tier, j!.ciExitPolicy, j!.runtimeConfirmed, j!.countsTowardConfirmed, j!.leadId],
    ['tier_1_5_judged', 0, false, false, stored.judged.id],
  )
  assert.equal(
    JSON.stringify(res).includes(SECRET),
    false,
    'the persona secret never ships on the RPC',
  )
  assert.match(j!.steelmanDefense, /\[persona:member_a:secret\]/)
  assert.equal(
    res.leads.some(l => l.leadId === stored.judged.id),
    false,
    'no Tier 2 double-display',
  )
  assert.deepEqual(res.tierCounts, {
    tier15Judged: 1,
    tier2RuntimeEvidenced: 1,
    tier3Unverified: 1,
  })
  assert.deepEqual(
    res.leads.map(l => [l.leadId, l.tier]),
    [
      [stored.tier2.id, 'tier_2_runtime_evidenced'],
      [stored.explore.id, 'tier_3_unverified'],
    ],
    'Tier 2 sorts before Tier 3',
  )
  const withSuperseded = leadsRpc.listVerificationLeads(ctx, { runId, includeSuperseded: true })
  assert.equal(withSuperseded.leads.length, 3, 'includeSuperseded lists every stored row')

  // Browser model: the RPC records and the run detail both project through `projectRunLeads`.
  const projected = projectRunLeads({
    leads: res.leads.map(l => ({ ...l, id: `lead:${l.leadId}` })),
    findings: [],
  })
  const byTier = groupLeadsByTier(projected)
  assert.deepEqual(
    byTier.tier2RuntimeEvidenced.map(l => [l.id, l.kisSnapshotId, l.missingFact, l.admitClass]),
    [
      [
        `lead:${stored.tier2.id}`,
        tier2Lead!.kisSnapshotId,
        tier2Lead!.missingFact,
        tier2Lead!.admitClass,
      ],
    ],
  )
  assert.deepEqual(
    byTier.tier3Unverified.map(l => l.id),
    [`lead:${stored.explore.id}`],
  )
  // A record that declares Tier 3 never upgrades, even when its fields would classify as Tier 2.
  const forged = projectRunLeads({
    leads: [{ ...res.leads[0], id: 'lead:forged', tier: 'tier_3_unverified' }],
    findings: [],
  })
  assert.equal(forged[0]!.tier, 'tier_3_unverified')

  const detail = storage.runDetail(runId) as Detail
  const verdict = buildVerdict(detail, detail.findings, false)
  assert.equal(verdict.confirmed, 1, 'only the runtime-confirmed finding is confirmed')
  assert.equal(verdict.confirmedBySeverity.high, 1)
  assert.equal(
    Object.values(verdict.confirmedBySeverity).reduce((a, b) => a + b, 0),
    1,
    'no lead tier enters confirmedBySeverity',
  )
  const leadIds = verdict.leads.map(l => l.findingId ?? l.id)
  assert.equal(leadIds.includes(confirmedId), false, 'Tier 1 never projects as a lead')
  assert.ok(leadIds.includes(reviewId), 'the needs_review finding is a lead')
  // The run detail carries the sealed tier; the Leads tab drops the judged id against the RPC's assessments.
  assert.deepEqual(
    verdict.leadsByTier.tier2RuntimeEvidenced.map(l => [l.id, l.kisSnapshotId]).sort(),
    [
      [`lead:${stored.tier2.id}`, tier2Lead!.kisSnapshotId],
      [`lead:${stored.judged.id}`, judgedLead!.kisSnapshotId],
    ].sort(),
  )
  assert.ok(verdict.leadsByTier.tier3Unverified.some(l => l.findingId === reviewId))
  assert.ok(verdict.leadsByTier.tier3Unverified.some(l => l.id === `lead:${stored.explore.id}`))
  for (const l of verdict.leads) assert.equal('severity' in l, false, `${l.id}: no severity`)
})
