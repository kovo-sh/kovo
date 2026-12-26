/**
 * Tier 3 redesign S4 (Rung 1, `<2s`, `$0`, zero internal mocks): the operator leads RPC and the browser run model keep
 * the reviewed tiers apart from Tier 1 and from the internal investigation leads. A real `Store` holds a
 * runtime-confirmed finding (Tier 1), a corroborated lead (Tier 2 Live Verified), two settled `SourceEvidencedVerdict` rows
 * (Tier 3: one from a `board_lead`, one promoting a stored kernel-rejected lead) and unreviewed leads / drafts:
 *   - by default the RPC returns only the redacted reviewed tiers plus an internal count, never `internalLeads`;
 *   - `includeInternal: true` adds the unreviewed rows; a promoted lead never reappears among them;
 *   - dismissal is run-scoped, persists its note and leaves every machine count alone;
 *   - the run model counts open reviewed rows only, and no lead of any tier enters `confirmed`.
 */
import { repoPath } from './helpers/branded-seams.ts'
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { CITATION_ROLES } from '../src/server/verify/policy-corroboration/verdict-facts-shared.ts'
import { bothRoles, LIVE_EFFECT } from './helpers/review-offer.ts'
import { buildVerdict } from '../src/components/run/model.ts'
import type { Detail } from '../src/components/run/model.ts'
import type { DeclarativeReplaySpec } from '../src/replay-spec.ts'
import type { VerificationLead } from '../src/lead.ts'
import { groupLeadsByCustody, projectRunLeads, reviewedLeadCounts } from '../src/report-summary.ts'
import { createActionContext } from '../src/server/app/action-context.ts'
import { countReviewedLeads, leadsRpc } from '../src/server/app/rpc/leads.ts'
import type { VerificationLeadInput } from '../src/server/storage/repos/verification-leads.ts'
import { Store } from '../src/server/store.ts'
import { selectUnprovedExploreLeads } from '../src/server/verify/leads/explore-lead-admission.ts'
import { selectWireLeads } from '../src/server/verify/leads/lead-admission.ts'
import {
  settleTier2Assessment,
  type JudgedAssessment,
} from '../src/server/verify/policy-corroboration/verdict.ts'
import {
  settleSourceEvidencedVerdict,
  type SettledSourceEvidence,
  type SourceEvidenceIntakeRef,
} from '../src/server/verify/policy-corroboration/tier3-verdict-mint.ts'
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
    premise: { scope: 'access_control', operation: { kind: 'decoded', effect: 'read' } },
    intakeCommitSha: 'c'.repeat(40),
    thinWire: LIVE_EFFECT,
    outcome: {
      kind: 'replied',
      reply: {
        violationCase: 'The member reads another tenant record.',
        steelmanDefense: `The route might be public; bearer ${SECRET} is unrelated.`,
        platformGlobalAuthority: 'none' as const,
        executedBranchData: 'tenant_private_or_state_change' as const,
        executedBranchPolicy: 'restricted_or_bypassed',
        restrictionBasis: 'same_entity_read_restricted',
        requirementBasis: 'executable_production_code',
        label: 'EXPLICIT_RESTRICTION_VIOLATED',
        citations: bothRoles({ path: 'src/notes.ts', startLine: 3, endLine: 9 }),
      },
      checks: CITATION_ROLES.map(() => ({
        kind: 'verified' as const,
        span: {
          spanId: 'span-1',
          path: repoPath('src/notes.ts'),
          startLine: 3,
          endLine: 9,
          commitSha: 'c'.repeat(40),
          fileSha256: 'f'.repeat(64),
          spanSha256: 'e'.repeat(64),
          text: 'if (note.tenantId !== user.tenantId) throw forbidden()',
        },
      })),
      spanClaim: { kind: 'consistent' },
    },
  })
  assert.equal(verdict.tier, 'judged')
  return verdict as JudgedAssessment
}

function sourceEvidence(intake: SourceEvidenceIntakeRef): SettledSourceEvidence {
  const citation = { path: 'src/routes/webhooks.ts', startLine: 42, endLine: 68 }
  const commitSha = 'c'.repeat(40)
  const settled = settleSourceEvidencedVerdict({
    intake,
    vulnClass: 'authz',
    premise: { scope: 'access_control', operation: { kind: 'decoded', effect: 'write' } },
    unproved: 'No HTTP exchange was recorded for this claim.',
    intakeCommitSha: commitSha,
    packetSha256: 'b'.repeat(64),
    outcome: {
      kind: 'replied',
      reply: {
        violationCase: `The handler trusts req.body.accountId; bearer ${SECRET} is never checked.`,
        steelmanDefense: 'A gateway could verify the signature upstream.',
        platformGlobalAuthority: 'none',
        executedBranchData: 'tenant_private_or_state_change',
        executedBranchPolicy: 'restricted_or_bypassed',
        restrictionBasis: 'same_entity_read_restricted',
        requirementBasis: 'executable_production_code',
        label: 'EXPLICIT_RESTRICTION_VIOLATED',
        // One span shows both: a check on this path that is misapplied.
        citations: [{ ...citation, role: 'restriction' }],
      },
      checks: [
        {
          kind: 'verified',
          span: {
            ...citation,
            path: repoPath(citation.path),
            spanId: 'span-t3',
            commitSha,
            fileSha256: 'f'.repeat(64),
            spanSha256: 'e'.repeat(64),
            text: 'accounts.update(req.body.accountId)',
          },
        },
      ],
      spanClaim: { kind: 'consistent' },
    },
  })
  if (settled.kind !== 'source_evidenced') assert.fail(`abstained: ${settled.reason}`)
  return settled.verdict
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

test('leads RPC + run model: reviewed tiers by default, internal leads opt-in, Tier 1 isolated', async t => {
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
  // Internal: a finding-backed needs_review draft.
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

  const [sealedLead, judgedLead] = kernelLeads()
  const stored = {
    sealed: storage.upsertVerificationLead(rowOf(runId, sealedLead!)),
    judged: storage.upsertVerificationLead(rowOf(runId, judgedLead!)),
    explore: storage.upsertVerificationLead(rowOf(runId, exploreLead())),
  }
  storage.recordPolicyCorroboratedAssessment(
    runId,
    stored.judged,
    judgedVerdict(judgedLead!.operationKey),
  )

  const boardT3 = storage.recordSourceEvidencedFinding(
    runId,
    {
      sourceLeadRef: 'board-1',
      origin: ORIGIN,
      method: 'POST',
      pathTemplate: '/api/webhooks/billing',
      operationKey: 'POST /api/webhooks/billing',
    },
    sourceEvidence({ intakeSource: 'board_lead', wireWitness: null }),
    'test-model',
    () => false,
  )

  const ctx = createActionContext({ store: () => storage })
  const res = leadsRpc.listVerificationLeads(ctx, { runId })

  // Tier 2 Live Verified: placed once, advisory, redacted under the export policy.
  assert.equal(res.judgedAssessments.length, 1)
  const [j] = res.judgedAssessments
  assert.deepEqual(
    [j!.tier, j!.ciExitPolicy, j!.runtimeConfirmed, j!.countsTowardConfirmed, j!.leadId],
    ['tier_2_live_verified', 0, false, false, stored.judged.id],
  )
  assert.match(j!.steelmanDefense, /\[persona:member_a:secret\]/)
  // Tier 3 Source-Evidenced: argued case + pinned spans, explicitly not wire-proven, redacted the same way.
  assert.equal(res.sourceEvidencedFindings.length, 1)
  const [t3] = res.sourceEvidencedFindings
  assert.deepEqual(
    [t3!.tier, t3!.ciExitPolicy, t3!.wireProven, t3!.runtimeConfirmed, t3!.countsTowardConfirmed],
    ['tier_3_source_evidenced', 0, false, false, false],
  )
  assert.deepEqual(
    [t3!.sourceFindingId, t3!.intakeSource, t3!.wireWitness, t3!.disposition],
    [boardT3.id, 'board_lead', null, 'open'],
  )
  assert.match(t3!.vulnerabilityCase, /\[persona:member_a:secret\]/)
  assert.deepEqual(t3!.citedSpans, [
    { spanId: 'span-t3', path: 'src/routes/webhooks.ts', startLine: 42, endLine: 68 },
  ])
  // Unreviewed leads: only their count ships by default.
  assert.equal('internalLeads' in res, false, 'internal leads are opt-in')
  assert.equal(
    'internalLeads' in leadsRpc.listVerificationLeads(ctx, { runId, includeInternal: false }),
    false,
  )
  assert.deepEqual(res.tierCounts, {
    tier2LiveVerified: 1,
    tier3SourceEvidenced: 1,
    internalInvestigationLeads: 2,
  })

  const debug = leadsRpc.listVerificationLeads(ctx, { runId, includeInternal: true })
  assert.equal(JSON.stringify([res, debug]).includes(SECRET), false, 'no persona secret on the RPC')
  const internalLeads = debug.internalLeads ?? []
  assert.deepEqual(
    internalLeads.map(l => [l.leadId, l.custody]),
    [
      [stored.sealed.id, 'kis_sealed'],
      [stored.explore.id, 'unsealed_explore'],
    ],
    'the judged lead is not repeated; witnessed leads sort first',
  )
  const everyRow = leadsRpc.listVerificationLeads(ctx, {
    runId,
    includeInternal: true,
    includeSuperseded: true,
  })
  assert.equal(everyRow.internalLeads?.length, 3, 'includeSuperseded lists every stored row')

  // Browser model: the RPC records and the run detail both project through `projectRunLeads`.
  const projected = projectRunLeads({
    leads: internalLeads.map(l => ({ ...l, id: `lead:${l.leadId}` })),
    findings: [],
  })
  const byCustody = groupLeadsByCustody(projected)
  assert.deepEqual(
    byCustody.kisSealed.map(l => [l.id, l.kisSnapshotId, l.missingFact, l.admitClass]),
    [
      [
        `lead:${stored.sealed.id}`,
        sealedLead!.kisSnapshotId,
        sealedLead!.missingFact,
        sealedLead!.admitClass,
      ],
    ],
  )
  assert.deepEqual(
    byCustody.unsealedExplore.map(l => l.id),
    [`lead:${stored.explore.id}`],
  )
  // A record that declares itself unsealed never upgrades, even when its fields would classify as sealed.
  const forged = projectRunLeads({
    leads: [{ ...internalLeads[0], id: 'lead:forged', custody: 'unsealed_explore' }],
    findings: [],
  })
  assert.equal(forged[0]!.custody, 'unsealed_explore')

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
  // The run detail carries the sealed class; the debug drawer drops the judged id against the RPC's assessments.
  assert.deepEqual(
    verdict.leadsByCustody.kisSealed.map(l => [l.id, l.kisSnapshotId]).sort(),
    [
      [`lead:${stored.sealed.id}`, sealedLead!.kisSnapshotId],
      [`lead:${stored.judged.id}`, judgedLead!.kisSnapshotId],
    ].sort(),
  )
  assert.ok(verdict.leadsByCustody.unsealedExplore.some(l => l.findingId === reviewId))
  assert.ok(verdict.leadsByCustody.unsealedExplore.some(l => l.id === `lead:${stored.explore.id}`))
  for (const l of verdict.leads) assert.equal('severity' in l, false, `${l.id}: no severity`)

  // Headline counts: open reviewed rows only (`runData` attaches `reviewedLeads`); internal leads never surface.
  assert.deepEqual(verdict.reviewed, { judged: 0, sourceEvidenced: 0 }, 'absent counts read as 0')
  assert.doesNotMatch(verdict.conf.text, /lead/)
  const headline = () => {
    const d = { ...detail, reviewedLeads: countReviewedLeads(storage, runId) } as Detail
    return buildVerdict(d, d.findings, false)
  }
  assert.deepEqual(headline().reviewed, { judged: 1, sourceEvidenced: 1 })
  assert.equal(headline().openReviewed, 2)
  assert.equal(headline().confirmed, 1)
  assert.match(headline().conf.text, /2 reviewed leads not counted/)
  assert.deepEqual(reviewedLeadCounts({ reviewedLeads: { judged: 'x', sourceEvidenced: -1 } }), {
    judged: 0,
    sourceEvidenced: 0,
  })

  // A stored lead Tier 3 promotes moves out of the internal leads, and stays out once dismissed.
  const promoted = storage.recordSourceEvidencedFinding(
    runId,
    { ...stored.sealed, sourceLeadRef: stored.sealed.id },
    sourceEvidence({
      intakeSource: 'kernel_reject_unreviewed',
      wireWitness: {
        leadId: stored.sealed.id,
        kisSnapshotId: sealedLead!.kisSnapshotId!,
        admitClass: 'safety_blocked_destructive',
        rejectCode: sealedLead!.reasonCode!,
      },
    }),
    'test-model',
    () => false,
  )
  const list = () => leadsRpc.listVerificationLeads(ctx, { runId, includeInternal: true })
  const internalIds = () => list().internalLeads?.map(l => l.leadId)
  assert.deepEqual(internalIds(), [stored.explore.id])
  assert.equal(
    list().sourceEvidencedFindings.find(f => f.sourceFindingId === promoted.id)?.wireWitness
      ?.leadId,
    stored.sealed.id,
  )

  const target = { runId, sourceFindingId: promoted.id }
  assert.throws(() =>
    leadsRpc.dismissSourceEvidencedFinding(ctx, { ...target, runId: randomUUID() }),
  )
  assert.equal(list().tierCounts.tier3SourceEvidenced, 2, 'a foreign run id dismisses nothing')
  assert.deepEqual(
    leadsRpc.dismissSourceEvidencedFinding(ctx, { ...target, notes: '  guarded upstream ' }),
    { sourceFindingId: promoted.id, disposition: 'dismissed' },
  )
  const row = storage.listSourceEvidencedFindingsForRun(runId).find(f => f.id === promoted.id)
  assert.equal(row?.operatorNote, 'guarded upstream')
  assert.equal(list().tierCounts.tier3SourceEvidenced, 1)
  assert.deepEqual(internalIds(), [stored.explore.id], 'a dismissed promotion does not resurface')
  assert.deepEqual([headline().openReviewed, headline().confirmed], [2, 1])
})
