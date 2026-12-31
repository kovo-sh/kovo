/**
 * dj-tier-taxonomy-v1 S1 (Rung 1, `<2s`, `$0`, zero internal mocks): the single exported tier ADT (`src/lead.ts`)
 * and its `leads.json` / Markdown projection. Real `selectWireLeads` leads, a real
 * `settleTier2Assessment` verdict, stored-shape `SourceEvidencedVerdict`s and a real `Store` feed
 * `formatReviewedLeadsJson` + `buildReviewedLeadsAppendix`:
 *   - only reviewed rows export: Tier 2 Live Verified and Tier 3 Source-Evidenced (CI exit 0, never confirmed);
 *   - every unreviewed stored lead (sealed kernel reject, an older build's unproved explore row) is absent and only counted as internal;
 *   - an operator-dismissed or out-of-scope Tier 3 row never exports;
 *   - redaction scrubs a stored secret from both `leads.json` and the Markdown appendix.
 */
import { repoPath } from './helpers/branded-seams.ts'
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { CITATION_ROLES } from '../src/server/verify/policy-corroboration/verdict-facts-shared.ts'
import { bothRoles, LIVE_EFFECT } from './helpers/review-offer.ts'
import {
  exportedTierSpec,
  internalLeadCustodyOf,
  LIVE_VERIFIED_EXPORTED_TIER,
  SOURCE_EVIDENCED_EXPORTED_TIER,
  type ExportedTier,
  type VerificationLead,
} from '../src/lead.ts'
import {
  buildReviewedLeadsAppendix,
  buildReviewedLeadsDocument,
  formatReviewedLeadsJson,
  loadRunReviewedLeads,
  type ReviewedLeadsDocument,
} from '../src/server/app/export/leads-export.ts'
import type { RedactionPolicy } from '../src/server/redact.ts'
import type { VerificationLeadInput } from '../src/server/storage/repos/verification-leads.ts'
import { Store } from '../src/server/store.ts'
import { selectWireLeads } from '../src/server/verify/leads/lead-admission.ts'
import {
  LIVE_VERIFIED_EXPORTED_TIER as VERDICT_EXPORTED_TIER,
  settleTier2Assessment,
  type JudgedAssessment,
} from '../src/server/verify/policy-corroboration/verdict.ts'
import { g4SnapshotOf, loadG4Cases } from './fixtures/c111-open-by-design/g4-corpus.mts'
import { mintSourceEvidence } from './helpers/source-evidence-verdict.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

const VECTOR = 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:L/A:N'
const SECRET = 'q7Z!tier-taxonomy-secret-9xK'
const POLICY: RedactionPolicy = {
  zdr: false,
  secrets: [{ value: SECRET, placeholder: '[redacted:test]' }],
}
const EXPLORE_ORIGIN = 'http://127.0.0.1:4410'

/** Two real sealed kernel-rejected leads from the G4 corpus (one stays internal, one is corroborated to Tier 2). */
function kernelLeads(): readonly VerificationLead[] {
  const ids = ['notes-get-note-cross-tenant', 'claims-adjuster-region-lookup']
  const cases = loadG4Cases().filter(c => ids.includes(c.id))
  assert.equal(cases.length, 2)
  const { leads } = selectWireLeads({
    rows: cases.map(c => ({ id: c.id, snapshot: g4SnapshotOf(c) })),
    confirmed: [],
  })
  assert.equal(leads.length, 2, 'both sealed attempts admit as kernel-reject leads')
  return leads
}

/** A row an older build stored for an exchange no round sealed (nothing admits one now): it stays an internal lead. */
function exploreRow(runId: string): VerificationLeadInput {
  return {
    ...{ runId, origin: EXPLORE_ORIGIN, operationKey: 'GET /api/orgs/:id/billing' },
    ...{ vulnClass: 'explore_unproved', oracle: 'explore_unproved', method: 'GET' },
    ...{ pathTemplate: '/api/orgs/:id/billing', rejectCode: null, admitClass: 'explore_unproved' },
    ...{ witnessKind: 'explore_served_2xx', exchangeIds: ['bx-3', 'bx-4'], kisSnapshotId: null },
    missingFact: null,
  }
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
    preWriteOwner: 'none',
    operation,
    packetSha256: 'a'.repeat(64),
    premise: {
      operation: { kind: 'decoded', effect: 'read' },
      effectPlane: 'state',
      conflictingDenials: [],
    },
    intakeCommitSha: 'c'.repeat(40),
    thinWire: LIVE_EFFECT,
    outcome: {
      kind: 'replied',
      reply: {
        violationCase: 'The member reads another tenant record.',
        steelmanDefense: `The route might be public; config token ${SECRET} is unrelated.`,
        platformGlobalAuthority: 'none' as const,
        executedBranchData: 'tenant_private_or_state_change' as const,
        executedBranchPolicy: 'restricted_or_bypassed',
        restrictionBasis: 'same_entity_read_restricted',
        requirementBasis: 'executable_production_code',
        effectDataClass: 'metadata',
        policyDisclaimerCitations: [],
        addressedDenials: [],
        acquittalGrant: { kind: 'unstated' },
        primaryEntity: { kind: 'unstated' },
        missingFact: null,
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
        executableText: 'if (note.tenantId !== user.tenantId) throw forbidden()',
      })),
      spanClaim: { kind: 'consistent' },
    },
  })
  assert.equal(verdict.tier, 'judged')
  return verdict as JudgedAssessment
}

async function harness(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-tier-taxonomy-'))
  const storage = new Store(dir)
  t.after(() => {
    storage.close()
    rmSync(dir, { recursive: true, force: true })
  })
  const { run } = await setupApprovedRun(storage, { environment: 'local-lab' })
  return { storage, runId: run.id }
}

test('exportedTierSpec: every tier label comes from the one ADT; only Tier 1 is confirmed or CI-blocking', () => {
  const tiers: ExportedTier[] = [
    'tier_1_proved',
    LIVE_VERIFIED_EXPORTED_TIER,
    SOURCE_EVIDENCED_EXPORTED_TIER,
  ]
  assert.deepEqual(
    tiers.map(t => {
      const s = exportedTierSpec(t)
      return [s.tier, s.displayTier, s.label, s.countsTowardConfirmed, s.defaultCiBlocking]
    }),
    [
      ['tier_1_proved', 'Tier 1', 'Proved', true, true],
      ['tier_2_live_verified', 'Tier 2', 'Live Verified', false, false],
      ['tier_3_source_evidenced', 'Tier 3', 'Source-Evidenced', false, false],
    ],
  )
  for (const t of tiers.slice(1)) {
    const s = exportedTierSpec(t)
    assert.ok(s.tier !== 'tier_1_proved' && s.ciExitPolicy === 0 && s.runtimeConfirmed === false)
  }
  assert.equal(
    VERDICT_EXPORTED_TIER,
    LIVE_VERIFIED_EXPORTED_TIER,
    'verdict.ts re-exports the shared token',
  )
})

test('internalLeadCustodyOf: a sealed kernel-reject lead is kis_sealed; every missing predicate fails closed', () => {
  const [sealed] = kernelLeads()
  assert.equal(internalLeadCustodyOf(sealed!), 'kis_sealed')
  assert.equal(internalLeadCustodyOf(exploreRow('run')), 'unsealed_explore')
  const base = {
    kisSnapshotId: 'kis-1',
    admitClass: 'premise_gap',
    rejectCode: 'missing_victim_canary',
    exchangeIds: ['ex-1'],
  }
  assert.equal(internalLeadCustodyOf(base), 'kis_sealed', 'non-vacuous control')
  for (const [why, over] of [
    ['no snapshot', { kisSnapshotId: null }],
    ['blank snapshot', { kisSnapshotId: '  ' }],
    ['explore admit class', { admitClass: 'explore_unproved' }],
    ['unknown admit class', { admitClass: 'refuted' }],
    ['no admit class', { admitClass: null }],
    ['no reject code', { rejectCode: null }],
    ['no exchange ids', { exchangeIds: [] }],
    ['blank exchange id', { exchangeIds: [' '] }],
  ] as const)
    assert.equal(internalLeadCustodyOf({ ...base, ...over }), 'unsealed_explore', why)
  assert.equal(
    internalLeadCustodyOf({
      ...base,
      rejectCode: null,
      reasonCode: 'missing_victim_canary',
      exchangeIds: null,
      witnesses: [{ kind: 'wire_probe_2xx', exchangeIds: ['ex-2'] }],
    }),
    'kis_sealed',
    'a VerificationLead shape (reasonCode + witnesses) classifies the same',
  )
})

test('leads.json + Markdown: only reviewed Tier 2 / Tier 3 rows; unreviewed leads are a count; secrets redacted', async t => {
  const { storage, runId } = await harness(t)
  const [rejectedLead, judgedLead] = kernelLeads()
  const rejected = storage.upsertVerificationLead({
    ...rowOf(runId, rejectedLead!),
    missingFact: `leaked ${SECRET}`,
  })
  const judgedRow = storage.upsertVerificationLead(rowOf(runId, judgedLead!))
  const witnessRow = storage.upsertVerificationLead({
    ...rowOf(runId, rejectedLead!),
    vulnClass: 'destructive',
    admitClass: 'safety_blocked_destructive',
  })
  storage.upsertVerificationLead(exploreRow(runId))
  storage.recordPolicyCorroboratedAssessment(
    runId,
    judgedRow,
    judgedVerdict(judgedLead!.operationKey),
    {
      ...{ score: 4.3, severity: 'medium', effectDataClass: 'metadata' },
      vector: VECTOR,
    },
  )

  const subject = {
    sourceLeadRef: 'board-1',
    origin: EXPLORE_ORIGIN,
    method: 'POST',
    pathTemplate: '/api/webhooks/billing',
    operationKey: 'POST /api/webhooks/billing',
  }
  const board = { intakeSource: 'board_lead', wireWitness: null } as const
  const argued = `The handler trusts req.body.accountId; ${SECRET} is never checked.`
  const boardRow = storage.recordSourceEvidencedFinding(
    runId,
    subject,
    mintSourceEvidence(board, argued),
    'test-model',
    () => false,
  )
  const wireWitness = {
    leadId: witnessRow.id,
    kisSnapshotId: rejectedLead!.kisSnapshotId!,
    admitClass: 'safety_blocked_destructive',
    rejectCode: rejectedLead!.reasonCode!,
  } as const
  const witnessed = storage.recordSourceEvidencedFinding(
    runId,
    {
      ...subject,
      sourceLeadRef: witnessRow.id,
      method: 'DELETE',
      pathTemplate: '/api/admin/purge',
      operationKey: 'DELETE /api/admin/purge',
    },
    mintSourceEvidence({ intakeSource: 'kernel_reject_unreviewed', wireWitness }, argued),
    'test-model',
    () => false,
  )
  const other = (operationKey: string, origin: string) =>
    storage.recordSourceEvidencedFinding(
      runId,
      { ...subject, origin, operationKey },
      mintSourceEvidence(board, argued),
      'test-model',
      () => false,
    )
  storage.dismissSourceEvidencedFinding(runId, other('POST /dismissed', EXPLORE_ORIGIN).id, null)
  other('POST /out-of-scope', 'http://127.0.0.1:4499')

  const inScope = (origin: string) => origin !== 'http://127.0.0.1:4499'
  const reviewed = loadRunReviewedLeads(storage, runId, inScope)
  const json = formatReviewedLeadsJson(buildReviewedLeadsDocument(runId, reviewed), POLICY)
  assert.equal(json.includes(SECRET), false, 'leads.json never ships the stored secret')
  const doc = JSON.parse(json) as ReviewedLeadsDocument
  assert.deepEqual(doc.tierCounts, {
    tier2LiveVerified: 1,
    tier3SourceEvidenced: 2,
    // The rejected and explore leads; the judged and the witnessed lead were promoted.
    internalInvestigationLeads: 2,
  })
  const [j] = doc.judgedAssessments
  assert.deepEqual(
    [j!.tier, j!.ciExitPolicy, j!.runtimeConfirmed, j!.countsTowardConfirmed, j!.leadId],
    [LIVE_VERIFIED_EXPORTED_TIER, 0, false, false, judgedRow.id],
  )
  assert.deepEqual(
    doc.sourceEvidencedFindings.map(f => f.sourceFindingId).sort(),
    [boardRow.id, witnessed.id].sort(),
  )
  const recordOf = (id: string) => doc.sourceEvidencedFindings.find(f => f.sourceFindingId === id)!
  assert.deepEqual(recordOf(boardRow.id), {
    tier: 'tier_3_source_evidenced',
    runtimeConfirmed: false,
    wireProven: false,
    countsTowardConfirmed: false,
    ciExitPolicy: 0,
    sourceFindingId: boardRow.id,
    intakeSource: 'board_lead',
    reviewedLeadId: null,
    wireWitness: null,
    title: 'Source-evidenced authz defect on POST /api/webhooks/billing',
    vulnClass: 'authz',
    origin: EXPLORE_ORIGIN,
    method: 'POST',
    pathTemplate: '/api/webhooks/billing',
    label: 'SOURCE_EVIDENCED_DEFECT',
    vulnerabilityCase: 'The handler trusts req.body.accountId; [redacted:test] is never checked.',
    steelmanDefense: 'A gateway could verify the signature upstream.',
    missingRuntimeProofReason: 'No HTTP exchange was recorded for this claim.',
    intakeCommitSha: 'c'.repeat(40),
    packetSha256: 'b'.repeat(64),
    citedSpans: [{ spanId: 'span-t3', path: 'src/routes/webhooks.ts', startLine: 42, endLine: 68 }],
  })
  assert.deepEqual(recordOf(witnessed.id).wireWitness, wireWitness)
  assert.equal(recordOf(witnessed.id).reviewedLeadId, witnessRow.id)
  assert.equal(json.includes(rejected.id), false, 'an unreviewed lead is only counted')
  assert.equal(json.includes('explore_unproved'), false)

  const md = buildReviewedLeadsAppendix(reviewed, POLICY).join('\n')
  assert.equal(md.includes(SECRET), false, 'the Markdown appendix never ships the stored secret')
  assert.ok(md.startsWith('## Reviewed Leads (Not Confirmed Findings)'))
  const h2 = md.indexOf('### Tier 2: Live Verified (1)')
  const h3 = md.indexOf('### Tier 3: Source-Evidenced (2)')
  assert.ok(h2 > 0 && h3 > h2, 'Tier 2 then Tier 3 render as separate sections')
  assert.ok(md.slice(h2, h3).includes(`| 4.3 medium (\`${VECTOR}\`) |`))
  assert.doesNotMatch(md.slice(h3), /CVSS|calibrated/i, 'Tier 3 is unrated')
  assert.ok(md.slice(h3).includes('src/routes/webhooks.ts:42-68'))
  assert.ok(md.slice(h3).includes(wireWitness.kisSnapshotId), 'the wire witness is named')
  assert.doesNotMatch(md, /Runtime-Evidenced|Unverified Lead|explore_unproved/)
})

test('the appendix is empty when nothing was reviewed, however many internal leads the run holds', () => {
  assert.deepEqual(
    buildReviewedLeadsAppendix({ judged: [], sourceEvidenced: [], internalLeadCount: 7 }, POLICY),
    [],
  )
})
