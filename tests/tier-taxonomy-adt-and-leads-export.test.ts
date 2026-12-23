/**
 * dj-tier-taxonomy-v1 S1 (Rung 1, `<2s`, `$0`, zero internal mocks): the single exported tier ADT (`src/lead.ts`)
 * and its `leads.json` / Markdown projection. Real `selectWireLeads` / `selectUnprovedExploreLeads` leads, a real
 * `settleTier2Assessment` verdict and a real `Store` feed `formatUnverifiedLeadsJson` + `buildUnverifiedLeadsAppendix`:
 *   - a sealed kernel-rejected lead exports as Tier 2 Runtime-Evidenced;
 *   - an unproved explore lead, a finding-backed needs_review row, and stored rows missing the KIS snapshot / exchange
 *     ids / an admissible class all fail closed to Tier 3 Unverified;
 *   - a corroborated lead exports exactly once, as Tier 1.5 Judged (CI exit 0, never confirmed), never among `leads`;
 *   - redaction scrubs a stored secret from both `leads.json` and the Markdown appendix.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { projectRunFindings } from '../src/findings-view.ts'
import {
  classifyLeadExportTier,
  exportedTierSpec,
  JUDGED_EXPORTED_TIER,
  SOURCE_EVIDENCED_EXPORTED_TIER,
  type ExportedTier,
  type VerificationLead,
} from '../src/lead.ts'
import {
  buildJudgedLeadExportRecord,
  buildRunUnverifiedLeadsDocument,
  buildUnverifiedLeadsAppendix,
  formatUnverifiedLeadsJson,
  UNVERIFIED_LEADS_HEADING,
  type LeadSourceRow,
  type UnverifiedLeadsDocument,
} from '../src/server/app/export/leads-export.ts'
import type { RedactionPolicy } from '../src/server/redact.ts'
import type { VerificationLeadInput } from '../src/server/storage/repos/verification-leads.ts'
import { Store } from '../src/server/store.ts'
import {
  selectUnprovedExploreLeads,
  selectWireLeads,
  type ExploreExchangeRow,
} from '../src/server/verify/leads/lead-admission.ts'
import {
  JUDGED_EXPORTED_TIER as VERDICT_JUDGED_EXPORTED_TIER,
  settleTier2Assessment,
  type JudgedAssessment,
} from '../src/server/verify/policy-corroboration/verdict.ts'
import { g4SnapshotOf, loadG4Cases } from './fixtures/c111-open-by-design/g4-corpus.mts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

const SECRET = 'q7Z!tier-taxonomy-secret-9xK'
const POLICY: RedactionPolicy = {
  zdr: false,
  secrets: [{ value: SECRET, placeholder: '[redacted:test]' }],
}
const EXPLORE_ORIGIN = 'http://127.0.0.1:4410'

/** Two real sealed kernel-rejected leads from the G4 corpus (one stays Tier 2, one is corroborated to Tier 1.5). */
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

/** One real unproved explore lead: a restricted member served a record another member is refused. */
function exploreLead(): VerificationLead {
  let seq = 0
  const ex = (persona: string | null, status: number, path: string): ExploreExchangeRow => ({
    id: `bx-${++seq}`,
    origin: EXPLORE_ORIGIN,
    finalOrigin: EXPLORE_ORIGIN,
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
  assert.equal(leads[0]!.admitClass, 'explore_unproved')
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
        steelmanDefense: `The route might be public; config token ${SECRET} is unrelated.`,
        platformGlobalAuthority: 'none' as const,
        executedBranchData: 'tenant_private_or_state_change' as const,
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
    JUDGED_EXPORTED_TIER,
    SOURCE_EVIDENCED_EXPORTED_TIER,
    'tier_2_runtime_evidenced',
    'tier_3_unverified',
  ]
  assert.deepEqual(
    tiers.map(t => {
      const s = exportedTierSpec(t)
      return [s.tier, s.displayTier, s.label, s.countsTowardConfirmed, s.defaultCiBlocking]
    }),
    [
      ['tier_1_proved', 'Tier 1', 'Proved', true, true],
      ['tier_1_5_judged', 'Tier 2', 'Judged', false, false],
      ['tier_3_source_evidenced', 'Tier 3', 'Source-Evidenced', false, false],
      ['tier_2_runtime_evidenced', 'Tier 2', 'Runtime-Evidenced Lead', false, false],
      ['tier_3_unverified', 'Tier 3', 'Unverified Lead', false, false],
    ],
  )
  for (const t of tiers.slice(1)) {
    const s = exportedTierSpec(t)
    assert.ok(s.tier !== 'tier_1_proved' && s.ciExitPolicy === 0 && s.runtimeConfirmed === false)
  }
  assert.equal(
    VERDICT_JUDGED_EXPORTED_TIER,
    JUDGED_EXPORTED_TIER,
    'verdict.ts re-exports the shared token',
  )
})

test('classifyLeadExportTier: a sealed kernel-reject lead is Tier 2; every missing predicate fails closed to Tier 3', () => {
  const [sealed] = kernelLeads()
  assert.equal(sealed!.admitClass === 'explore_unproved', false)
  assert.equal(classifyLeadExportTier(sealed!), 'tier_2_runtime_evidenced')
  assert.equal(classifyLeadExportTier(exploreLead()), 'tier_3_unverified')
  const base = {
    kisSnapshotId: 'kis-1',
    admitClass: 'premise_gap',
    rejectCode: 'missing_victim_canary',
    exchangeIds: ['ex-1'],
  }
  assert.equal(classifyLeadExportTier(base), 'tier_2_runtime_evidenced', 'non-vacuous control')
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
    assert.equal(classifyLeadExportTier({ ...base, ...over }), 'tier_3_unverified', why)
  assert.equal(
    classifyLeadExportTier({
      ...base,
      rejectCode: null,
      reasonCode: 'missing_victim_canary',
      exchangeIds: null,
      witnesses: [{ kind: 'wire_probe_2xx', exchangeIds: ['ex-2'] }],
    }),
    'tier_2_runtime_evidenced',
    'a KernelRejectLead shape (reasonCode + witnesses) classifies the same',
  )
})

test('leads.json + Markdown: Tier 1.5 once, Tier 2 before Tier 3, negative controls fail closed, secrets redacted', async t => {
  const { storage, runId } = await harness(t)
  const [tier2Lead, judgedLead] = kernelLeads()
  const stored = {
    tier2: storage.upsertVerificationLead(rowOf(runId, tier2Lead!)),
    judged: storage.upsertVerificationLead(rowOf(runId, judgedLead!)),
    explore: storage.upsertVerificationLead(rowOf(runId, exploreLead())),
  }
  // Negative controls: the sealed lead's row with one Tier 2 predicate removed (distinct identity per row).
  const sealedRow = rowOf(runId, tier2Lead!)
  const controls = {
    noSnapshot: storage.upsertVerificationLead({
      ...sealedRow,
      vulnClass: 'ctl-no-kis',
      kisSnapshotId: null,
    }),
    noExchanges: storage.upsertVerificationLead({
      ...sealedRow,
      vulnClass: 'ctl-no-ex',
      exchangeIds: [],
    }),
    badAdmit: storage.upsertVerificationLead({
      ...sealedRow,
      vulnClass: 'ctl-admit',
      admitClass: 'refuted',
      missingFact: `leaked ${SECRET}`,
    }),
  }
  const verdict = judgedVerdict(judgedLead!.operationKey)
  assert.equal(verdict.exportedTier, JUDGED_EXPORTED_TIER)
  const assessment = storage.recordPolicyCorroboratedAssessment(runId, stored.judged, verdict)
  assert.equal(assessment.exportedTier, JUDGED_EXPORTED_TIER)
  const judged = storage.listPolicyCorroboratedAssessmentsForRun(runId)
  assert.equal(judged.length, 1)

  const findingRow: LeadSourceRow = {
    id: 'f-needs-review',
    origin: EXPLORE_ORIGIN,
    status: 'needs_review',
    severity: 'high',
    title: 'Needs review lead',
    endpoint: 'GET /api/orgs/7/billing',
    rejectCode: 'needs_review',
    exchangeIds: ['ex-f'],
  }
  const items = projectRunFindings([findingRow]).items
  assert.equal(items[0]!.disposition, 'unverified')

  const leadsRows = storage.listVerificationLeadsForRun(runId)
  // The CLI's run-scoped builder reads BOTH lead stores (pmr-5d8560cf86a0: leads.json once dropped Judged rows).
  const json = formatUnverifiedLeadsJson(
    buildRunUnverifiedLeadsDocument(storage, runId, items),
    POLICY,
  )
  assert.equal(json.includes(SECRET), false, 'leads.json never ships the stored secret')
  const doc = JSON.parse(json) as UnverifiedLeadsDocument
  assert.deepEqual(doc.tierCounts, {
    tier15Judged: 1,
    tier2RuntimeEvidenced: 1,
    tier3SourceEvidenced: 0,
    tier3Unverified: 5,
    internalInvestigationLeads: 0,
  })
  assert.equal(doc.unverifiedLeadsCount, doc.leads.length)
  assert.equal(doc.leads.length, 6)

  const [j] = doc.judgedAssessments
  assert.deepEqual(
    [j!.tier, j!.ciExitPolicy, j!.runtimeConfirmed, j!.countsTowardConfirmed, j!.leadId],
    ['tier_1_5_judged', 0, false, false, stored.judged.id],
  )
  assert.equal(
    doc.leads.some(l => l.leadId === stored.judged.id),
    false,
    'the corroborated lead never duplicates among leads',
  )

  const tierOf = (id: string) => doc.leads.find(l => (l.leadId ?? l.findingId) === id)?.tier
  assert.equal(tierOf(stored.tier2.id), 'tier_2_runtime_evidenced')
  assert.equal(doc.leads[0]!.leadId, stored.tier2.id, 'Tier 2 sorts first')
  assert.equal(doc.leads[0]!.kisSnapshotId, tier2Lead!.kisSnapshotId)
  for (const id of [
    stored.explore.id,
    controls.noSnapshot.id,
    controls.noExchanges.id,
    controls.badAdmit.id,
    findingRow.id,
  ])
    assert.equal(tierOf(id), 'tier_3_unverified', `${id} fails closed`)
  for (const l of doc.leads)
    assert.deepEqual(
      [l.ciExitPolicy, l.runtimeConfirmed, l.countsTowardConfirmed],
      [0, false, false],
    )

  const md = buildUnverifiedLeadsAppendix(
    items,
    leadsRows,
    POLICY,
    judged.map(buildJudgedLeadExportRecord),
  ).join('\n')
  assert.equal(md.includes(SECRET), false, 'the Markdown appendix never ships the stored secret')
  assert.ok(md.startsWith(UNVERIFIED_LEADS_HEADING))
  const h15 = md.indexOf('### Tier 2: Judged (1)')
  const h2 = md.indexOf('### Tier 2: Runtime-Evidenced Lead (1)')
  const h3 = md.indexOf('### Tier 3: Unverified Lead (5)')
  assert.ok(
    h15 > 0 && h2 > h15 && h3 > h2,
    'Tier 1.5, Tier 2, Tier 3 render as ordered separate sections',
  )
  assert.ok(
    md.slice(h2, h3).includes(tier2Lead!.kisSnapshotId!),
    'Tier 2 names its sealed KIS snapshot',
  )
  assert.ok(md.slice(h2, h3).includes('| KIS snapshot |'))
  assert.equal(md.slice(h3).includes('| KIS snapshot |'), false, 'Tier 3 claims no sealed snapshot')
})

test('the appendix is empty when there are no leads and no judged rows', () => {
  assert.deepEqual(buildUnverifiedLeadsAppendix([], [], POLICY), [])
  assert.deepEqual(buildUnverifiedLeadsAppendix([], [], POLICY, []), [])
})
