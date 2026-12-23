/**
 * dj-tier-taxonomy-v1 S2 (Rung 1, `<2s`, `$0`, zero internal mocks): SARIF 2.1.0 and CLI `summary.json` four-tier
 * separation over a real `Store`. One run persists every exported tier:
 *   - Tier 1 Proved: a host-receipt confirmation through the real FindingSink;
 *   - Tier 1.5 Judged: a real `settleTier2Assessment` verdict persisted over a sealed kernel-reject lead;
 *   - Tier 2 Runtime-Evidenced: a sealed `KernelRejectLead` (`verification_leads`);
 *   - Tier 3 Unverified: an `UnprovedExploreLead` plus a finding-backed `needs_review` row.
 * `exportReportSarif` (`includeLeads` on and off), `determineExitCodeFromSarif`, `buildCliTierSummary` and
 * `formatUnverifiedLeadsJson` agree on every count; `confirmedCount` is Tier 1 only; a `complete` run whose only rows
 * are Tier 1.5 / 2 / 3 exits 0 even at `failOn: 'low'`.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { eq } from 'drizzle-orm'
import {
  buildCliTierSummary,
  determineExitCodeFromSarif,
  projectCliFindings,
  sarifReportableFindings,
} from '../scripts/lib/cli-exit-code.ts'
import type { Finding } from '../src/domain.ts'
import { mintVerificationLead, type VerificationLead } from '../src/lead.ts'
import {
  buildUnverifiedLeadsDocument,
  formatUnverifiedLeadsJson,
  selectStoredLeads,
  selectUnverifiedLeads,
  type UnverifiedLeadsDocument,
} from '../src/server/app/export/leads-export.ts'
import { bindHostReceiptPersistence } from '../src/server/engine/coding-swarm/seam-host-receipt.ts'
import { exportReportSarif, type SarifLog } from '../src/server/sarif-export.ts'
import { findings as findingsTable } from '../src/server/storage/schema.ts'
import type { VerificationLeadInput } from '../src/server/storage/repos/verification-leads.ts'
import { Store } from '../src/server/store.ts'
import { createHostFactLog } from '../src/server/verify/coding-prove/support/host-tenancy-helpers.ts'
import {
  settleTier2Assessment,
  type JudgedAssessment,
} from '../src/server/verify/policy-corroboration/verdict.ts'
import { createRecordingFindingSink } from './helpers/finding-sink-fake.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

const ORIGIN = 'http://127.0.0.1:4311'

function kernelRejectLead(path: string, kis: string): VerificationLead {
  return mintVerificationLead({
    origin: ORIGIN,
    operationKey: `GET ${path}`,
    family: 'idor',
    oracle: 'cross_tenant_read',
    probeExchangeId: `${kis}-probe`,
    witnesses: [{ kind: 'wire_probe_2xx', exchangeIds: [`${kis}-probe`] }],
    admitClass: 'premise_gap',
    reasonCode: 'missing_victim_canary',
    kisSnapshotId: kis,
    alternateKisSnapshotIds: [],
    missingFact: 'victim_canary',
  })
}

const exploreLead = (): VerificationLead =>
  mintVerificationLead({
    origin: ORIGIN,
    operationKey: 'GET /api/orgs/{id}/billing',
    family: 'idor',
    oracle: 'cross_tenant_read',
    probeExchangeId: 'bx-explore',
    witnesses: [{ kind: 'wire_probe_2xx', exchangeIds: ['bx-explore'] }],
    admitClass: 'explore_unproved',
    reasonCode: null,
    kisSnapshotId: null,
    missingFact: null,
  })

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
        steelmanDefense: 'The route might be public.',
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
  const dir = mkdtempSync(join(tmpdir(), 'kovo-tier-s2-'))
  const storage = new Store(dir)
  t.after(() => {
    storage.close()
    rmSync(dir, { recursive: true, force: true })
  })
  const { run } = await setupApprovedRun(storage, { seeds: [ORIGIN] })
  const assignment = storage.makeWorker(run, 'investigation', run.candidates[0]!, 'tier-s2', 'test')
  const recording = createRecordingFindingSink({ storage, run, assignment })
  const factLog = createHostFactLog()
  factLog.recordExchange({
    exchangeId: 'r1-write',
    origin: ORIGIN,
    method: 'post',
    pathAndQuery: '/api/boards/7/notes',
    status: 201,
    actor: 'alice',
  })
  const persist = bindHostReceiptPersistence({ sink: recording.sink, factLog, secrets: [] })
  const confirm = (path: string): Finding => {
    assert.ok(
      persist({
        oracle: 'xss_stored',
        vulnClass: 'xss_stored',
        confirmed: true,
        reasonCode: 'kernel_confirmed',
        exchangeIds: ['r1-write'],
        oobEventIds: [],
        target: {
          kind: 'executing_page',
          page: { navigationId: `nav:${path}`, origin: ORIGIN, path },
        },
        settlement: 'two_round',
      }),
    )
    const segment = path.split('/')[1]!
    return (storage.queryFindings(run.id) as Finding[]).find(f =>
      (f as Finding & { endpoint?: string }).endpoint?.includes(segment),
    )!
  }
  /** Downgrade a persisted confirmation to a finding-backed Tier 3 `needs_review` lead. */
  const downgrade = (finding: Finding) =>
    storage.db
      .update(findingsTable)
      .set({ status: 'needs_review', finding: { ...finding, status: 'needs_review' } })
      .where(eq(findingsTable.id, finding.id))
      .run()
  return { storage, runId: run.id, confirm, downgrade }
}

/** What `scripts/cli.ts` computes for `summary.json` + `leads.json` after a scan (same inputs, same scope). */
function cliProjection(storage: Store, runId: string, log: SarifLog) {
  const run = storage.run(runId)
  const approvedOrigins = run.candidates.filter(c => run.approved.includes(c.id)).map(c => c.origin)
  const inScope = (origin: string) => approvedOrigins.includes(origin)
  const unverifiedLeads = selectUnverifiedLeads(
    projectCliFindings(storage.runDetail(runId).findings, approvedOrigins).unverified,
  )
  const storedLeads = selectStoredLeads(storage.listVerificationLeadsForRun(runId)).filter(l =>
    inScope(l.origin),
  )
  const judgedAssessments = storage
    .listPolicyCorroboratedAssessmentsForRun(runId)
    .filter(a => inScope(a.origin))
  const summary = buildCliTierSummary({
    sarifReportable: sarifReportableFindings(log),
    unverifiedLeadsCount: unverifiedLeads.length,
    storedLeads,
    judgedAssessments,
  })
  const leads = JSON.parse(
    formatUnverifiedLeadsJson(
      buildUnverifiedLeadsDocument(runId, unverifiedLeads, storedLeads, judgedAssessments),
      { zdr: false, secrets: [] },
    ),
  ) as UnverifiedLeadsDocument
  return { summary, leads }
}

test('SARIF + CLI summary + leads.json separate all four tiers; only Tier 1 is confirmed or exits 2', async t => {
  const h = await harness(t)
  const proved = h.confirm('/boards/7/view')
  const reviewed = h.confirm('/inbox/8/view')
  h.downgrade(reviewed)
  const tier2 = h.storage.upsertVerificationLead(
    rowOf(h.runId, kernelRejectLead('/api/notes/{id}', 'kis-tier2')),
  )
  const judgedLead = kernelRejectLead('/api/claims/{id}', 'kis-judged')
  const judgedRow = h.storage.upsertVerificationLead(rowOf(h.runId, judgedLead))
  const explore = h.storage.upsertVerificationLead(rowOf(h.runId, exploreLead()))
  h.storage.recordPolicyCorroboratedAssessment(
    h.runId,
    judgedRow,
    judgedVerdict(judgedLead.operationKey),
  )

  const withRows = exportReportSarif(h.storage, h.runId, undefined, [], { includeLeads: true }).log
  const countOnly = exportReportSarif(h.storage, h.runId, undefined, [], {
    includeLeads: false,
  }).log
  const expectedCounts = {
    tier1Proved: 1,
    tier15Judged: 1,
    tier2RuntimeEvidenced: 1,
    tier3SourceEvidenced: 0,
    tier3Unverified: 2,
    internalInvestigationLeads: 0,
  }
  for (const log of [withRows, countOnly]) {
    const props = log.runs[0]!.properties
    assert.equal(props.confirmedCount, 1, 'confirmedCount is Tier 1 Proved only')
    assert.equal(props.runtimeEvidencedLeadsCount, 1)
    assert.deepEqual(props.tierCounts, expectedCounts)
    assert.equal(props.policyCorroboratedCount, 1, 'existing properties unchanged')
    assert.equal(props.unverifiedLeadsCount, 1, 'existing finding-backed lead count unchanged')
    assert.equal(determineExitCodeFromSarif(log, 'low', 'complete'), 2, 'Tier 1 still fails CI')
  }
  assert.equal(
    countOnly.runs[0]!.results.some(r => r.kind === 'review' && r.ruleId.startsWith('KOVO-LEAD-')),
    false,
    'count_only emits zero lead rows',
  )

  const rows = withRows.runs[0]!.results
  const kovoOf = (pred: (k: Record<string, unknown>) => boolean) =>
    rows.filter(r => pred(r.properties.kovo)).map(r => ({ r, k: r.properties.kovo }))
  const [t1] = kovoOf(k => k.findingId === proved.id)
  assert.deepEqual([t1!.k.tierSection, t1!.k.exportedTier], ['confirmed', 'tier_1_proved'])

  const [t15] = kovoOf(k => k.tierSection === 'policy_corroborated')
  assert.ok(t15!.r.message.text.startsWith('[Tier 2 Judged — advisory, not confirmed]'))
  assert.deepEqual(
    [
      t15!.r.kind,
      t15!.r.level,
      t15!.k.exportedTier,
      t15!.k.countsTowardConfirmed,
      t15!.k.ciExitPolicy,
    ],
    ['review', 'none', 'tier_1_5_judged', false, 0],
  )
  assert.equal(t15!.k.tier, 'judged')
  // Judged displays as Tier 2 (machine token `tier_1_5_judged` unchanged); the retired `Tier 1.5` label never ships.
  assert.equal(JSON.stringify(withRows).includes('Tier 1.5'), false)

  const [t2] = kovoOf(k => k.leadId === tier2.id)
  assert.ok(t2!.r.message.text.startsWith('[Tier 2 Runtime-Evidenced Lead — not confirmed]'))
  assert.deepEqual(
    [t2!.r.kind, t2!.r.level, t2!.k.tierSection, t2!.k.exportedTier, t2!.k.kisSnapshotId],
    ['review', 'none', 'runtime_evidenced_lead', 'tier_2_runtime_evidenced', 'kis-tier2'],
  )
  assert.deepEqual(
    [t2!.k.admitClass, t2!.k.runtimeConfirmed, t2!.k.countsTowardConfirmed, t2!.k.ciExitPolicy],
    ['premise_gap', false, false, 0],
  )

  const t3 = kovoOf(k => k.leadId === explore.id || k.findingId === reviewed.id)
  assert.equal(t3.length, 2)
  for (const { r, k } of t3) {
    assert.ok(r.message.text.startsWith('[Tier 3 Unverified Lead — not confirmed]'))
    assert.deepEqual(
      [r.kind, r.level, k.tierSection, k.exportedTier, k.kisSnapshotId, k.countsTowardConfirmed],
      ['review', 'none', 'unverified_lead', 'tier_3_unverified', null, false],
    )
  }
  assert.equal(
    kovoOf(k => k.leadId === judgedRow.id && k.tierSection !== 'policy_corroborated').length,
    0,
    'the corroborated lead exports only as Tier 1.5',
  )

  const { summary, leads } = cliProjection(h.storage, h.runId, withRows)
  assert.deepEqual(summary, {
    findingsTotal: 1,
    confirmedCount: 1,
    judgedCount: 1,
    runtimeEvidencedLeadsCount: 1,
    unverifiedLeadsCount: 3,
    tierCounts: expectedCounts,
  })
  const { tier1Proved: _proved, ...leadTierCounts } = expectedCounts
  assert.deepEqual(
    leads.tierCounts,
    leadTierCounts,
    'leads.json agrees with SARIF and summary.json',
  )
  assert.equal(leads.unverifiedLeadsCount, summary.unverifiedLeadsCount)

  // Without Tier 1, a complete run carrying only Tier 1.5 / 2 / 3 rows never fails CI, even at `failOn: 'low'`.
  h.downgrade(proved)
  const advisoryOnly = exportReportSarif(h.storage, h.runId, undefined, [], {
    includeLeads: true,
  }).log
  assert.deepEqual(advisoryOnly.runs[0]!.properties.tierCounts, {
    tier1Proved: 0,
    tier15Judged: 1,
    tier2RuntimeEvidenced: 1,
    tier3SourceEvidenced: 0,
    tier3Unverified: 3,
    internalInvestigationLeads: 0,
  })
  assert.equal(determineExitCodeFromSarif(advisoryOnly, 'low', 'complete'), 0)
  assert.equal(
    determineExitCodeFromSarif(advisoryOnly, 'low', 'stopped'),
    1,
    'incomplete still exits 1',
  )
  const after = cliProjection(h.storage, h.runId, advisoryOnly).summary
  assert.deepEqual(
    [after.confirmedCount, after.findingsTotal, after.tierCounts],
    [0, 0, advisoryOnly.runs[0]!.properties.tierCounts],
  )
})
