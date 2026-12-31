/**
 * dj-tier-taxonomy-v1 S2 (Rung 1, `<2s`, `$0`, zero internal mocks): SARIF 2.1.0 and CLI `summary.json`
 * tier separation over a real `Store`. One run persists every kind of row:
 *   - Tier 1 Proved: a host-receipt confirmation through the real FindingSink;
 *   - Tier 2 Live Verified: a real `settleTier2Assessment` verdict persisted over a sealed kernel-reject lead;
 *   - Tier 3 Source-Evidenced: a stored-shape `SourceEvidencedVerdict` over a kernel-reject lead;
 *   - internal: a sealed `KernelRejectLead`, an `UnprovedExploreLead` and a finding-backed `needs_review` draft.
 * `exportReportSarif`, `determineExitCodeFromSarif`, `buildCliTierSummary` and `formatReviewedLeadsJson` agree on every
 * count and never show an internal row; `confirmedCount` is Tier 1 only; a `complete` run whose only rows are Tier 2 / 3
 * exits 0 even at `failOn: 'low'`.
 */
import { repoPath } from './helpers/branded-seams.ts'
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { eq } from 'drizzle-orm'
import { CITATION_ROLES } from '../src/server/verify/policy-corroboration/verdict-facts-shared.ts'
import { bothRoles, LIVE_EFFECT } from './helpers/review-offer.ts'
import {
  buildCliTierSummary,
  determineExitCodeFromSarif,
  sarifReportableFindings,
} from '../scripts/lib/cli-exit-code.ts'
import type { Finding } from '../src/domain.ts'
import { mintVerificationLead, type VerificationLead } from '../src/lead.ts'
import {
  buildReviewedLeadsDocument,
  formatReviewedLeadsJson,
  loadRunReviewedLeads,
  type ReviewedLeadsDocument,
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
import { mintSourceEvidence } from './helpers/source-evidence-verdict.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

const VECTOR = 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:L/A:N'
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
    alternateWitnesses: [],
    missingFact: 'victim_canary',
  })
}

/** A row an older build stored for an exchange no round sealed (nothing admits one now): it stays an internal lead. */
function exploreRow(runId: string): VerificationLeadInput {
  return {
    ...{ runId, origin: ORIGIN, operationKey: 'GET /api/orgs/:id/billing' },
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
        steelmanDefense: 'The route might be public.',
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
  /** Downgrade a persisted confirmation to a finding-backed `needs_review` draft (internal). */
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
  const approved = run.candidates.filter(c => run.approved.includes(c.id)).map(c => c.origin)
  const doc = buildReviewedLeadsDocument(
    runId,
    loadRunReviewedLeads(storage, runId, origin => approved.includes(origin)),
  )
  const summary = buildCliTierSummary({
    sarifReportable: sarifReportableFindings(log),
    reviewedTierCounts: doc.tierCounts,
  })
  const leads = JSON.parse(
    formatReviewedLeadsJson(doc, { zdr: false, secrets: [] }),
  ) as ReviewedLeadsDocument
  return { summary, leads }
}

test('SARIF + CLI summary + leads.json: three user-facing tiers, internal leads only counted, only Tier 1 exits 2', async t => {
  const h = await harness(t)
  const proved = h.confirm('/boards/7/view')
  const draft = h.confirm('/inbox/8/view')
  h.downgrade(draft)
  const upsert = (lead: VerificationLead) => h.storage.upsertVerificationLead(rowOf(h.runId, lead))
  const rejected = upsert(kernelRejectLead('/api/notes/{id}', 'kis-internal'))
  const explore = h.storage.upsertVerificationLead(exploreRow(h.runId))
  const judgedLead = kernelRejectLead('/api/claims/{id}', 'kis-judged')
  const judgedRow = upsert(judgedLead)
  h.storage.recordPolicyCorroboratedAssessment(
    h.runId,
    judgedRow,
    judgedVerdict(judgedLead.operationKey),
    {
      ...{ score: 4.3, severity: 'medium', effectDataClass: 'metadata' },
      vector: VECTOR,
    },
  )
  const sourceRow = upsert(kernelRejectLead('/api/admin/purge', 'kis-source'))
  const wireWitness = {
    leadId: sourceRow.id,
    kisSnapshotId: 'kis-source',
    admitClass: 'safety_blocked_destructive',
    rejectCode: 'destructive_probe_refused',
  } as const
  const source = h.storage.recordSourceEvidencedFinding(
    h.runId,
    {
      sourceLeadRef: sourceRow.id,
      origin: ORIGIN,
      method: 'GET',
      pathTemplate: '/api/admin/purge',
      operationKey: 'GET /api/admin/purge',
    },
    mintSourceEvidence(
      { intakeSource: 'kernel_reject_unreviewed', wireWitness },
      'The purge handler checks no role.',
    ),
    'test-model',
    () => false,
  )

  const { log } = exportReportSarif(h.storage, h.runId)
  const expectedCounts = {
    tier1Proved: 1,
    tier2LiveVerified: 1,
    tier3SourceEvidenced: 1,
    internalInvestigationLeads: 2,
  }
  const props = log.runs[0]!.properties
  assert.equal(props.confirmedCount, 1, 'confirmedCount is Tier 1 Proved only')
  assert.equal(props.liveVerifiedCount, 1)
  assert.equal(props.sourceEvidencedCount, 1)
  assert.deepEqual(props.tierCounts, expectedCounts)
  assert.equal(determineExitCodeFromSarif(log, 'low', 'complete'), 2, 'Tier 1 still fails CI')

  const rows = log.runs[0]!.results
  assert.equal(rows.length, 3, 'one row per user-facing tier, none for an internal lead')
  const rowIn = (section: string) => rows.find(r => r.properties.kovo.tierSection === section)!
  const t1 = rowIn('confirmed').properties.kovo
  assert.deepEqual([t1.findingId, t1.exportedTier], [proved.id, 'tier_1_proved'])

  const t2 = rowIn('policy_corroborated')
  assert.ok(t2.message.text.startsWith('[Tier 2 Live Verified — advisory, not confirmed]'))
  const k2 = t2.properties.kovo
  assert.deepEqual(
    [t2.kind, t2.level, k2.tier, k2.exportedTier, k2.countsTowardConfirmed, k2.ciExitPolicy],
    ['review', 'none', 'judged', 'tier_2_live_verified', false, 0],
  )

  assert.deepEqual([k2.cvssScore, k2.cvssVector, k2.calibratedSeverity], [4.3, VECTOR, 'medium'])

  const t3 = rowIn('source_evidenced')
  assert.equal(t3.ruleId, 'KOVO-SOURCE-EVIDENCED')
  assert.equal(log.runs[0]!.tool.driver.rules[t3.ruleIndex]!.id, t3.ruleId)
  assert.ok(t3.message.text.startsWith('[Tier 3 Source-Evidenced — advisory, not wire-proven]'))
  const k3 = t3.properties.kovo
  assert.deepEqual(
    [t3.kind, t3.level, k3.exportedTier, k3.wireProven, k3.runtimeConfirmed, k3.ciExitPolicy],
    ['review', 'none', 'tier_3_source_evidenced', false, false, 0],
  )
  assert.equal(k3.sourceFindingId, source.id)
  assert.doesNotMatch(JSON.stringify(t3), /cvss|severity/i, 'Tier 3 is unrated')
  assert.deepEqual(k3.wireWitness, wireWitness)
  assert.deepEqual(t3.locations, [
    {
      physicalLocation: {
        artifactLocation: { uri: 'src/routes/webhooks.ts' },
        region: { startLine: 42, endLine: 68 },
      },
    },
  ])
  // The retired Tier 1.5 label and machine token never ship.
  const sarifText = JSON.stringify(log)
  assert.doesNotMatch(
    sarifText,
    /Tier 1\.5|tier_1_5_judged|tier_2_runtime_evidenced|tier_3_unverified/,
  )

  const { summary, leads } = cliProjection(h.storage, h.runId, log)
  assert.deepEqual(summary, {
    findingsTotal: 1,
    confirmedCount: 1,
    liveVerifiedCount: 1,
    sourceEvidencedCount: 1,
    tierCounts: expectedCounts,
  })
  const { tier1Proved: _proved, ...leadTierCounts } = expectedCounts
  assert.deepEqual(
    leads.tierCounts,
    leadTierCounts,
    'leads.json agrees with SARIF and summary.json',
  )
  for (const [surface, text] of [
    ['SARIF', sarifText],
    ['leads.json', JSON.stringify(leads)],
  ] as const)
    for (const internal of [rejected.id, explore.id, draft.id, 'KOVO-LEAD-', 'explore_unproved'])
      assert.equal(text.includes(internal), false, `${surface} shows internal ${internal}`)

  // Without Tier 1, a complete run carrying only Tier 2 / 3 rows never fails CI, even at `failOn: 'low'`.
  h.downgrade(proved)
  const advisoryOnly = exportReportSarif(h.storage, h.runId).log
  assert.equal(determineExitCodeFromSarif(advisoryOnly, 'low', 'complete'), 0)
  assert.equal(
    determineExitCodeFromSarif(advisoryOnly, 'low', 'stopped'),
    1,
    'incomplete still exits 1',
  )
  const after = cliProjection(h.storage, h.runId, advisoryOnly).summary
  assert.deepEqual(
    [after.confirmedCount, after.findingsTotal, after.tierCounts],
    [0, 0, { ...expectedCounts, tier1Proved: 0 }],
  )
  assert.deepEqual(advisoryOnly.runs[0]!.properties.tierCounts, after.tierCounts)

  // An operator dismissal takes the Tier 3 row out of every export; its lead does not resurface as internal.
  h.storage.dismissSourceEvidencedFinding(h.runId, source.id, null)
  const dismissed = exportReportSarif(h.storage, h.runId).log
  assert.deepEqual(dismissed.runs[0]!.properties.tierCounts, {
    ...expectedCounts,
    tier1Proved: 0,
    tier3SourceEvidenced: 0,
  })
})
