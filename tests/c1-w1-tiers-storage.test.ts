/**
 * Unified three-tier taxonomy (Rung 1, `<5s`, `$0`, zero internal mocks) over a real `Store`:
 *   - `ExportedTier` has three members and Tiers 2 / 3 are compile-time locked to CI exit 0, never confirmed;
 *   - an unreviewed lead, even a sealed one, only ever has an `InternalLeadCustody` and an internal count;
 *   - rows recorded before the `exported_tier` column (or in a read-only pre-upgrade store) export as Tier 2;
 *   - seam `loadRunReviewedLeads` -> SARIF / `leads.json` / `summary.json` / RPC agree, and Tier 2 / 3 alone exit 0.
 */
import { repoPath } from './helpers/branded-seams.ts'
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { test, type TestContext } from 'node:test'
import {
  buildCliTierSummary,
  determineExitCodeFromSarif,
  sarifReportableFindings,
} from '../scripts/lib/cli-exit-code.ts'
import {
  exportedTierSpec,
  internalLeadCustodyOf,
  normalizeLegacyExportedTier,
  type ExportedTier,
  type ExportedTierSpec,
  type InternalLeadCustody,
} from '../src/lead.ts'
import { createActionContext } from '../src/server/app/action-context.ts'
import {
  buildReviewedLeadsDocument,
  loadRunReviewedLeads,
} from '../src/server/app/export/leads-export.ts'
import { leadsRpc } from '../src/server/app/rpc/leads.ts'
import { exportReportSarif } from '../src/server/sarif-export.ts'
import { Store } from '../src/server/store.ts'
import { CITATION_ROLES } from '../src/server/verify/policy-corroboration/verdict-facts-shared.ts'
import {
  settleTier2Assessment,
  type JudgedAssessment,
} from '../src/server/verify/policy-corroboration/verdict.ts'
import { LIVE_EFFECT } from './helpers/review-offer.ts'
import { mintSourceEvidence } from './helpers/source-evidence-verdict.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

const ORIGIN = 'http://127.0.0.1:4317'

type AdvisorySpec = Exclude<ExportedTierSpec, { tier: 'tier_1_proved' }>

/** Compile-time locks (`tsc`): never called. */
export function typeLocks(advisory: AdvisorySpec, custody: InternalLeadCustody): void {
  const exit: 0 = advisory.ciExitPolicy
  const counts: false = advisory.countsTowardConfirmed
  // @ts-expect-error An advisory tier never carries a failing CI exit policy.
  const failing: AdvisorySpec['ciExitPolicy'] = 2
  // @ts-expect-error An advisory tier never counts toward confirmed findings.
  const confirmed: AdvisorySpec['countsTowardConfirmed'] = true
  // @ts-expect-error An unreviewed lead's custody is never an exported tier.
  const promoted: ExportedTier = custody
  // @ts-expect-error The retired judged token is not an exported tier.
  const retired: ExportedTier = 'tier_1_5_judged'
  void [exit, counts, failing, confirmed, promoted, retired]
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
        platformGlobalAuthority: 'none',
        executedBranchData: 'tenant_private_or_state_change',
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
        citations: CITATION_ROLES.map(role => ({
          path: 'src/notes.ts',
          startLine: 3,
          endLine: 9,
          role,
        })),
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

/** One run with sealed + explore leads nobody reviewed, one Tier 2 row and one Tier 3 row. */
async function harness(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-c1-w1-'))
  const opened: Store[] = []
  const open = (options: { readOnly?: boolean } = {}): Store => {
    const store = new Store(dir, options)
    opened.push(store)
    return store
  }
  t.after(() => {
    for (const store of opened) store.close()
    rmSync(dir, { recursive: true, force: true })
  })
  const storage = open()
  const { run } = await setupApprovedRun(storage, { seeds: [ORIGIN] })
  const lead = (path: string, sealed: boolean) =>
    storage.upsertVerificationLead({
      runId: run.id,
      origin: ORIGIN,
      operationKey: `PUT ${path}`,
      vulnClass: 'idor',
      oracle: 'cross_tenant_write',
      method: 'PUT',
      pathTemplate: path,
      rejectCode: sealed ? 'missing_victim_canary' : null,
      admitClass: sealed ? 'premise_gap' : 'explore_unproved',
      witnessKind: 'wire_probe_2xx',
      exchangeIds: [`bx-${path}`],
      kisSnapshotId: sealed ? `kis-${path}` : null,
      missingFact: null,
    })
  const sealed = lead('/api/items/{id}', true)
  const explore = lead('/api/tags/{id}', false)
  const reviewed = lead('/api/notes/{id}', true)
  const verdict = judgedVerdict(reviewed.operationKey)
  const assessment = storage.recordPolicyCorroboratedAssessment(run.id, reviewed, verdict, GRADE)
  storage.recordSourceEvidencedFinding(
    run.id,
    {
      sourceLeadRef: 'board-1',
      origin: ORIGIN,
      method: 'POST',
      pathTemplate: '/api/hooks',
      operationKey: 'POST /api/hooks',
    },
    mintSourceEvidence({ intakeSource: 'board_lead', wireWitness: null }, 'No signature check.'),
    'test-model',
    () => false,
  )
  /** Run raw SQL on the closed store file. */
  const alter = (sql: string) => {
    for (const store of opened.splice(0)) store.close()
    const db = new DatabaseSync(join(dir, 'kovo.sqlite'))
    try {
      db.exec(sql)
    } finally {
      db.close()
    }
  }
  return { storage, open, alter, runId: run.id, sealed, explore, reviewed, verdict, assessment }
}

const GRADE = {
  score: 4.3,
  severity: 'medium',
  effectDataClass: 'metadata',
  vector: 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:L/A:N',
} as const
/** `GRADE` as every surface shows it. */
const SHOWN = {
  cvssScore: 4.3,
  cvssVector: GRADE.vector,
  calibratedSeverity: 'medium',
  effectDataClass: 'metadata',
}
const GRADE_COLUMNS = ['effect_data_class', 'cvss_score', 'cvss_vector', 'calibrated_severity']
const COUNTS = { tier2LiveVerified: 1, tier3SourceEvidenced: 1, internalInvestigationLeads: 2 }
const exportOf = (store: Store, runId: string) =>
  buildReviewedLeadsDocument(
    runId,
    loadRunReviewedLeads(store, runId, () => true),
  )

test('ExportedTier: three tiers; Tiers 2 and 3 are advisory with CI exit policy 0', () => {
  const tiers = {
    tier_1_proved: true,
    tier_2_live_verified: false,
    tier_3_source_evidenced: false,
  } as const satisfies Record<ExportedTier, boolean>
  for (const [tier, counts] of Object.entries(tiers) as [ExportedTier, boolean][]) {
    const spec = exportedTierSpec(tier)
    assert.deepEqual(
      [spec.tier, spec.countsTowardConfirmed, spec.defaultCiBlocking, spec.runtimeConfirmed],
      [tier, counts, counts, counts],
    )
    if (spec.tier !== 'tier_1_proved') assert.equal(spec.ciExitPolicy, 0)
  }
})

test('normalizeLegacyExportedTier: the judged token is Tier 2; the unreviewed lead tokens never reach a tier', () => {
  for (const tier of ['tier_1_proved', 'tier_2_live_verified', 'tier_3_source_evidenced'])
    assert.deepEqual(normalizeLegacyExportedTier(tier), { kind: 'exported_tier', tier })
  assert.deepEqual(normalizeLegacyExportedTier('tier_1_5_judged'), {
    kind: 'exported_tier',
    tier: 'tier_2_live_verified',
  })
  assert.deepEqual(normalizeLegacyExportedTier('tier_2_runtime_evidenced'), {
    kind: 'internal_lead',
    custody: 'kis_sealed',
  })
  assert.deepEqual(normalizeLegacyExportedTier('tier_3_unverified'), {
    kind: 'internal_lead',
    custody: 'unsealed_explore',
  })
  for (const token of ['', 'judged', 'constructor'])
    assert.deepEqual(normalizeLegacyExportedTier(token), { kind: 'unknown', token })
})

test('unreviewed leads stay internal; every surface agrees; Tier 2 / 3 rows alone exit 0', async t => {
  const h = await harness(t)
  assert.equal(internalLeadCustodyOf(h.sealed), 'kis_sealed')
  assert.equal(internalLeadCustodyOf(h.explore), 'unsealed_explore')

  const doc = exportOf(h.storage, h.runId)
  assert.equal(doc.schema, 'kovo.reviewed-leads/v2')
  assert.deepEqual(doc.tierCounts, COUNTS)
  assert.deepEqual(
    doc.judgedAssessments.map(a => [a.tier, a.leadId]),
    [['tier_2_live_verified', h.reviewed.id]],
  )
  const text = JSON.stringify(doc)
  for (const lead of [h.sealed, h.explore]) assert.equal(text.includes(lead.id), false)

  const { log } = exportReportSarif(h.storage, h.runId)
  const props = log.runs[0]!.properties
  assert.deepEqual(props.tierCounts, { tier1Proved: 0, ...COUNTS })
  assert.equal(props.liveVerifiedCount, 1)
  assert.deepEqual(log.runs[0]!.results.map(r => r.properties.kovo.exportedTier).sort(), [
    'tier_2_live_verified',
    'tier_3_source_evidenced',
  ])
  for (const failOn of ['low', 'critical'] as const)
    assert.equal(determineExitCodeFromSarif(log, failOn, 'complete'), 0)
  const summary = buildCliTierSummary({
    sarifReportable: sarifReportableFindings(log),
    reviewedTierCounts: doc.tierCounts,
  })
  assert.deepEqual(summary, {
    findingsTotal: 0,
    confirmedCount: 0,
    liveVerifiedCount: 1,
    sourceEvidencedCount: 1,
    tierCounts: { tier1Proved: 0, ...COUNTS },
  })

  const ctx = createActionContext({ store: () => h.storage })
  const rpc = leadsRpc.listVerificationLeads(ctx, { runId: h.runId, includeInternal: true })
  assert.deepEqual(rpc.tierCounts, COUNTS)
  assert.deepEqual(
    rpc.internalLeads?.map(l => [l.leadId, l.custody, 'tier' in l]),
    [
      [h.sealed.id, 'kis_sealed', false],
      [h.explore.id, 'unsealed_explore', false],
    ],
  )
})

test('pre-upgrade store: a read-only snapshot and an upgraded store both export Tier 2', async t => {
  const h = await harness(t)
  h.alter('ALTER TABLE policy_corroborated_assessments DROP COLUMN exported_tier')

  const snapshot = h.open({ readOnly: true })
  assert.deepEqual(exportOf(snapshot, h.runId).tierCounts, COUNTS)
  const [old] = snapshot.listPolicyCorroboratedAssessmentsForRun(h.runId)
  assert.deepEqual(old, h.assessment, 'the whole row reads as it was recorded')

  h.alter('SELECT 1') // closes the snapshot
  const upgraded = h.open()
  const tokenOf = () =>
    upgraded.client
      .prepare('SELECT exported_tier AS token FROM policy_corroborated_assessments')
      .all()
      .map(r => r.token)
  assert.deepEqual(tokenOf(), [null], 'the reopened store regains the column, unfilled')
  const replayed = upgraded.recordPolicyCorroboratedAssessment(h.runId, h.reviewed, h.verdict, null)
  assert.deepEqual(replayed, h.assessment, 'a replayed close returns the first row')
  assert.deepEqual(tokenOf(), [null], 'and does not restamp it')
})

test('a recorded token that is not Tier 2 fails closed; the retired judged token still reads', async t => {
  const h = await harness(t)
  const stamp = (token: string) =>
    h.storage.client
      .prepare('UPDATE policy_corroborated_assessments SET exported_tier = ?')
      .run(token)
  const read = () => h.storage.listPolicyCorroboratedAssessmentsForRun(h.runId)
  assert.equal(read()[0]!.exportedTier, 'tier_2_live_verified')
  stamp('tier_1_5_judged')
  assert.equal(read()[0]!.exportedTier, 'tier_2_live_verified')
  for (const token of ['tier_2_runtime_evidenced', 'tier_1_proved', 'bogus']) {
    stamp(token)
    assert.throws(read, /records exported tier/)
  }
})

test('the CVSS grade reads back as recorded on every surface, and Tier 3 carries none', async t => {
  const h = await harness(t)
  assert.deepEqual(h.assessment.grade, SHOWN)
  assert.equal(h.assessment.ciExitPolicy, 0)
  const doc = exportOf(h.storage, h.runId)
  const rpc = leadsRpc.listVerificationLeads(createActionContext({ store: () => h.storage }), {
    runId: h.runId,
  })
  const { log } = exportReportSarif(h.storage, h.runId)
  const rowOf = (tier: string) =>
    log.runs[0]!.results.find(r => r.properties.kovo.exportedTier === tier)!
  const judged = rowOf('tier_2_live_verified')
  for (const row of [doc.judgedAssessments[0]!, rpc.judgedAssessments[0]!, judged.properties.kovo])
    assert.partialDeepStrictEqual(row, {
      ...SHOWN,
      ...{ runtimeConfirmed: false, countsTowardConfirmed: false, ciExitPolicy: 0 },
    })
  assert.deepEqual([judged.kind, judged.level], ['review', 'none'])
  assert.equal(JSON.stringify(log).includes('security-severity'), false, 'no scanner gate reads it')
  for (const unrated of [
    doc.sourceEvidencedFindings,
    rpc.sourceEvidencedFindings,
    rowOf('tier_3_source_evidenced'),
  ])
    assert.doesNotMatch(JSON.stringify(unrated), /cvss|severity|effectDataClass/i)
})

test('a store without the grade columns reads the row ungraded; reopened, it is not regraded', async t => {
  const h = await harness(t)
  h.alter(
    GRADE_COLUMNS.map(c => `ALTER TABLE policy_corroborated_assessments DROP COLUMN ${c};`).join(
      '',
    ),
  )
  const read = (store: Store) => store.listPolicyCorroboratedAssessmentsForRun(h.runId)
  const ungraded = [{ ...h.assessment, grade: null }]
  const snapshot = h.open({ readOnly: true })
  assert.deepEqual(read(snapshot), ungraded)
  const [exported] = exportOf(snapshot, h.runId).judgedAssessments
  assert.deepEqual([exported!.cvssScore, exported!.calibratedSeverity], [null, null])
  h.alter('SELECT 1') // closes the snapshot
  const upgraded = h.open()
  upgraded.recordPolicyCorroboratedAssessment(h.runId, h.reviewed, h.verdict, GRADE)
  assert.deepEqual(read(upgraded), ungraded, 'a replayed close keeps the first row')
})

test('a partial grade, or a band its score does not have, fails closed', async t => {
  const h = await harness(t)
  for (const [column, value] of [
    ['cvss_vector', null],
    ['calibrated_severity', 'critical'],
    ['effect_data_class', 'public'],
  ] as const) {
    const set = h.storage.client.prepare(`UPDATE policy_corroborated_assessments SET ${column} = ?`)
    const [was] = h.storage.client
      .prepare(`SELECT ${column} AS v FROM policy_corroborated_assessments`)
      .all()
    set.run(value)
    assert.throws(() => h.storage.listPolicyCorroboratedAssessmentsForRun(h.runId), {
      code: 'invariant.policy_corroborated_grade',
    })
    set.run(was!.v as string)
  }
  assert.deepEqual(h.storage.listPolicyCorroboratedAssessmentsForRun(h.runId), [h.assessment])
})
