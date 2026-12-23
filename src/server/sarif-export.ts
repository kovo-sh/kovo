/**
 * SARIF 2.1.0 export facade. Shapes, rule taxonomy, redaction, composite code flows, per-finding
 * and coverage results, and store readers live in `app/export/sarif-export-*.ts`; this module keeps
 * the public entry points (and the composite normalizer shared with Markdown export).
 */
import { and, desc, eq } from 'drizzle-orm'
import type { Finding } from '../domain.ts'
import { projectRunFindings } from '../findings-view.ts'
import { classifyLeadExportTier, type ExportedTierCounts } from '../lead.ts'
import { assertNever } from '../shared/run-status.ts'
import type { CompositeProofReceipt } from './composite-receipt.ts'
import {
  buildPortableCompositeReceiptRecord,
  extractStoreCompositeReceipts,
  isPortableCompositeReceiptRecord,
  loadRetestCompositeArtifacts,
} from './receipt-export.ts'
import type {
  CompositeReceiptExportInput,
  PortableCompositeReceiptRecord,
} from './receipt-export.ts'
import type { NamedSecret } from './redact.ts'
import { brokerExchanges, facts as factsTable, findings as findingsTable, replaySpecs, reports, retestRuns } from './storage/schema.ts'
import type { Store } from './store.ts'
import { buildCompositeCodeFlows } from './app/export/sarif-export-code-flows.ts'
import { loadExportRedactionPolicy } from './app/export/export-redaction-policy.ts'
import { selectStoredLeads, selectUnverifiedLeads } from './app/export/leads-export.ts'
import { buildCoverageSarifResult } from './app/export/sarif-export-coverage.ts'
import { buildPolicyCorroboratedSarifResult } from './app/export/sarif-export-judged.ts'
import { redactDeep } from './app/export/sarif-export-redact.ts'
import {
  buildFindingSarifResult,
  buildReviewLeadSarifResult,
  buildStoredReviewLeadSarifResult,
} from './app/export/sarif-export-results.ts'
import type { SarifResultContext } from './app/export/sarif-export-results.ts'
import {
  hydrateFindingsForSarif,
  readCoverageEntriesFromStore,
  readPatchProposalsFromStore,
} from './app/export/sarif-export-store.ts'
import type {
  ExportReportSarifOptions,
  SarifBuildInput,
  SarifCodeFlow,
  SarifCodeFlowOptions,
  SarifCompositeReceiptInput,
  SarifLog,
  SarifPatchInput,
  SarifReportingDescriptor,
  SarifResult,
} from './app/export/sarif-export-types.ts'

export type {
  ExportReportSarifOptions,
  SarifArtifactChange,
  SarifArtifactLocation,
  SarifBuildInput,
  SarifCodeFlow,
  SarifCodeFlowOptions,
  SarifCodeLocation,
  SarifCompositeReceiptInput,
  SarifCoverageInput,
  SarifFindingInput,
  SarifFix,
  SarifLocation,
  SarifLog,
  SarifPatchInput,
  SarifRegion,
  SarifReportingDescriptor,
  SarifResult,
  SarifRun,
  SarifSuppression,
  SarifThreadFlow,
  SarifThreadFlowLocation,
} from './app/export/sarif-export-types.ts'
export { canonicalRuleId } from './app/export/sarif-export-rules.ts'

function normalizeCompositeForSarif(
  item: SarifCompositeReceiptInput,
  secrets: readonly NamedSecret[],
  zdr: boolean,
): PortableCompositeReceiptRecord {
  if (isPortableCompositeReceiptRecord(item)) {
    return item
  }
  const input: CompositeReceiptExportInput = 'receipt' in item && 'hops' in item.receipt
    ? item
    : { receipt: item as CompositeProofReceipt }
  return buildPortableCompositeReceiptRecord(input, { secrets, zdr })
}

/**
 * Convert one or more `CompositeProofReceipt` DAGs into OASIS SARIF 2.1.0 `codeFlows` /
 * `threadFlows` with topologically ordered hop locations (surface + route + causal binding kind)
 * and zero secret leakage.
 */
export function compositeReceiptsToSarifCodeFlows(
  receiptOrReceipts: SarifCompositeReceiptInput | readonly SarifCompositeReceiptInput[],
  options: SarifCodeFlowOptions = {},
): SarifCodeFlow[] {
  const items = Array.isArray(receiptOrReceipts)
    ? receiptOrReceipts as readonly SarifCompositeReceiptInput[]
    : [receiptOrReceipts as SarifCompositeReceiptInput]
  if (items.length === 0) return []

  const secrets = options.secrets ?? []
  const zdr = options.zdr === true
  return buildCompositeCodeFlows(items, raw => normalizeCompositeForSarif(raw, secrets, zdr), secrets, zdr)
}

export function buildSarifLog(input: SarifBuildInput): SarifLog {
  const secrets = input.secrets ?? []
  const zdr = input.zdr === true
  const approved = new Set(input.approvedOrigins)
  const rules: SarifReportingDescriptor[] = []
  const ruleIndexById = new Map<string, number>()

  function ensureRule(
    id: string,
    factory: () => SarifReportingDescriptor,
  ): number {
    const existing = ruleIndexById.get(id)
    if (existing !== undefined) return existing
    const idx = rules.length
    rules.push(factory())
    ruleIndexById.set(id, idx)
    return idx
  }

  const patchesByFinding = new Map<string, SarifPatchInput[]>()
  for (const patch of input.patches ?? []) {
    if (patch.status !== 'approved') continue
    const arr = patchesByFinding.get(patch.findingId) ?? []
    arr.push(patch)
    patchesByFinding.set(patch.findingId, arr)
  }

  const compositeByFinding = new Map<string, PortableCompositeReceiptRecord[]>()
  for (const rawComp of input.compositeReceipts ?? []) {
    const normalized = normalizeCompositeForSarif(rawComp, secrets, zdr)
    if (normalized.hops.some(h => !approved.has(h.origin))) continue
    if (!normalized.findingId) continue
    const arr = compositeByFinding.get(normalized.findingId) ?? []
    if (!arr.some(existing => existing.chainId === normalized.chainId)) {
      arr.push(normalized)
      compositeByFinding.set(normalized.findingId, arr)
    }
  }

  const results: SarifResult[] = []

  // Single terminal findings projection shared across headline, report, Markdown, SARIF & receipts.
  const view = projectRunFindings(input.findings, {
    approvedOrigins: approved,
    ...(input.provenanceAllowedOrigins ? { provenanceAllowedOrigins: input.provenanceAllowedOrigins } : {}),
    ...(input.taintedFactIds ? { taintedFactIds: input.taintedFactIds } : {}),
  })
  const supersededExcludedCount = view.counts.byExclusion.superseded ?? 0

  let confirmedCount = 0
  let staticAdvisoryCount = 0
  let suppressedCount = 0

  const resultContext: SarifResultContext = {
    secrets,
    approved,
    rules,
    ensureRule,
    patchesByFinding,
    compositeByFinding,
    normalize: raw => normalizeCompositeForSarif(raw, secrets, zdr),
    toCodeFlows: records => compositeReceiptsToSarifCodeFlows(records, { secrets, zdr }),
    ...(input.approvedExchangeIds ? { approvedExchangeIds: input.approvedExchangeIds } : {}),
    ...(input.replaySpecShaById ? { replaySpecShaById: input.replaySpecShaById } : {}),
  }

  const emitEntries = [
    ...view.reportable.map(projected => ({ projected, suppressed: false })),
    ...view.suppressedReportable.map(projected => ({ projected, suppressed: true })),
  ]

  for (const { projected, suppressed } of emitEntries) {
    const isStaticVerified = projected.preSuppressionDisposition === 'advisory'
    if (suppressed) {
      suppressedCount += 1
    } else if (isStaticVerified) {
      staticAdvisoryCount += 1
    } else {
      confirmedCount += 1
    }
    results.push(buildFindingSarifResult(resultContext, projected, suppressed, isStaticVerified))
  }

  // c111 Tier 1.5 Judged (`policy_corroborated`): advisory `review` rows, in scope, one per lead; never counted as
  // confirmed and never an exit code. A corroborated lead leaves the Tier 2 / Tier 3 stored-lead rows below.
  const judgedLeadIds = new Set<string>()
  for (const assessment of input.policyCorroborated ?? []) {
    if (judgedLeadIds.has(assessment.leadId) || !approved.has(assessment.origin)) continue
    judgedLeadIds.add(assessment.leadId)
    results.push(buildPolicyCorroboratedSarifResult(resultContext, assessment))
  }

  // Unverified leads never become `fail` rows. Default: metadata count only (results are
  // byte-identical regardless of lead volume); opt-in emits disjoint `review`/`none` rows.
  const unverifiedLeads = selectUnverifiedLeads(view.unverified)
  const leadExport = input.leads ?? { kind: 'count_only' }
  // Live (unsuperseded, undismissed), in-scope, not-Judged stored leads, each once: the Tier 2 / Tier 3 split source.
  const seenLeadIds = new Set<string>()
  const liveStoredLeads = selectStoredLeads(leadExport.storedLeads ?? []).filter(stored => {
    if (seenLeadIds.has(stored.id) || judgedLeadIds.has(stored.id) || !approved.has(stored.origin)) return false
    seenLeadIds.add(stored.id)
    return true
  })
  const tier2RuntimeEvidenced = liveStoredLeads.filter(
    stored => classifyLeadExportTier(stored) === 'tier_2_runtime_evidenced',
  ).length
  let storedLeadsIncluded = 0
  switch (leadExport.kind) {
    case 'count_only':
      break
    case 'review_rows': {
      for (const lead of unverifiedLeads) results.push(buildReviewLeadSarifResult(resultContext, lead))
      for (const stored of liveStoredLeads) results.push(buildStoredReviewLeadSarifResult(resultContext, stored))
      storedLeadsIncluded = liveStoredLeads.length
      break
    }
    default:
      assertNever(leadExport, 'SarifLeadExport')
  }

  // Emit coverage_entries as non-failing SARIF rows (pass / notApplicable / open for needs_follow_up).
  for (const cov of input.coverageEntries ?? []) {
    if (!approved.has(cov.origin)) continue
    results.push(buildCoverageSarifResult(cov, ensureRule, secrets))
  }

  const log: SarifLog = {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'Kovo',
            fullName: 'Kovo v3 Defensive Security Platform',
            semanticVersion: '3.0.0',
            informationUri: 'https://github.com/kovo-sec/kovo',
            rules,
          },
        },
        invocations: [
          {
            executionSuccessful: input.executionSuccessful ?? true,
            endTimeUtc: input.generatedAtIso ?? new Date().toISOString(),
          },
        ],
        results,
        properties: {
          runId: input.runId,
          reportVersion: input.reportVersion,
          goal: input.goal,
          capabilityTier: input.capabilityTier,
          scopeRevision: input.scopeRevision,
          goalRevision: input.goalRevision,
          approvedScope: [...approved],
          confirmedCount,
          staticAdvisoryCount,
          reportableCount: confirmedCount + staticAdvisoryCount,
          suppressedCount,
          supersededExcludedCount,
          excludedCount: view.counts.excluded,
          unverifiedLeadsCount: unverifiedLeads.length,
          policyCorroboratedCount: judgedLeadIds.size,
          runtimeEvidencedLeadsCount: tier2RuntimeEvidenced,
          tierCounts: {
            tier1Proved: confirmedCount,
            tier15Judged: judgedLeadIds.size,
            tier2RuntimeEvidenced,
            // No reviewed Tier 3 row reaches SARIF yet, and every stored lead is still user-facing.
            tier3SourceEvidenced: 0,
            tier3Unverified: unverifiedLeads.length + liveStoredLeads.length - tier2RuntimeEvidenced,
            internalInvestigationLeads: 0,
          } satisfies ExportedTierCounts,
          ...(leadExport.kind === 'review_rows'
            ? { unverifiedLeadsIncluded: true, storedVerificationLeadsIncluded: storedLeadsIncluded }
            : {}),
        },
      },
    ],
  }

  return redactDeep(log, secrets, zdr)
}

export function exportReportSarif(
  storage: Store,
  runId: string,
  reportId?: string,
  extraSecrets: readonly NamedSecret[] = [],
  options: ExportReportSarifOptions = {},
): { filename: string; content: string; log: SarifLog } {
  const run = storage.run(runId)
  const report = reportId
    ? storage.db.select().from(reports).where(and(eq(reports.runId, run.id), eq(reports.id, reportId))).get()
    : storage.db.select().from(reports).where(eq(reports.runId, run.id)).orderBy(desc(reports.version)).limit(1).get()

  if (reportId && !report) {
    throw new Error('Report version not found.')
  }

  // Gather ALL registered secrets (personas + model provider API keys + extraSecrets) so zero secrets leak.
  // Fail closed on a keyring that failed to LOAD; ZDR resolves from `KOVO_ZDR_MODE` when the caller leaves it unset.
  const policy = loadExportRedactionPolicy(storage, run, {
    zdr: options.zdr,
    extraSecrets,
    context: 'SARIF export',
  })

  const approvedOrigins = report
    ? report.body.scope.map(asset => asset.origin)
    : run.candidates.filter(c => run.approved.includes(c.id)).map(c => c.origin)
  const approvedSet = new Set(approvedOrigins)

  const goalRevision = report ? report.body.goalRevision : run.goalRevision
  const scopeRevision = report ? report.body.scopeRevision : run.scopeRevision
  const reportVersion = report ? report.version : 0

  const baseFindings: Finding[] = report
    ? report.body.findings
    : storage.db
      .select()
      .from(findingsTable)
      .where(and(eq(findingsTable.runId, run.id), eq(findingsTable.goalRevision, goalRevision)))
      .all()
      .map(row => row.finding)

  const specRows = storage.db.select().from(replaySpecs).where(eq(replaySpecs.runId, run.id)).all()
  const enrichedFindings = hydrateFindingsForSarif(storage, run.id, baseFindings, specRows)
  const taintedFactIds = (!report || scopeRevision === run.scopeRevision)
    ? storage.db
        .select({ id: factsTable.id })
        .from(factsTable)
        .where(and(eq(factsTable.runId, run.id), eq(factsTable.tainted, true)))
        .all()
        .map(f => f.id)
    : []
  const provenanceAllowedOrigins = [...(run.authOrigins ?? []), ...(run.assetOrigins ?? [])]
  const retestRows = storage.db.select().from(retestRuns)
    .where(eq(retestRuns.runId, run.id))
    .orderBy(desc(retestRuns.createdAt))
    .all()
  const replaySpecShaById = new Map<string, string>()
  for (const specRow of specRows) {
    replaySpecShaById.set(specRow.id, specRow.specSha256)
  }

  const findingsMetaById = new Map(
    enrichedFindings.map(f => [f.id, { title: f.title, severity: f.severity, cwe: f.cwe ?? null }]),
  )
  const compositeReceipts: SarifCompositeReceiptInput[] = [
    // Structured retest artifacts carry `patchBrokeHopId`/`compositeVerdict`; parity with Markdown + receipt bundle.
    ...extractStoreCompositeReceipts(specRows, retestRows, findingsMetaById, loadRetestCompositeArtifacts(storage, run.id, retestRows)),
    ...(options.compositeReceipts ?? []),
  ]

  const approvedExchangeIds = new Set<string>()
  for (const ex of storage.db.select().from(brokerExchanges).where(eq(brokerExchanges.runId, run.id)).all()) {
    if (ex.scopeRevision > scopeRevision) continue
    const allOrigins = [ex.origin, ex.finalOrigin, ...ex.redirectOrigins]
    if (allOrigins.every(o => approvedSet.has(o))) {
      approvedExchangeIds.add(ex.id)
    }
  }

  const covEntries = readCoverageEntriesFromStore(storage, run.id, goalRevision)
  const patches = readPatchProposalsFromStore(storage, run.id)

  const log = buildSarifLog({
    runId: run.id,
    reportVersion,
    goal: report ? report.body.goal : run.goal,
    capabilityTier: report ? report.body.capabilityTier : run.capabilityTier,
    scopeRevision,
    goalRevision,
    approvedOrigins,
    ...(provenanceAllowedOrigins.length > 0 ? { provenanceAllowedOrigins } : {}),
    ...(taintedFactIds.length > 0 ? { taintedFactIds } : {}),
    findings: enrichedFindings,
    coverageEntries: covEntries,
    patches,
    ...(compositeReceipts.length > 0 ? { compositeReceipts } : {}),
    replaySpecShaById,
    approvedExchangeIds,
    executionSuccessful: run.status !== 'failed',
    generatedAtIso: new Date(report ? report.createdAt : Date.now()).toISOString(),
    secrets: policy.secrets,
    zdr: policy.zdr,
    policyCorroborated: storage.listPolicyCorroboratedAssessmentsForRun(run.id),
    // Stored `verification_leads` rows, read once: review rows only on opt-in; `tierCounts` either way.
    leads: {
      kind: options.includeLeads === true ? 'review_rows' : 'count_only',
      storedLeads: storage.listVerificationLeadsForRun(run.id),
    },
  })

  // `buildSarifLog` already redacted every structured leaf/key under `policy` (verified fix code kept byte-identical);
  // serialization is the last step, never followed by a text-level pass that could corrupt code or JSON escaping.
  return {
    filename: `kovo-report-${run.id.slice(0, 8)}-v${reportVersion}.sarif.json`,
    content: JSON.stringify(log, null, 2) + '\n',
    log,
  }
}
