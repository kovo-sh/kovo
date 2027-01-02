import { and, eq } from 'drizzle-orm'
import type { Finding, ReportBody } from '../domain.ts'
import { unfinishedNote } from '../shared/unfinished-checks.ts'
import {
  capabilityTierLabel,
  checkLabels,
  owaspCategoryTitles,
  owaspStatusLabels,
  reportEvidenceSource,
  retestVerdictLabels,
} from '../report-summary.ts'
import { buildCoverageGapReport } from './app/export/coverage-gaps/coverage-gaps.ts'
import type { CoverageGapReport } from './app/export/coverage-gaps/coverage-gaps.ts'
import type { CompositeProofReceipt } from './core/receipts/receipt-schemas.ts'
import {
  buildPortableCompositeReceiptRecord,
  exportRunReceiptBundle,
  extractStoreCompositeReceipts,
  isPortableCompositeReceiptRecord,
  loadRetestCompositeArtifacts,
} from './receipt-export.ts'
import type {
  CompositeReceiptExportInput,
  PortableCompositeReceiptRecord,
} from './receipt-export.ts'
import { redactExportText } from './redact.ts'
import type { NamedSecret } from './redact.ts'
import { reports } from './storage/schema.ts'
import { updateReportBody } from './storage/store-reports.ts'
import type { Store } from './store.ts'
import {
  appendCoverageAndEvidenceSections,
  appendRemediationSections,
  restoreHashedEvidenceBlocks,
  restoreVerifiedPatchDiffs,
} from './app/export/report-export-appendix.ts'
import { loadExportRedactionPolicy } from './app/export/export-redaction-policy.ts'
import {
  renderCompositeChainMarkdown,
  renderUndecodableCompositesMarkdown,
  renderUnreadableRetestArtifactsMarkdown,
} from './app/export/report-export-composite.ts'
import { loadReportExportContext, projectReportFindingsView } from './app/export/report-export-context.ts'
import type { ReportExportContext, ReportFindingsView } from './app/export/report-export-context.ts'
import { createReportEvidenceRegistry } from './app/export/report-export-evidence.ts'
import { filterCoverageGapsAsOfReport } from './app/export/report-export-gaps.ts'
import { runBrowserStarts } from './app/export/run-browser-starts.ts'
import { appendReportFindingSections, buildReportHeaderLines } from './app/export/report-export-summary.ts'

// Facade: Markdown report rendering lives in `./app/export/report-export-*.ts`; this module keeps the public
// export surface plus the report-version snapshot and composite-normalization steps.

export { exportRunReceiptBundle }

export type CompositeChainMarkdownInput =
  | PortableCompositeReceiptRecord
  | CompositeProofReceipt
  | CompositeReceiptExportInput

export interface FormatCompositeChainMarkdownOptions {
  secrets?: readonly NamedSecret[]
  zdr?: boolean
}

function normalizeCompositeForMarkdown(
  item: CompositeChainMarkdownInput,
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
 * Render multi-hop `CompositeProofReceipt` DAG chains cleanly in Markdown:
 * `Hop 1 -> Hop 2 -> ... -> Terminal Impact`, actor/surface per hop, causal edge binding kind,
 * Mode-A / Mode-B verification badge, and `patchBrokeHopId` when retested against a patch.
 */
export function formatCompositeChainMarkdown(
  receipts: readonly CompositeChainMarkdownInput[],
  options: FormatCompositeChainMarkdownOptions = {},
): string {
  if (!receipts.length) return ''
  const secrets = options.secrets ?? []
  const zdr = options.zdr === true

  return renderCompositeChainMarkdown(
    receipts.map(raw => normalizeCompositeForMarkdown(raw, secrets, zdr)),
    { secrets, zdr },
  )
}

export interface ExportReportMarkdownOptions {
  zdr?: boolean
  tenantId?: string
  compositeReceipts?: readonly CompositeChainMarkdownInput[]
}

type ReportBodyWithGapSnapshot = ReportBody & {
  operationalCoverageGaps?: CoverageGapReport
}

/**
 * Snapshot operational coverage gaps and open proof gaps onto a saved report version so
 * version-N exports never drift when live run telemetry or gaps change later.
 */
export function snapshotReportCoverageGaps(
  storage: Store,
  runId: string,
  reportId: string,
  options: { approvedOrigins?: ReadonlySet<string>; secrets?: readonly NamedSecret[] } = {},
): CoverageGapReport {
  const run = storage.run(runId)
  const report = storage.db.select().from(reports).where(and(eq(reports.runId, run.id), eq(reports.id, reportId))).get()
  if (!report) throw new Error('Report version not found.')

  const body = report.body as ReportBodyWithGapSnapshot
  if (body.operationalCoverageGaps) {
    return body.operationalCoverageGaps
  }

  const approved = options.approvedOrigins ?? new Set(body.scope.map(asset => asset.origin))
  const secrets = options.secrets
    ?? loadExportRedactionPolicy(storage, run, { zdr: false, extraSecrets: [], context: 'coverage gap snapshot' }).secrets

  const liveReport = buildCoverageGapReport(storage, run.id, {
    approvedOrigins: approved,
    secrets,
    zdr: false,
    now: report.createdAt,
  })

  const snapshot = filterCoverageGapsAsOfReport(storage, run.id, report.createdAt, body, liveReport, secrets)

  const snapshottedOpenProofGaps = body.openProofGaps !== undefined
    ? body.openProofGaps
    : storage.listOpenProofGaps(run.id, body.goalRevision)
        .filter(g => approved.has(g.origin) && g.updatedAt <= report.createdAt && g.scopeRevision <= body.scopeRevision)
        .map(g => ({
          origin: g.origin,
          category: g.category,
          summary: g.summary,
          proofGapReason: g.proofGapReason || g.summary,
        }))

  const updatedBody: ReportBodyWithGapSnapshot = {
    ...body,
    operationalCoverageGaps: snapshot,
    openProofGaps: snapshottedOpenProofGaps,
  }
  updateReportBody(storage.db, report.id, updatedBody)
  return snapshot
}

/** Download stem shared by every report export surface: `kovo-report-<shortRunId>-v<version>.<ext>`. */
function reportExportFilename(runId: string, version: number, ext: 'md' | 'txt'): string {
  return `kovo-report-${runId.slice(0, 8)}-v${version}.${ext}`
}

/** Tenant-checked run + saved report version lookup shared by the Markdown and plain-text exports. */
function loadExportedReport(storage: Store, runId: string, reportId: string, tenantId: string | undefined) {
  const run = storage.run(runId)
  if (tenantId !== undefined) {
    storage.assertRunTenantAccess(run.id, tenantId)
  }
  const report = storage.db.select().from(reports).where(and(eq(reports.runId, run.id), eq(reports.id, reportId))).get()
  if (!report) throw new Error('Report version not found.')
  return { run, report }
}

export function exportReportMarkdown(
  storage: Store,
  runId: string,
  reportId: string,
  options: ExportReportMarkdownOptions = {},
) {
  const { run, report } = loadExportedReport(storage, runId, reportId, options.tenantId)

  // Fail closed: an unreadable persona credential throws `RedactionUnavailableError` (never `secrets = []`).
  const policy = loadExportRedactionPolicy(storage, run, {
    zdr: options.zdr,
    extraSecrets: [],
    context: 'Markdown report export',
  })
  const { secrets, zdr } = policy

  const ctx = loadReportExportContext(storage, run, report, policy)
  const evidence = createReportEvidenceRegistry(ctx)
  const view = projectReportFindingsView(ctx)
  const { body, approved, runSpecs, runRetests } = ctx
  const { findings } = view

  // Snapshot operational & open proof gaps on the report row so version-N exports never drift.
  const operationalGaps = snapshotReportCoverageGaps(storage, run.id, report.id, {
    approvedOrigins: approved,
    secrets,
  })
  const refreshedReport = storage.db.select().from(reports).where(eq(reports.id, report.id)).get()
  const openProofGaps = ((refreshedReport?.body.openProofGaps ?? body.openProofGaps) ?? [])
    .filter(g => approved.has(g.origin))

  const patchProposals = body.patchProposals?.length
    ? body.patchProposals
    : storage.listPatchProposals(run.id).filter(p => findings.some(f => f.id === p.findingId))

  const lines = buildReportHeaderLines(ctx, view)
  appendReportFindingSections(lines, ctx, view, evidence)

  const findingsMetaById = new Map(findings.map(f => [f.id, { title: f.title, severity: f.severity, cwe: f.cwe ?? null }]))
  // Same gate as the signed receipt bundle: only runtime-confirmed findings may surface a store composite
  // (whose stored compositeVerification drives the Mode-A/B Verified badge); unverified leads and static
  // advisories never render a chain.
  const confirmedFindingIds = new Set(view.confirmedFindings.map(f => f.id))
  const retestArtifacts = loadRetestCompositeArtifacts(storage, run.id, runRetests)
  const storeComposites = extractStoreCompositeReceipts([...runSpecs.values()], runRetests, findingsMetaById, retestArtifacts.byId)
  const storeCompositeInputs = storeComposites.receipts
    .filter(item => !!item.findingId && confirmedFindingIds.has(item.findingId))
  // chainId is model-supplied and non-unique across findings: key by (findingId, chainId) like the receipt bundle.
  const compositeByKey = new Map<string, PortableCompositeReceiptRecord>()
  const compositeKey = (r: PortableCompositeReceiptRecord) => `${r.findingId ?? ''}\u0000${r.chainId}`
  const addCompositeIfInScope = (item: CompositeChainMarkdownInput, explicit: boolean) => {
    const normalized = normalizeCompositeForMarkdown(item, secrets, zdr)
    if (normalized.hops.some(h => !approved.has(h.origin))) return
    if (explicit && !normalized.findingId) {
      // A finding-less explicit override replaces every store composite carrying the same chainId.
      for (const [key, r] of compositeByKey) if (r.chainId === normalized.chainId) compositeByKey.delete(key)
    }
    compositeByKey.set(compositeKey(normalized), normalized)
  }
  for (const item of storeCompositeInputs) addCompositeIfInScope(item, false)
  for (const item of options.compositeReceipts ?? []) addCompositeIfInScope(item, true)
  const compositeChains = [...compositeByKey.values()]
    .sort((a, b) => a.chainId.localeCompare(b.chainId) || (a.findingId ?? '').localeCompare(b.findingId ?? ''))
  if (compositeChains.length > 0) {
    lines.push(formatCompositeChainMarkdown(compositeChains, { secrets, zdr }))
  }
  const undecodableComposites = storeComposites.undecodable.filter(item => confirmedFindingIds.has(item.findingId))
  if (undecodableComposites.length > 0) {
    lines.push(renderUndecodableCompositesMarkdown(undecodableComposites, policy))
  }
  const unreadableRetestArtifacts = retestArtifacts.unreadable.filter(item => confirmedFindingIds.has(item.findingId))
  if (unreadableRetestArtifacts.length > 0) {
    lines.push(renderUnreadableRetestArtifactsMarkdown(unreadableRetestArtifacts, policy))
  }

  const tailInputs = { patchProposals, openProofGaps, operationalGaps }
  const verifiedDiffs = appendRemediationSections(lines, ctx, view, tailInputs)
  const hashedBlocks = appendCoverageAndEvidenceSections(lines, ctx, view, evidence, tailInputs)

  const rawContent = lines.join('\n')
  // Line-aligned chunked redaction: a >4 MiB report is fully redacted, never truncated at the per-call ceiling.
  // Hashed evidence JSON is already policy-redacted structurally and token-protected so its digest stays true.
  const proseRedacted = redactExportText(rawContent, policy)
  const content = restoreHashedEvidenceBlocks(
    restoreVerifiedPatchDiffs(proseRedacted, verifiedDiffs, secrets, zdr),
    hashedBlocks,
  )
  return { filename: reportExportFilename(run.id, report.version, 'md'), content }
}

export interface ExportReportTextOptions {
  /** Caller-chosen ZDR mode; `undefined` resolves from `KOVO_ZDR_MODE` (same as Markdown / SARIF). */
  zdr?: boolean
  tenantId?: string
}

const SEVERITY_RANK: Readonly<Record<Finding['severity'], number>> = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
  informational: 4,
}

/**
 * Plain-text report export. Rendering is unescaped prose; the single `redactExportText` pass over the joined text
 * under the fail-closed export policy (exact persona / model-key secrets + ZDR PII) is the redaction boundary,
 * because stored report bodies are not redacted at insert.
 */
export function exportReportText(
  storage: Store,
  runId: string,
  reportId: string,
  options: ExportReportTextOptions = {},
) {
  const { run, report } = loadExportedReport(storage, runId, reportId, options.tenantId)
  const policy = loadExportRedactionPolicy(storage, run, {
    zdr: options.zdr,
    extraSecrets: [],
    context: 'plain-text report export',
  })
  const ctx = loadReportExportContext(storage, run, report, policy)
  const content = redactExportText(renderReportPlainText(ctx, projectReportFindingsView(ctx)).join('\n'), policy)
  return { filename: reportExportFilename(run.id, report.version, 'txt'), content }
}

function renderReportPlainText(ctx: ReportExportContext, view: ReportFindingsView): string[] {
  const { run, report, body, approved, retestsByFinding } = ctx
  const { coverage, confirmed, staticVerified, chainConfirmed, priority, plan } = view
  const reportable = [...view.confirmedFindings, ...view.staticVerifiedFindings]
    .sort((a, b) => SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity])
  const lost = unfinishedNote(run)
  const browser = runBrowserStarts(ctx.storage, run.id)
  const threat = (body.threatModel ?? []).filter(e => approved.has(e.origin))
  const owasp = (body.owaspCoverage ?? []).filter(x => approved.has(x.origin))
  const counts = [
    `${confirmed} runtime/baseline confirmed ${confirmed === 1 ? 'finding' : 'findings'}`,
    ...(chainConfirmed ? [`${chainConfirmed} multi-step ${chainConfirmed === 1 ? 'chain' : 'chains'}`] : []),
    ...(staticVerified ? [`${staticVerified} static-verified ${staticVerified === 1 ? 'finding' : 'findings'}`] : []),
  ]
  return [
    `Kovo ${report.partial ? 'partial' : 'complete'} report • Version ${report.version}`,
    '',
    counts.join(' · '),
    ...(coverage ? [coverage] : []),
    ...(browser.kind === 'failed' ? [browser.note] : []),
    ...(lost === null ? [] : [lost]),
    '',
    body.goal,
    '',
    reportEvidenceSource(body.selectedChecks, body.capabilityTier),
    `Testing mode: ${capabilityTierLabel(body.capabilityTier)}`,
    `Scope revision ${body.scopeRevision} · Goal revision ${body.goalRevision}`,
    ...(plan ? [plan] : []),
    ...approved,
    ...(threat.length
      ? ['', 'Threat model', ...threat.map(e => `${e.origin} · ${e.riskTier} · [${e.surfaceTags.join(', ')}] · ${e.rationale}`)]
      : []),
    ...(priority
      ? ['', 'Fix first', priority.label, ...(priority.finding ? [priority.finding.origin, priority.finding.remediation] : [])]
      : []),
    '',
    'Findings',
    ...reportable.flatMap(f => {
      const rt = retestsByFinding.get(f.id)?.[0]
      return [
        `${f.title} · ${f.origin} · ${f.severity} · ${f.status}${f.findingKind === 'multi_step_chain' ? ' · multi-step chain' : ''}`,
        ...(f.category ? [`Class: ${f.category}${f.cwe ? ` · ${f.cwe}` : ''}`] : []),
        ...(f.confidence ? [`Confidence: ${f.confidence}`] : []),
        ...(f.check ? [`Observed: ${f.check.observed ?? 'Unavailable'}`, `Expected: ${f.check.expected}`] : []),
        f.reason,
        ...(f.impact ? [`Impact: ${f.impact}`] : []),
        ...(f.verification ? [`Verification: ${f.verification}`] : []),
        `Remediation: ${f.remediation}`,
        ...(f.recheck ? [`Check the fix: ${f.recheck}`] : []),
        ...(rt ? [`Latest Verify Fix retest: ${retestVerdictLabels[rt.verdict]} — ${rt.summary}`] : []),
        `Evidence ${f.evidenceIds.join(', ')}`,
        '',
      ]
    }),
    ...(owasp.length
      ? [
          'OWASP / API Top 10 coverage',
          ...owasp.map(x => `${x.origin} · ${owaspCategoryTitles[x.category]} · ${owaspStatusLabels[x.status]} · ${x.summary}`),
          '',
        ]
      : []),
    'Coverage',
    ...body.coverage.flatMap(c => [
      [c.origin, c.status, c.evidenceId && `Evidence ${c.evidenceId}`].filter(Boolean).join(' · '),
      ...(c.checks ?? []).flatMap(ch => [
        `  ${ch.title} · ${checkLabels[ch.status]}`,
        ...(ch.status === 'untested' ? [] : [`    Observed: ${ch.observed ?? 'Unavailable'}`]),
        `    Expected: ${ch.expected}`,
        `    ${ch.reason}`,
      ]),
    ]),
    '',
    'Coverage gaps',
    ...body.gaps,
  ]
}
