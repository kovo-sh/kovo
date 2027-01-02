/**
 * Reviewed-lead export: the one projection behind `leads.json`, the Markdown "Reviewed Leads (Not Confirmed Findings)"
 * appendix, the SARIF review rows and the `summary.json` tier counts. Only the two advisory tiers a reviewer argued and
 * the host settled over pinned source spans are user-facing:
 *   - Tier 2 Live Verified (`policy_corroborated_assessments`);
 *   - Tier 3 Source-Evidenced (`source_evidenced_findings`, operator-dismissed rows excluded), explicitly not wire-proven.
 * A row whose backing lead was retracted or superseded by a Tier 1 finding no longer stands and is never exported.
 * Neither is ever a confirmed finding, a confirmed count, an exit code or a receipt. Every other live
 * `verification_leads` row is an internal investigation lead: only its count is exported here, and its record
 * (`buildStoredLeadRecord`) ships solely on the opt-in debug RPC (`app/rpc/leads.ts`).
 */
import {
  exportedTierSpec,
  internalLeadCustodyOf,
  LIVE_VERIFIED_EXPORTED_TIER,
  SOURCE_EVIDENCED_EXPORTED_TIER,
  type ExportedTier,
  type ExportedTierCounts,
  type InternalLeadCustody,
} from '../../../lead.ts'
import { redactExportJson } from '../../core/redact/redact-export.ts'
import type { RedactionPolicy } from '../../redact.ts'
import type {
  StoredAssessmentGrade,
  StoredCitedSpan,
  StoredPolicyCorroboratedAssessment,
} from '../../storage/repos/policy-corroborated-assessments.ts'
import { openSourceEvidence, standingReviewedLeads } from '../../storage/repos/reviewed-leads.ts'
import type {
  StoredSourceEvidencedFinding,
  StoredSourceEvidenceWireWitness,
  StoredSourceSpan,
} from '../../storage/repos/source-evidenced-findings.ts'
import { assertNever } from '../../../shared/run-status.ts'
import type { StoredVerificationLead } from '../../storage/repos/verification-leads.ts'
import { cweOfJudgedClass } from '../../verify/judged-lead-class.ts'
import type { StorePart } from '../../store.ts'
import {
  attributedAssessmentsOf,
  type ActorPersonaStore,
  type AttributedAssessment,
} from './judged-actor-persona.ts'
import { codeSpan, inline } from './report-export-markdown.ts'

/** One internal investigation lead (debug RPC only). */
export interface UnverifiedLeadRecord {
  /** Unreviewed custody (`internalLeadCustodyOf`), never an exported tier. */
  custody: InternalLeadCustody
  runtimeConfirmed: false
  countsTowardConfirmed: false
  ciExitPolicy: 0
  /** A stored lead backs no finding and carries no severity. */
  findingId: null
  /** Stored C19 verification lead id (`verification_leads.id`). */
  leadId: string
  origin: string
  title: string
  severity: null
  status: string
  method: string | null
  pathTemplate: string | null
  oracle: string | null
  rejectCode: string | null
  missingFact: string | null
  witnessKind: string | null
  /** Persisted `kernel_input_snapshots` id the lead was selected from (`null`: no sealed attempt). */
  kisSnapshotId: string | null
  admitClass: string | null
  exchangeIds: string[]
}

/** A Tier 2 row's advisory CVSS v3.1 grade, as every surface shows it; all `null`: the row has none. */
export type JudgedGradeFields = {
  readonly [K in keyof StoredAssessmentGrade]: StoredAssessmentGrade[K] | null
}

export const judgedGradeFieldsOf = ({
  grade,
}: Pick<StoredPolicyCorroboratedAssessment, 'grade'>): JudgedGradeFields => ({
  cvssScore: grade?.cvssScore ?? null,
  cvssVector: grade?.cvssVector ?? null,
  calibratedSeverity: grade?.calibratedSeverity ?? null,
  effectDataClass: grade?.effectDataClass ?? null,
})

/** A Tier 2 Live Verified lead: advisory corroboration over host-attested source spans, CI exit `0`, never confirmed. */
export interface JudgedLeadExportRecord extends JudgedGradeFields {
  readonly tier: typeof LIVE_VERIFIED_EXPORTED_TIER
  readonly runtimeConfirmed: false
  readonly countsTowardConfirmed: false
  readonly ciExitPolicy: 0
  readonly assessmentId: string
  readonly leadId: string
  /** The backing lead's stored class, as `verification_leads` holds it. */
  readonly vulnClass: string
  /** Canonical `CWE-<number>` of the defect class verified in the cited source, else of `vulnClass`; never empty. */
  readonly cwe: string
  readonly origin: string
  readonly method: string
  readonly pathTemplate: string
  readonly operationKey: string
  /** The persona the host recorded as the sender of the judged request; `'unattested'` when none is on record. */
  readonly actorPersona: string
  readonly label: 'EXPLICIT_RESTRICTION_VIOLATED'
  /** How sure the reviewer was (`unstated`: recorded before confidence levels were). */
  readonly confidence: AttributedAssessment['confidence']
  readonly reasoning: string
  readonly packetSha256: string
  readonly citedSpans: readonly StoredCitedSpan[]
}

/** A Tier 3 Source-Evidenced row: the argued case and its pinned source spans, CI exit `0`, never wire-proven. */
export interface SourceEvidencedExportRecord {
  readonly tier: typeof SOURCE_EVIDENCED_EXPORTED_TIER
  readonly runtimeConfirmed: false
  readonly wireProven: false
  readonly countsTowardConfirmed: false
  readonly ciExitPolicy: 0
  readonly sourceFindingId: string
  readonly intakeSource: StoredSourceEvidencedFinding['intakeSource']
  /** The stored lead the review started from (`null`: a board post, which is no stored lead). */
  readonly reviewedLeadId: string | null
  /** The recorded wire context a kernel-rejected lead came with (`null`: raised from source alone). */
  readonly wireWitness: StoredSourceEvidenceWireWitness | null
  readonly title: string
  readonly vulnClass: string
  readonly origin: string
  readonly method: string
  readonly pathTemplate: string
  readonly label: 'SOURCE_EVIDENCED_DEFECT'
  readonly vulnerabilityCase: string
  readonly steelmanDefense: string
  readonly missingRuntimeProofReason: string
  readonly intakeCommitSha: string
  readonly packetSha256: string
  readonly citedSpans: readonly Pick<
    StoredSourceSpan,
    'spanId' | 'path' | 'startLine' | 'endLine'
  >[]
}

export interface ReviewedLeadsDocument {
  schema: 'kovo.reviewed-leads/v2'
  runId: string
  confirmed: false
  notice: string
  tierCounts: Omit<ExportedTierCounts, 'tier1Proved'>
  judgedAssessments: JudgedLeadExportRecord[]
  sourceEvidencedFindings: SourceEvidencedExportRecord[]
}

const REVIEWED_LEADS_HEADING = '## Reviewed Leads (Not Confirmed Findings)'
const LEADS_NOTICE =
  'Reviewed leads were argued from source by a blind reviewer and pinned to committed lines, but Kovo did not prove ' +
  'them at runtime. They are not findings and are excluded from confirmed counts.'

/** Project one stored kernel-rejected verification lead (no severity, no replay spec). */
export function buildStoredLeadRecord(lead: StoredVerificationLead): UnverifiedLeadRecord {
  return {
    custody: internalLeadCustodyOf(lead),
    runtimeConfirmed: false,
    countsTowardConfirmed: false,
    ciExitPolicy: 0,
    findingId: null,
    leadId: lead.id,
    origin: lead.origin,
    title: `Unverified ${lead.vulnClass} lead on ${lead.method} ${lead.pathTemplate}`,
    severity: null,
    status: lead.operatorDisposition,
    method: lead.method,
    pathTemplate: lead.pathTemplate,
    oracle: lead.oracle,
    rejectCode: lead.rejectCode ?? lead.admitClass,
    missingFact: lead.missingFact,
    witnessKind: lead.witnessKind,
    kisSnapshotId: lead.kisSnapshotId,
    admitClass: lead.admitClass,
    exchangeIds: [...lead.exchangeIds],
  }
}

/** Project one persisted Judged assessment into its exported Tier 2 record (span text is never stored). */
export function buildJudgedLeadExportRecord(
  assessment: AttributedAssessment,
): JudgedLeadExportRecord {
  return {
    tier: assessment.exportedTier,
    runtimeConfirmed: false,
    countsTowardConfirmed: false,
    ciExitPolicy: assessment.ciExitPolicy,
    assessmentId: assessment.id,
    leadId: assessment.leadId,
    vulnClass: assessment.standing.vulnClass,
    cwe: cweOfJudgedClass(assessment.verifiedCitedDefectClass ?? assessment.standing.vulnClass),
    ...judgedGradeFieldsOf(assessment),
    origin: assessment.origin,
    method: assessment.method,
    pathTemplate: assessment.pathTemplate,
    operationKey: assessment.operationKey,
    actorPersona: assessment.actorPersona,
    label: assessment.label,
    confidence: assessment.confidence,
    reasoning: assessment.reasoning,
    packetSha256: assessment.packetSha256,
    citedSpans: assessment.citedSpans.map(s => ({ ...s })),
  }
}

/** The `verification_leads` row a reviewed Tier 3 row started from (`null`: a board post). */
function reviewedLeadIdOf(f: StoredSourceEvidencedFinding): string | null {
  switch (f.intakeSource) {
    case 'board_lead':
      return null
    case 'kernel_reject_unreviewed':
    case 'explore_wire':
      return f.sourceLeadRef
    default:
      return assertNever(f, 'StoredSourceEvidencedFinding')
  }
}

/** Project one reviewed Tier 3 row (`method: '*'`: only a row stored before leads required a route). */
export function buildSourceEvidencedExportRecord(
  f: StoredSourceEvidencedFinding,
): SourceEvidencedExportRecord {
  const where = f.method === '*' ? `in ${f.pathTemplate}` : `on ${f.method} ${f.pathTemplate}`
  return {
    tier: f.exportedTier,
    runtimeConfirmed: false,
    wireProven: f.wireProven,
    countsTowardConfirmed: false,
    ciExitPolicy: f.ciExitPolicy,
    sourceFindingId: f.id,
    intakeSource: f.intakeSource,
    reviewedLeadId: reviewedLeadIdOf(f),
    wireWitness: f.wireWitness && { ...f.wireWitness },
    title: `Source-evidenced ${f.vulnClass} defect ${where}`,
    vulnClass: f.vulnClass,
    origin: f.origin,
    method: f.method,
    pathTemplate: f.pathTemplate,
    label: f.label,
    vulnerabilityCase: f.vulnerabilityCase,
    steelmanDefense: f.steelmanDefense,
    missingRuntimeProofReason: f.missingRuntimeProofReason,
    intakeCommitSha: f.intakeCommitSha,
    packetSha256: f.packetSha256,
    citedSpans: f.citedSpans.map(({ spanId, path, startLine, endLine }) => ({
      spanId,
      path,
      startLine,
      endLine,
    })),
  }
}

/** Live stored leads (not superseded, not operator-dismissed) that no reviewed tier promoted. */
export function selectInternalLeads(
  stored: readonly StoredVerificationLead[],
  judged: readonly Pick<StoredPolicyCorroboratedAssessment, 'leadId'>[],
  sourceEvidenced: readonly StoredSourceEvidencedFinding[],
): StoredVerificationLead[] {
  const promoted = new Set([
    ...judged.map(j => j.leadId),
    ...sourceEvidenced.flatMap(f => reviewedLeadIdOf(f) ?? []),
  ])
  return stored.filter(
    l => !l.supersededByFindingId && l.operatorDisposition !== 'dismissed' && !promoted.has(l.id),
  )
}

/** The run's advisory stores (the `Store` facade). */
export type RunLeadStores = ActorPersonaStore &
  StorePart<
    | 'listPolicyCorroboratedAssessmentsForRun'
    | 'listSourceEvidencedFindingsForRun'
    | 'listVerificationLeadsForRun'
  >

/** What every user-facing surface reads: the two reviewed tiers, and the internal leads as a count. */
export interface RunReviewedLeads {
  readonly judged: readonly AttributedAssessment[]
  readonly sourceEvidenced: readonly StoredSourceEvidencedFinding[]
  readonly internalLeadCount: number
}

/** The one read of the three advisory stores, so `leads.json`, Markdown, SARIF and `summary.json` never disagree. */
export function loadRunReviewedLeads(
  stores: RunLeadStores,
  runId: string,
  inScope: (origin: string) => boolean,
): RunReviewedLeads {
  const { judged, sourceEvidenced: reviewed } = standingReviewedLeads(stores, runId, inScope)
  const stored = stores.listVerificationLeadsForRun(runId).filter(l => inScope(l.origin))
  return {
    judged: attributedAssessmentsOf(stores, runId, judged, stored),
    sourceEvidenced: openSourceEvidence(reviewed),
    // A dismissed Tier 3 row still promoted its lead: the operator settled it, so it is not back under investigation.
    internalLeadCount: selectInternalLeads(stored, judged, reviewed).length,
  }
}

/** Per-tier counts; unreviewed leads belong to no tier, so they are only the internal count. */
export const reviewedTierCounts = (
  reviewed: RunReviewedLeads,
): Omit<ExportedTierCounts, 'tier1Proved'> => ({
  tier2LiveVerified: reviewed.judged.length,
  tier3SourceEvidenced: reviewed.sourceEvidenced.length,
  internalInvestigationLeads: reviewed.internalLeadCount,
})

/** `leads.json` document — deliberately disjoint from confirmed exports (`confirmed: false`). */
export function buildReviewedLeadsDocument(
  runId: string,
  reviewed: RunReviewedLeads,
): ReviewedLeadsDocument {
  return {
    schema: 'kovo.reviewed-leads/v2',
    runId,
    confirmed: false,
    notice: LEADS_NOTICE,
    tierCounts: reviewedTierCounts(reviewed),
    judgedAssessments: reviewed.judged.map(buildJudgedLeadExportRecord),
    sourceEvidencedFindings: reviewed.sourceEvidenced.map(buildSourceEvidencedExportRecord),
  }
}

/**
 * `leads.json` CI export: the document is redacted structurally under the same fail-closed export policy as the
 * Markdown appendix and SARIF (secrets + ZDR PII on every leaf) BEFORE serialization. Argued cases and path templates
 * carry model / target text, so this file never ships raw.
 */
export function formatReviewedLeadsJson(
  doc: ReviewedLeadsDocument,
  policy: RedactionPolicy,
): string {
  const redacted = redactExportJson(doc, policy, null)
  return JSON.stringify(redacted, null, 2) + '\n'
}

const sectionHeading = (tier: ExportedTier, count: number): string => {
  const spec = exportedTierSpec(tier)
  return `### ${spec.displayTier}: ${spec.label} (${count})`
}

/** Markdown appendix lines (redacted under the report's export policy), one section per reviewed tier; empty when none. */
export function buildReviewedLeadsAppendix(
  reviewed: RunReviewedLeads,
  policy: RedactionPolicy,
): string[] {
  const judged = reviewed.judged.map(buildJudgedLeadExportRecord)
  const sourceEvidenced = reviewed.sourceEvidenced.map(buildSourceEvidencedExportRecord)
  if (!judged.length && !sourceEvidenced.length) return []
  const cell = (v: string) => inline(v, policy)
  const spansOf = (spans: readonly Pick<StoredSourceSpan, 'path' | 'startLine' | 'endLine'>[]) =>
    spans.map(sp => codeSpan(`${sp.path}:${sp.startLine}-${sp.endLine}`, policy)).join(', ') || '—'
  const lines = [REVIEWED_LEADS_HEADING, '', LEADS_NOTICE, '']
  if (judged.length) {
    lines.push(
      sectionHeading(LIVE_VERIFIED_EXPORTED_TIER, judged.length),
      '',
      'Advisory corroboration over host-attested source spans (CI exit 0); not runtime-confirmed. ' +
        'The calibrated impact is a CVSS v3.1 score from recorded wire facts; it does not block CI.',
      '',
      '| Lead | Calibrated impact | Method | Path template | Confidence | Reasoning | Cited spans | Packet |',
      '| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |',
    )
    for (const j of judged) {
      const impact =
        j.cvssScore === null || j.cvssVector === null
          ? '—'
          : `${j.cvssScore.toFixed(1)} ${j.calibratedSeverity} (${codeSpan(j.cvssVector, policy)})`
      lines.push(
        `| ${cell(j.operationKey)} (live-verified) | ${impact} | ${cell(j.method)} | ${cell(j.pathTemplate)} | ${j.confidence} | ` +
          `${cell(j.reasoning)} | ${spansOf(j.citedSpans)} | ${codeSpan(j.packetSha256, policy)} |`,
      )
    }
    lines.push('')
  }
  if (sourceEvidenced.length) {
    lines.push(
      sectionHeading(SOURCE_EVIDENCED_EXPORTED_TIER, sourceEvidenced.length),
      '',
      'Source-code defects argued over committed lines (CI exit 0); not wire-proven.',
      '',
      '| Lead | Vulnerability case | Steelman defense | Why no runtime proof | Cited spans | Commit | Wire witness |',
      '| :--- | :--- | :--- | :--- | :--- | :--- | :--- |',
    )
    for (const f of sourceEvidenced) {
      const w = f.wireWitness
      const witness = w ? `${cell(w.rejectCode)} (${codeSpan(w.kisSnapshotId, policy)})` : '—'
      lines.push(
        `| ${cell(f.title)} (source-evidenced) | ${cell(f.vulnerabilityCase)} | ${cell(f.steelmanDefense)} | ` +
          `${cell(f.missingRuntimeProofReason)} | ${spansOf(f.citedSpans)} | ` +
          `${codeSpan(f.intakeCommitSha, policy)} | ${witness} |`,
      )
    }
    lines.push('')
  }
  return lines
}
