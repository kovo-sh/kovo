/**
 * Finding persistence helpers for inline verification (split from `exec-verify.ts`): replay receipt
 * artifacts, the single non-confirmed demotion path with superseded-dependent restoration, and
 * baseline-check finding records.
 */
import { randomUUID } from 'node:crypto'
import { and, eq } from 'drizzle-orm'
import type { Candidate, Finding, InlineVerifyFeedback, VerificationTier } from '../../../domain.ts'
import type { DeclarativeReplaySpec } from '../../../replay-spec.ts'
import { planRestoredChainRededup } from '../../core/dedup/index.ts'
import type { EvidenceReview } from '../../evidence-checks.ts'
import type { NamedSecret } from '../../redact.ts'
import { findings } from '../../storage/schema.ts'
import type { Assignment, ReplaySpecRow, Run, Store } from '../../store.ts'
import type { ReplayVerificationResult } from './exec-verify-finding-identity.ts'

export function addReplayReceiptArtifact(
  storage: Store,
  run: Run,
  assignment: Assignment,
  title: string,
  specRow: ReplaySpecRow,
  spec: DeclarativeReplaySpec,
  finalStatus: string,
  verificationTier: VerificationTier | undefined,
  result: ReplayVerificationResult,
  secrets: readonly NamedSecret[],
  extra?: {
    tag?: string
    attemptCount?: number
    feedback?: InlineVerifyFeedback
    sourceOrigins?: string[]
  },
) {
  return storage.addArtifact(
    run,
    assignment,
    'replay',
    title,
    JSON.stringify(
      {
        replaySpecId: specRow.id,
        ...(extra?.attemptCount !== undefined ? { attemptCount: extra.attemptCount } : {}),
        specSha256: specRow.specSha256,
        kind: spec.kind,
        origin: spec.origin,
        verdict: finalStatus,
        verificationTier: verificationTier ?? null,
        outcome: result.outcome,
        ...(extra?.feedback ? { feedback: extra.feedback } : {}),
        exchangeIds: result.exchangeIds,
        ...(extra?.sourceOrigins ? { sourceOrigins: extra.sourceOrigins } : {}),
        evidenceSha256: result.evidenceSha256,
        evidencePayload: result.evidencePayload,
        receipt: result.receipt?.verification ?? null,
        receiptArtifact: result.receipt?.receipt ?? null,
      },
      null,
      2,
    ),
    extra?.tag,
    secrets,
  )
}

/**
 * R3-H-13: Restore any findings previously superseded by `findingId` whenever `findingId` transitions to a non-confirmed status;
 * each restored chain row re-dedups at the store chokepoint (incl. the W2-P2 quotient) and re-collapses onto any other confirmed canonical finding.
 */
export function restoreSupersededFindings(storage: Store, run: Run, findingId: string): string[] {
  const dependentRows = storage.db
    .select()
    .from(findings)
    .where(and(eq(findings.runId, run.id), eq(findings.supersededByFindingId, findingId)))
    .all()
  const restoredIds: string[] = [],
    originPolicy =
      dependentRows.length > 0 ? storage.findingsRepo.resolveRunOriginPolicy(run.id) : undefined // P2 Fix 2a: run broker_exchanges-witnessed aliases
  for (const dep of dependentRows) {
    const restored = storage.updateProposedFinding(run, dep.id, { supersededByFindingId: null })
    const plan =
      dep.findingKind === 'multi_step_chain'
        ? planRestoredChainRededup(
            restored,
            storage.findDuplicateChainFinding(
              run.id,
              dep.goalRevision,
              restored,
              dep.id,
              originPolicy,
            )?.finding,
            findingId,
            originPolicy,
          )
        : null
    if (plan?.canonicalEvidence)
      storage.updateProposedFinding(run, plan.canonicalId, {
        finding: { evidence: plan.canonicalEvidence } as Partial<Finding>,
      })
    if (plan)
      storage.updateProposedFinding(run, dep.id, { supersededByFindingId: plan.canonicalId })
    else restoredIds.push(dep.id)
  }
  return restoredIds
}

/**
 * R3-H-13: Single authoritative path for transitioning a finding to a non-confirmed status
 * (`inconclusive` or `dismissed`) and unconditionally restoring any superseded dependents.
 */
export function demoteFindingAndRestoreDependents(
  storage: Store,
  run: Run,
  findingId: string,
  patch: Parameters<Store['updateProposedFinding']>[2],
): string[] {
  storage.updateProposedFinding(run, findingId, patch)
  return restoreSupersededFindings(storage, run, findingId)
}

export function selectBaselineFindingRow(
  storage: Store,
  run: Run,
  asset: Candidate,
  review: EvidenceReview,
) {
  return storage.db
    .select()
    .from(findings)
    .where(
      and(
        eq(findings.runId, run.id),
        eq(findings.assetId, asset.id),
        eq(findings.goalRevision, run.goalRevision),
        eq(findings.checkId, review.rule.id),
        eq(findings.caseId, review.coverage.caseId ?? ''),
      ),
    )
    .get()
}

/**
 * H2: a baseline evidence review is never a kernel confirmation, so a baseline row can never be `confirmed`. An observed
 * policy gap persists as a `needs_review` advisory lead carrying the rule's copy; the confirmation kernel alone mints
 * confirmed findings (`FindingSink.confirm`).
 */
export type BaselineFindingStatus = Extract<
  Finding['status'],
  'needs_review' | 'inconclusive' | 'dismissed'
>

export function upsertBaselineFinding(
  storage: Store,
  run: Run,
  asset: Candidate,
  review: EvidenceReview,
  status: BaselineFindingStatus,
  reason: string,
  evidenceIds: string[],
  existingId?: string,
) {
  const { rule, coverage } = review
  const observedGap = status === 'needs_review'
  const record: Finding = {
    id: existingId ?? randomUUID(),
    origin: asset.origin,
    title: status === 'inconclusive' ? rule.title + ' could not be assessed' : rule.findingTitle,
    status,
    severity: observedGap ? rule.severity : 'informational',
    reason,
    remediation: observedGap
      ? rule.remediation
      : status === 'inconclusive'
        ? 'Supply a current record from the approved host and repeat the review.'
        : 'Review the verification evidence.',
    ...(observedGap ? { impact: rule.impact, recheck: rule.recheck } : {}),
    ...(rule.category !== undefined ? { category: rule.category } : {}),
    ...(rule.cwe !== undefined ? { cwe: rule.cwe } : {}),
    confidence: status === 'inconclusive' ? 'low' : 'medium',
    ...(observedGap ? { verification: rule.verification } : {}),
    findingKind: 'baseline_check',
    check: {
      id: rule.id,
      ...(coverage.caseId !== undefined ? { caseId: coverage.caseId } : {}),
      expected: coverage.expected,
      observed: coverage.observed,
    },
    evidenceIds,
    scopeRevision: run.scopeRevision,
  }
  const verificationClass = status === 'dismissed' ? 'dismissed' : 'open_proof_gap'
  const persistedRecord = {
    ...record,
    provenance: 'agent_only',
    verificationStatus: verificationClass,
  } as typeof record
  storage.upsertFindingRecord({
    runId: run.id,
    assetId: asset.id,
    goalRevision: run.goalRevision,
    findingId: record.id,
    existingId: existingId ?? null,
    checkId: rule.id,
    caseId: coverage.caseId ?? '',
    findingKind: 'baseline_check',
    replaySpecId: null,
    sourceOrigins: [asset.origin],
    verificationTier: null,
    provenance: 'agent_only',
    verificationClass,
    finding: persistedRecord,
  })
}

