/**
 * Finding persistence helpers for inline verification (split from `exec-verify.ts`): replay receipt
 * artifacts, async OOB ProofReceipt findings, the single non-confirmed demotion path with
 * superseded-dependent restoration, and baseline-check finding records.
 */
import { randomUUID } from 'node:crypto'
import { and, eq } from 'drizzle-orm'
import type { Candidate, Finding, InlineVerifyFeedback, VerificationTier } from '../../../domain.ts'
import type { DeclarativeReplaySpec } from '../../../replay-spec.ts'
import { normalizeOrigin } from '../../core/dedup/finding-fingerprint.ts'
import { replaySpecOobSubscriptionIds } from '../../core/ports/store-primitives.ts'
import { planRestoredChainRededup } from '../../core/dedup/index.ts'
import type { EvidenceReview } from '../../evidence-checks.ts'
import type { KernelConfirmedVerdict } from '../../../shared/brands.ts'
import type { buildOobReceipt, ReceiptVerification } from '../../proof-receipt.ts'
import type { NamedSecret } from '../../redact.ts'
import { persistedAgentScriptOf } from '../replay/replay-verifier.ts'
import { findings } from '../../storage/schema.ts'
import {
  InvariantError,
  type Assignment,
  type ReplaySpecRow,
  type Run,
  type Store,
} from '../../store.ts'
import {
  receiptFindingTemplate,
  serializeProofReceiptRow,
  type ReplayVerificationResult,
} from './exec-verify-finding-identity.ts'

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
 * confirmed findings (`FindingSink.confirm` / the kernel-witnessed OOB promotion).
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

/**
 * H-18 step 7: Select a replay spec for OOB promotion strictly by structured fields
 * (`origin`, `recipe.args.oobSubscriptionId`/`subscriptionId`, `agentScript.exchangeIds`,
 * or top-level `oobSubscriptionId`) rather than substring-scanning `JSON.stringify(row.spec)`.
 * The match binds on (spec, class): only a spec of the callback's own `cwe` matches, so a callback of one class
 * carried by an exchange that a spec of another class cites never selects that spec.
 */
export function findOobMatchingReplaySpec(
  specs: readonly ReplaySpecRow[],
  input: { subscriptionId: string; carrierExchangeId: string; origin: string; cwe: string },
): ReplaySpecRow | undefined {
  const targetOrigin = normalizeOrigin(input.origin)
  return specs.find(row => {
    if (row.spec.cwe !== input.cwe) return false
    const specRecord = row.spec as Record<string, unknown>
    const specOrigin = typeof row.spec.origin === 'string' ? normalizeOrigin(row.spec.origin) : ''
    if (specOrigin && specOrigin !== targetOrigin) return false
    if (replaySpecOobSubscriptionIds(row.spec).includes(input.subscriptionId)) return true
    const recipe = specRecord.recipe as { args?: Record<string, unknown> } | undefined
    const recipeArgs = recipe && typeof recipe === 'object' ? recipe.args : undefined
    if (
      recipeArgs &&
      typeof recipeArgs === 'object' &&
      recipeArgs.carrierExchangeId === input.carrierExchangeId
    ) {
      return true
    }
    const agentScript = persistedAgentScriptOf(row.spec)
    if (agentScript?.envelope.exchangeIds.includes(input.carrierExchangeId)) {
      return true
    }
    return false
  })
}

/** Input for `persistOobReceiptFinding` (a host-verified async OOB ProofReceipt). */
export interface OobReceiptFindingInput {
  vulnClass: 'ssrf' | 'xxe'
  origin: string
  param: string | null
  carrier: { id: string; assignmentId: string | null }
  receipt: ReturnType<typeof buildOobReceipt>
  /** H2: the kernel facade's minted witness (`kernel.verifyReceipt`); an unminted verification is unrepresentable. */
  verification: KernelConfirmedVerdict<ReceiptVerification>
  subscriptionId: string
}

export function persistOobReceiptFinding(
  storage: Store,
  run: Run,
  input: OobReceiptFindingInput,
): boolean {
  // H2 runtime backstop for untyped callers: the kernel mint is a frozen `confirmed === true` envelope; anything else
  // (a hand-built or mutable verification record) never reaches a confirmed row.
  const verdict: unknown = input.verification
  if (
    verdict === null ||
    typeof verdict !== 'object' ||
    !Object.isFrozen(verdict) ||
    !('confirmed' in verdict) ||
    verdict.confirmed !== true
  ) {
    throw new InvariantError(
      'invariant.oob_receipt_requires_kernel_verdict',
      'persistOobReceiptFinding requires the kernel-minted KernelConfirmedVerdict (kernel.verifyReceipt).',
    )
  }
  const asset = run.candidates.find(
    candidate => candidate.origin === input.origin && run.approved.includes(candidate.id),
  )
  if (!asset) return false
  const template = receiptFindingTemplate(input.vulnClass, input.origin, input.param)
  // One store transaction for the duplicate guard plus every confirm write (artifact, `oob.receipt_confirmed` event,
  // replay-spec proof, finding row): the promotion outbox retries on any throw, so a partial confirm must roll back
  // whole instead of leaving a confirmed spec proof without its finding (or a duplicate artifact/event per retry).
  const committed = storage.transaction(
    () => writeOobReceiptConfirm(storage, run, input, asset.id, template),
    { behavior: 'immediate' },
  )
  if (!committed) return false
  try {
    storage.upsertCoverageEntry(run, committed.assignmentId, {
      origin: input.origin,
      category: template.coverageCategory,
      status: 'reported',
      summary: `Confirmed async ${input.vulnClass.toUpperCase()} via ProofReceipt ${input.subscriptionId}`,
      linkedFindingId: committed.findingId,
    })
  } catch {
    /* metrics/coverage are best-effort */
  }
  return true
}

/** The atomic body of `persistOobReceiptFinding`; `null` when the callback confirms nothing (no write happened). */
function writeOobReceiptConfirm(
  storage: Store,
  run: Run,
  input: OobReceiptFindingInput,
  assetId: string,
  template: ReturnType<typeof receiptFindingTemplate>,
): { findingId: string; assignmentId: string } | null {
  const rows = storage.db
    .select()
    .from(findings)
    .where(and(eq(findings.runId, run.id), eq(findings.goalRevision, run.goalRevision)))
    .all()
  // One async callback per (origin, class) target: never let a repeated poll inflate findings.
  const duplicate = rows.find(
    row =>
      row.finding.origin === input.origin &&
      row.finding.cwe === template.cwe &&
      (row.finding.status === 'confirmed' || row.finding.status === 'static_verified'),
  )
  if (duplicate) return null

  const assignment =
    storage.workerList(run.id).find(worker => worker.id === input.carrier.assignmentId) ??
    storage.workerList(run.id)[0]
  if (!assignment) return null
  // H-18 step 7: Select the replay spec strictly by structured fields (origin + oobSubscriptionId /
  // carrierExchangeId), never by substring-scanning `JSON.stringify(row.spec)`. A spec read failure throws to the
  // caller's promotion outbox (retried) before any write: erasing it would confirm a spec-free finding that then
  // shadows the spec-bound promotion forever through the duplicate guard above.
  let specRow: ReplaySpecRow | undefined = findOobMatchingReplaySpec(
    storage.listReplaySpecs(run.id),
    {
      subscriptionId: input.subscriptionId,
      carrierExchangeId: input.carrier.id,
      origin: input.origin,
      cwe: template.cwe,
    },
  )
  const evidence = storage.addArtifact(
    run,
    assignment,
    'replay',
    `ProofReceipt · async ${input.vulnClass.toUpperCase()} · ${new URL(input.origin).hostname}`,
    JSON.stringify(
      {
        receipt: input.receipt,
        verification: input.verification,
        carrierExchangeId: input.carrier.id,
        oobSubscriptionId: input.subscriptionId,
      },
      null,
      2,
    ),
    `receipt:oob:${input.subscriptionId}`,
    [],
  )

  // A spec binds exactly its own finding: it is used only while that finding exists with the callback's class and
  // the spec carries no proof settled for another finding or already confirmed. Otherwise the callback confirms a
  // spec-free finding of its own class and never touches the spec's receipt.
  const specFinding = specRow ? rows.find(row => row.id === specRow!.findingId) : undefined
  const specProof = specRow ? storage.replaySpecProof(run.id, specRow.id) : null
  if (
    specRow &&
    (specFinding?.finding.cwe !== template.cwe ||
      (specProof !== null &&
        (specProof.findingId !== specFinding.id || specProof.verdict === 'confirmed')))
  ) {
    specRow = undefined
  }
  // The spec-free path reuses only a spec-free row: a row bound to another spec keeps that spec's unsettled proof.
  const existing = specRow
    ? specFinding
    : rows.find(
        row =>
          row.replaySpecId === null &&
          row.finding.origin === input.origin &&
          row.finding.cwe === template.cwe &&
          row.finding.status !== 'confirmed',
      )
  const findingId = existing?.id ?? randomUUID()
  // The replay spec link is re-bound from this callback's matched spec only; a prior row's link never carries over.
  const { replaySpecId: _priorReplaySpecId, ...prior }: Partial<Finding> = existing?.finding ?? {}
  const finding: Finding = {
    ...prior,
    id: findingId,
    origin: input.origin,
    title: template.title,
    status: 'confirmed',
    severity: template.severity,
    reason: input.verification.reason,
    remediation: template.remediation,
    impact: template.impact,
    recheck: template.recheck,
    category: template.category,
    cwe: template.cwe,
    confidence: 'high',
    verification: `ProofReceipt ${input.receipt.oobEventIds[0]} · ${input.verification.rule} rule · ${input.verification.reason}`,
    verificationTier: 'runtime_confirmed',
    findingKind: 'multi_step_chain',
    ...(specRow ? { replaySpecId: specRow.id } : {}),
    exchangeIds: [...new Set([...(existing?.finding.exchangeIds ?? []), input.carrier.id])],
    evidenceIds: [...new Set([...(existing?.finding.evidenceIds ?? []), evidence.id])],
    scopeRevision: run.scopeRevision,
  }
  const emitOobReceiptConfirmed = () => {
    try {
      storage.event(
        run.id,
        'oob.receipt_confirmed',
        `Late ${input.vulnClass.toUpperCase()} callback promoted to a runtime_confirmed finding (${input.verification.reason.slice(0, 200)}).`,
        {
          findingId,
          oobSubscriptionId: input.subscriptionId,
          exchangeId: input.carrier.id,
          rule: input.verification.rule,
        },
      )
    } catch {
      /* metrics/coverage are best-effort */
    }
  }
  emitOobReceiptConfirmed()
  if (specRow) {
    const receiptRow = serializeProofReceiptRow({
      receipt: input.receipt,
      verification: input.verification,
    })
    storage.setReplaySpecProof(run.id, specRow.id, {
      ...(specProof ?? {
        replaySpecId: specRow.id,
        runtime: 'ts' as const,
        scriptSha256: specRow.specSha256,
        artifactId: evidence.id,
        createdAt: Date.now(),
      }),
      findingId,
      verdict: 'confirmed',
      receipt: receiptRow,
    })
    storage.upsertChainFinding(run, assetId, finding, specRow.id, specRow.sourceOrigins)
  } else {
    storage.upsertFindingRecord({
      runId: run.id,
      assetId,
      goalRevision: run.goalRevision,
      findingId,
      existingId: existing?.id ?? null,
      checkId: 'chain',
      caseId: findingId,
      findingKind: 'multi_step_chain',
      replaySpecId: null,
      sourceOrigins: [input.origin],
      verificationTier: 'runtime_confirmed',
      provenance: 'agent_only',
      verificationClass: 'runtime_confirmed',
      finding,
    })
  }
  return { findingId, assignmentId: assignment.id }
}
