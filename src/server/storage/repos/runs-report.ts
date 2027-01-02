/**
 * Run-detail and report projections for the `RunsRepository` facade (`./runs.ts`): `runDetail`
 * exchange columns, findings, and paging; and for `writeReport`, per-host coverage rows (with
 * independent access-verification retention across scope revisions), the approved-scope,
 * provenance-filtered finding set, OWASP coverage, and patch proposals. Reaches the repository
 * only through `RunsFacadeHost`.
 */
import { and, asc, eq, inArray } from 'drizzle-orm'
import type {
  CheckCoverage,
  Finding,
  PatchProposalSummary,
  SelectedChecks,
} from '../../../domain.ts'
import { isActiveFinding, type FindingProvenanceFields } from '../../../report-summary.ts'
import { assertNever } from '../../../shared/run-status.ts'
import * as tables from '../schema.ts'
import {
  assessmentAssignments,
  inconclusiveReasons,
  reportAccessOperation,
  untestedCoverage,
  untestedReason,
  type Assignment,
  type Evidence,
  resolvePageOffset,
  type Run,
  type RunDetailOptions,
} from '../store-session.ts'
import {
  JUDGING_SHORT_OF_MONEY_EVENT,
  MAIN_PART_ENDED_EARLY_EVENT,
  MAIN_PART_STOPPED_AT_BUDGET_EVENT,
  PRICE_LOOKUP_FAILED_EVENT,
} from '../../core/ports/llm-spend.ts'
import { STORED_ANSWERS_LOST_EVENT } from './lost-answers.ts'
import { restrictAccessVerification } from './runs-access-verification.ts'
import type { RunsFacadeHost } from './runs-host.ts'
import type { RunsRepository } from './runs.ts'

type AccessVerification = ReturnType<typeof retainAccessVerification>

export type RetainedAccessVerification = Extract<AccessVerification, { kind: 'retained' }>

const accessEvidenceUnreadable = 'The saved access policy evidence could not be read.'

type RunDetailSnapshot = ReturnType<RunsRepository['runDetail']>

/** The saved text of an evidence row; `null` when its file is missing or the file system refuses the read. */
function savedEvidence(host: RunsFacadeHost, item: Evidence): string | null {
  try {
    return host.session.readArtifactFile(item.runId, item.id)
  } catch (error) {
    const { code, syscall } = error as NodeJS.ErrnoException
    if (syscall === undefined) throw error
    console.warn(`[report] evidence ${item.id} could not be read: ${code ?? syscall}`)
    return null
  }
}

function retainAccessVerification(
  host: RunsFacadeHost,
  run: Run,
  origin: string,
  worker: Assignment,
  source: Evidence,
  receipt: Evidence,
) {
  if (
    source.goalRevision !== run.goalRevision ||
    receipt.goalRevision !== run.goalRevision ||
    source.scopeRevision > receipt.scopeRevision ||
    receipt.scopeRevision > run.scopeRevision ||
    source.createdAt > receipt.createdAt
  )
    return { kind: 'not_supported' as const }
  const receiptContent = savedEvidence(host, receipt)
  const sourceContent = savedEvidence(host, source)
  if (receiptContent === null || sourceContent === null) return { kind: 'unreadable' as const }
  const restricted = restrictAccessVerification(
    receiptContent,
    { id: source.id, content: sourceContent },
    origin,
  )
  if (!restricted) return { kind: 'not_supported' as const }

  const operation = reportAccessOperation + run.scopeRevision
  const existing = host.findings.assignmentEvidence(worker.id, operation)
  const evidence =
    existing ??
    host.findings.addArtifact(
      run,
      worker,
      'verification',
      'Access policy verification',
      JSON.stringify(
        { ...restricted.receipt, verifiedAt: new Date(receipt.createdAt).toISOString() },
        null,
        2,
      ),
      operation,
    )
  if (!existing)
    host.session.event(
      run.id,
      'evidence.restricted',
      'Preserved the independent access verification for the current scope.',
      {
        assignmentId: worker.id,
        artifactId: evidence.id,
        sourceArtifactId: receipt.id,
        scopeRevision: run.scopeRevision,
      },
    )
  return {
    kind: 'retained' as const,
    sourceId: source.id,
    receiptId: receipt.id,
    evidenceId: evidence.id,
    origin,
    checks: restricted.receipt.checks,
    recordedAt: restricted.recordedAt,
  }
}

/** Per-approved-host coverage rows of a report; pushes every unverified host onto `gaps`. */
/** Coverage access-evidence reference; `recordedAt` stays absent when unknown. */
function accessEvidenceRef(
  id: string,
  recordedAt: string | undefined,
): { id: string; recordedAt?: string } {
  return recordedAt !== undefined ? { id, recordedAt } : { id }
}

export function buildReportCoverage(
  host: RunsFacadeHost,
  run: Run,
  snapshot: RunDetailSnapshot,
  scope: Run['candidates'],
  selection: SelectedChecks | undefined,
  gaps: string[],
  provenanceAllowed: (origin: string) => boolean,
  retainedAccess: Map<string, RetainedAccessVerification>,
) {
  return scope.map(asset => {
    const { analysis, verification } = assessmentAssignments(
      snapshot.assignments,
      asset.id,
      run.goalRevision,
    )
    const analyzed = analysis?.status === 'complete' ? analysis : undefined
    const verified = verification?.status === 'complete' ? verification : undefined
    const done = verified ?? analyzed
    const evList = snapshot.evidence.filter(
      item =>
        (item.assignmentId === analyzed?.id || item.assignmentId === verified?.id) &&
        !item.operationId?.startsWith(reportAccessOperation),
    )
    const artifact = evList.findLast(
      item =>
        item.assignmentId === done?.id &&
        (verified
          ? item.kind === 'verification'
          : ['observation', 'access-policy'].includes(item.kind)),
    )
    const access = evList.findLast(
      item => item.assignmentId === analyzed?.id && item.kind === 'access-policy',
    )

    if (
      analyzed &&
      host.findings.brokerOrigins(analyzed).some(origin => !provenanceAllowed(origin))
    ) {
      const reason = 'A source in the recorded redirect chain is no longer approved.'
      const accessResult: AccessVerification =
        verified?.inputAssignmentId === analyzed.id && access && artifact
          ? retainAccessVerification(host, run, asset.origin, verified, access, artifact)
          : { kind: 'not_supported' }
      const retained = accessResult.kind === 'retained' ? accessResult : undefined
      if (retained) retainedAccess.set(asset.id, retained)
      const checks: CheckCoverage[] = (verified?.checks ?? [])
        .filter(check => check.id !== 'access-policy' || !retained)
        .map(check => ({
          ...check,
          observed: null,
          status: check.status === 'untested' ? 'untested' : 'inconclusive',
          reason:
            check.status === 'untested'
              ? untestedReason
              : check.id !== 'access-policy'
                ? reason
                : accessResult.kind === 'unreadable'
                  ? accessEvidenceUnreadable
                  : 'The saved verification does not support a separate access policy result.',
        }))
      if (retained) checks.push(...retained.checks)
      if (selection) {
        for (const check of untestedCoverage(asset, selection)) {
          if (!checks.some(saved => saved.id === check.id && saved.caseId === check.caseId))
            checks.push(check)
        }
      }
      const status = 'Inconclusive. ' + reason
      gaps.push(asset.origin + ' · ' + status)
      if (accessResult.kind === 'unreadable')
        gaps.push(asset.origin + ' · ' + accessEvidenceUnreadable)
      for (const r of inconclusiveReasons(retained?.checks ?? []))
        gaps.push(asset.origin + ' · ' + r)
      return {
        origin: asset.origin,
        status: retained?.checks.some(check => check.status === 'met' || check.status === 'gap')
          ? 'Access policy reviewed. Response checks inconclusive.'
          : status,
        evidenceId: retained?.evidenceId ?? null,
        ...(retained
          ? { accessEvidence: accessEvidenceRef(retained.sourceId, retained.recordedAt) }
          : {}),
        ...(checks.length ? { checks } : {}),
      }
    }

    const derived = evList.findLast(
      item => item.assignmentId === analyzed?.id && item.kind === 'analysis',
    )
    // Proof happens inside the investigation, so only a run that has a verification worker can still wait for one.
    const analyzedStatus = verification
      ? 'Analysis complete. Verification pending.'
      : 'Analysis complete.'
    const status = verified?.outcome ?? (analyzed ? analyzedStatus : 'Pending review')
    const checks = verified ? verified.checks : selection && untestedCoverage(asset, selection)
    const isSettled = analyzed !== undefined && verification === undefined
    if (!isSettled) {
      if (!verified || !artifact) {
        gaps.push(asset.origin + ' · ' + status)
      } else if (verified.checks) {
        for (const r of inconclusiveReasons(verified.checks)) gaps.push(asset.origin + ' · ' + r)
      } else if (status.startsWith('Inconclusive')) {
        gaps.push(asset.origin + ' · ' + status)
      }
    }
    return {
      origin: asset.origin,
      status,
      evidenceId: artifact?.id ?? null,
      ...(derived ? { analysisEvidenceId: derived.id } : {}),
      ...(access
        ? { accessEvidence: accessEvidenceRef(access.id, asset.accessPolicy?.recordedAt) }
        : {}),
      ...(checks ? { checks } : {}),
    }
  })
}

/** Why a stored current-goal finding is left out of a report. */
export type ReportExclusionReason =
  | 'inactive'
  | 'scope_unapproved'
  | 'provenance_disallowed'
  | 'tainted_chain_fact'
  | 'no_evidence'
  | 'evidence_not_current'
  | 'access_receipt_mismatch'

type ReportFinding = Finding & FindingProvenanceFields

/** One stored finding's place in a report: carried, or left out for a named reason. */
export type ReportFindingSelection =
  | { readonly kind: 'included'; readonly finding: ReportFinding }
  | {
      readonly kind: 'excluded'
      readonly findingId: string
      readonly status: Finding['status']
      readonly reason: ReportExclusionReason
    }

/** Why a left-out confirmed finding is a gap (`null`: superseded, so its successor is the one reported). */
function exclusionGap(reason: ReportExclusionReason): string | null {
  switch (reason) {
    case 'inactive':
      return null
    case 'scope_unapproved':
      return 'its host is no longer in the approved scope.'
    case 'provenance_disallowed':
      return 'a source origin it relies on is no longer approved.'
    case 'tainted_chain_fact':
      return 'a fact in its chain was invalidated by a scope change.'
    case 'no_evidence':
      return 'it cites no recorded evidence.'
    case 'evidence_not_current':
      return 'its evidence is not current for this goal and scope revision.'
    case 'access_receipt_mismatch':
      return 'its evidence does not match the retained access verification.'
    default:
      return assertNever(reason, 'ReportExclusionReason')
  }
}

/** The findings a report carries; every confirmed finding left out (never a superseded one) is pushed onto `gaps`. */
export function includedReportFindings(
  selections: readonly ReportFindingSelection[],
  gaps: string[],
): ReportFinding[] {
  return selections.flatMap(selection => {
    if (selection.kind === 'included') return [selection.finding]
    const { findingId, status, reason } = selection
    const gap = status === 'confirmed' ? exclusionGap(reason) : null
    if (gap !== null) gaps.push(`Confirmed finding ${findingId} was omitted: ${gap}`)
    return []
  })
}

/** Current-goal findings, each selected by approved scope, allowed provenance, and live evidence. */
export function selectReportFindings(
  host: RunsFacadeHost,
  run: Run,
  approvedOrigins: ReadonlySet<string>,
  provenanceAllowed: (origin: string) => boolean,
  taintedFactIds: ReadonlySet<string>,
  currentEvidence: ReadonlySet<string>,
  retainedAccess: ReadonlyMap<string, RetainedAccessVerification>,
): ReportFindingSelection[] {
  return host.session.db
    .select()
    .from(tables.findings)
    .where(
      and(eq(tables.findings.runId, run.id), eq(tables.findings.goalRevision, run.goalRevision)),
    )
    .all()
    .map((row): ReportFindingSelection => {
      const { assetId, checkId, caseId, findingKind, sourceOrigins, replaySpecId } = row
      // Row columns win over the embedded finding; a field absent on both sides stays absent.
      const verificationTier = row.verificationTier ?? row.finding.verificationTier
      const fingerprintHash = row.fingerprintHash ?? row.finding.fingerprintHash
      const supersededByFindingId = row.supersededByFindingId ?? row.finding.supersededByFindingId
      const counterevidence = row.counterevidence ?? row.finding.counterevidence
      const confidenceRationale = row.confidenceRationale ?? row.finding.confidenceRationale
      const severityChangeConditions =
        row.severityChangeConditions ?? row.finding.severityChangeConditions
      const finding: ReportFinding = {
        ...row.finding,
        ...(verificationTier !== undefined ? { verificationTier } : {}),
        ...(fingerprintHash !== undefined ? { fingerprintHash } : {}),
        ...(supersededByFindingId !== undefined ? { supersededByFindingId } : {}),
        ...(counterevidence !== undefined ? { counterevidence } : {}),
        ...(confidenceRationale !== undefined ? { confidenceRationale } : {}),
        ...(severityChangeConditions !== undefined ? { severityChangeConditions } : {}),
        ...(row.codeLocations?.length
          ? { codeLocations: row.codeLocations }
          : row.finding.codeLocations?.length
            ? { codeLocations: row.finding.codeLocations }
            : {}),
        provenance: row.provenance,
        ...(row.parentFindingIds?.length ? { parentFindingIds: row.parentFindingIds } : {}),
        verificationStatus: row.verificationClass,
      }
      const included = (reported: ReportFinding): ReportFindingSelection => ({
        kind: 'included',
        finding: reported,
      })
      const excluded = (reason: ReportExclusionReason): ReportFindingSelection => ({
        kind: 'excluded',
        findingId: row.id,
        status: finding.status,
        reason,
      })
      if (!isActiveFinding(finding)) return excluded('inactive')
      const isStaticVerified =
        finding.status === 'static_verified' || finding.verificationTier === 'static_verified'
      if (!isStaticVerified) {
        if (!run.approved.includes(assetId) || !approvedOrigins.has(finding.origin))
          return excluded('scope_unapproved')
        if (sourceOrigins.some(o => !provenanceAllowed(o))) return excluded('provenance_disallowed')
      } else {
        // Static-verified findings may reference approved origins or synthetic 'https://static-analysis.invalid'
        const nonSynthetic = sourceOrigins.filter(o => o !== 'https://static-analysis.invalid')
        if (nonSynthetic.some(o => !provenanceAllowed(o))) return excluded('provenance_disallowed')
      }
      if (finding.chainFactIds?.some(fid => taintedFactIds.has(fid)))
        return excluded('tainted_chain_fact')
      if (!finding.evidenceIds.length && !finding.exchangeIds?.length)
        return excluded('no_evidence')
      if (findingKind === 'multi_step_chain') {
        const chainSpecId = replaySpecId ?? finding.replaySpecId
        return included({
          ...finding,
          findingKind,
          ...(chainSpecId !== undefined ? { replaySpecId: chainSpecId } : {}),
        })
      }
      if (finding.evidenceIds.every(eid => currentEvidence.has(eid))) return included(finding)
      const retained = retainedAccess.get(assetId)
      const check = finding.check
      // Only an access-policy finding can rest on a retained verification instead of current evidence.
      if (!retained || checkId !== 'access-policy') return excluded('evidence_not_current')
      if (
        finding.status !== 'confirmed' ||
        finding.origin !== retained.origin ||
        check?.id !== 'access-policy' ||
        check.caseId !== caseId ||
        finding.evidenceIds.length !== 2 ||
        !finding.evidenceIds.includes(retained.sourceId) ||
        !finding.evidenceIds.includes(retained.receiptId)
      )
        return excluded('access_receipt_mismatch')
      const verified = retained.checks.find(item => item.caseId === caseId && item.status === 'gap')
      if (!verified || verified.observed !== check.observed || verified.expected !== check.expected)
        return excluded('access_receipt_mismatch')
      return included({ ...finding, evidenceIds: [retained.sourceId, retained.evidenceId] })
    })
}

/**
 * What the run itself recorded that it could not do, or that a budget or an early end kept it from: the last word of each kind,
 * in the order of the run. A run that goes on takes back how its main part had ended before.
 */
export function recordedGapsOf(session: RunsFacadeHost['session'], runId: string): string[] {
  const last = new Map<string, string>()
  const rows = session.db
    .select({ kind: tables.events.kind, message: tables.events.message })
    .from(tables.events)
    .where(
      and(
        eq(tables.events.runId, runId),
        inArray(tables.events.kind, [
          PRICE_LOOKUP_FAILED_EVENT,
          MAIN_PART_STOPPED_AT_BUDGET_EVENT,
          MAIN_PART_ENDED_EARLY_EVENT,
          JUDGING_SHORT_OF_MONEY_EVENT,
          STORED_ANSWERS_LOST_EVENT,
          'run.resumed',
        ]),
      ),
    )
    .orderBy(asc(tables.events.id))
    .all()
  for (const { kind, message } of rows) {
    if (kind === 'run.resumed') {
      last.delete(MAIN_PART_STOPPED_AT_BUDGET_EVENT)
      last.delete(MAIN_PART_ENDED_EARLY_EVENT)
    } else last.set(kind, message)
  }
  return [...last.values()]
}

/** How many follow-ups of the current goal revision the model answered; names the others in the gaps. */
export function reportChainStepMetrics(snapshot: RunDetailSnapshot, run: Run, gaps: string[]) {
  const count = { answered: 0, unanswered: 0, revoked: 0 }
  for (const { status, goalRevision } of snapshot.chainSteps) {
    if (goalRevision !== run.goalRevision) continue
    switch (status) {
      case 'complete':
        count.answered += 1
        break
      case 'tainted':
        count.revoked += 1
        break
      case 'ready':
      case 'canceled':
      case 'model_failure':
        count.unanswered += 1
        break
      default:
        assertNever(status, 'Unhandled ChainStepStatus')
    }
  }
  if (count.unanswered > 0)
    gaps.push(
      `${count.unanswered} ${count.unanswered === 1 ? 'follow-up has' : 'follow-ups have'} no answer from the model.`,
    )
  if (count.revoked > 0)
    gaps.push(
      `${count.revoked} ${count.revoked === 1 ? 'follow-up was' : 'follow-ups were'} omitted because the host left the approved scope.`,
    )
  return { chainStepsCompleted: count.answered, chainStepsUntested: count.unanswered }
}

/** OWASP coverage rows of the current goal revision on approved origins. */
export function reportOwaspCoverage(
  snapshot: RunDetailSnapshot,
  run: Run,
  approvedOrigins: ReadonlySet<string>,
) {
  return snapshot.coverageEntries
    .filter(c => c.goalRevision === run.goalRevision && approvedOrigins.has(c.origin))
    .map(c => ({
      origin: c.origin,
      category: c.category,
      status: c.status,
      summary: c.summary,
      ...(c.enforcingControl ? { enforcingControl: c.enforcingControl } : {}),
      ...(c.proofGapReason ? { proofGapReason: c.proofGapReason } : {}),
      ...(c.linkedFindingId ? { linkedFindingId: c.linkedFindingId } : {}),
    }))
}

/** Patch proposals of the findings a report includes. */
export function reportPatchProposals(
  snapshot: RunDetailSnapshot,
  finalFindings: readonly { id: string }[],
) {
  const includedFindingIds = new Set(finalFindings.map(f => f.id))
  const patchProposals: PatchProposalSummary[] = snapshot.patchProposals
    .filter(p => includedFindingIds.has(p.findingId))
    .map(p => ({
      id: p.id,
      findingId: p.findingId,
      repo: p.repo,
      status: p.status,
      callerCompatibility: p.callerCompatibility,
      diff: p.diff,
      codeLocations: p.codeLocations,
      reviewNotes: p.reviewNotes,
      dynamicRetestVerdict: p.dynamicRetestVerdict,
      createdAt: p.createdAt,
      updatedAt: p.updatedAt,
    }))
  return patchProposals
}

/** `runDetail` exchange summary columns (never the full stored body). */
export function runDetailExchangeColumns() {
  return {
    id: tables.brokerExchanges.id,
    assignmentId: tables.brokerExchanges.assignmentId,
    scopeRevision: tables.brokerExchanges.scopeRevision,
    origin: tables.brokerExchanges.origin,
    finalOrigin: tables.brokerExchanges.finalOrigin,
    redirectOrigins: tables.brokerExchanges.redirectOrigins,
    method: tables.brokerExchanges.method,
    pathAndQuery: tables.brokerExchanges.pathAndQuery,
    personaHandle: tables.brokerExchanges.personaHandle,
    status: tables.brokerExchanges.status,
    mediaType: tables.brokerExchanges.mediaType,
    bodyPreview: tables.brokerExchanges.bodyPreview,
    bodyArtifactId: tables.brokerExchanges.bodyArtifactId,
    bodySha256: tables.brokerExchanges.bodySha256,
    durationMs: tables.brokerExchanges.durationMs,
    createdAt: tables.brokerExchanges.createdAt,
  }
}

/** `runDetail` paging envelope: exact per-table totals (unless opted out) plus the page window. */
export function runDetailPaging(host: RunsFacadeHost, runId: string, options?: RunDetailOptions) {
  return options
    ? {
        ...(options.includeTotals === false
          ? {}
          : {
              totals: {
                evidence: host.session.countRunRows('evidence', runId),
                facts: host.session.countRunRows('facts', runId),
                exchanges: host.session.countRunRows('broker_exchanges', runId),
                endpoints: host.session.countRunRows('endpoints', runId),
                endpointParams: host.session.countRunRows('endpoint_params', runId),
                messages: host.session.countRunRows('messages', runId),
                boardMessages: host.session.countRunRows('board_messages', runId),
              },
            }),
        limit: options.limit,
        offset: resolvePageOffset(options.offset),
      }
    : undefined
}

/** Run-detail finding: DB-authoritative scope/provenance columns ride along for UI ↔ export parity. */
type RunDetailFinding = Finding &
  FindingProvenanceFields & { sourceOrigins: string[]; assetId: string; goalRevision: number }

/** `runDetail` findings: the DB row is authoritative for kind, replay spec, tier, and v6 provenance. */
export function runDetailFindings(
  findingsRows: readonly (typeof tables.findings.$inferSelect)[],
): RunDetailFinding[] {
  return findingsRows.map(
    row =>
      ({
        ...row.finding,
        findingKind: row.findingKind,
        replaySpecId: row.replaySpecId ?? row.finding.replaySpecId,
        verificationTier: row.verificationTier ?? row.finding.verificationTier,
        fingerprintHash: row.fingerprintHash ?? row.finding.fingerprintHash,
        supersededByFindingId: row.supersededByFindingId ?? row.finding.supersededByFindingId,
        counterevidence: row.counterevidence ?? row.finding.counterevidence,
        confidenceRationale: row.confidenceRationale ?? row.finding.confidenceRationale,
        severityChangeConditions:
          row.severityChangeConditions ?? row.finding.severityChangeConditions,
        ...(row.codeLocations?.length
          ? { codeLocations: row.codeLocations }
          : row.finding.codeLocations?.length
            ? { codeLocations: row.finding.codeLocations }
            : {}),
        // The DB row is authoritative for the v6 provenance/verification contract.
        provenance: row.provenance,
        ...(row.parentFindingIds?.length ? { parentFindingIds: row.parentFindingIds } : {}),
        verificationStatus: row.verificationClass,
        // BH1-07/08: scope + goal-revision columns so the UI projects exactly like the exports.
        sourceOrigins: row.sourceOrigins,
        assetId: row.assetId,
        goalRevision: row.goalRevision,
      }) as RunDetailFinding,
  )
}
