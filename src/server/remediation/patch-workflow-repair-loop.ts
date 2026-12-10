/**
 * Patch workflow orchestration (`RETIRE-PATCH-REVIEWER: a`): tool-equipped author -> host static gates -> Gate-6 lab
 * trial, with REAL gate failures fed back to the author for repair. There is no reviewer stage and no source-regex
 * override: Gate 1 is the host applicability / syntax / repo-test run, Gate 4 the before/after benign baseline caller
 * replay, Gate 6 the zero-LLM exploit retest.
 *
 * Repairable failures (the patch itself is at fault): a blocking static gate (1-3), a still-reproducing exploit, or a
 * regressed baseline caller. Environment outcomes (missing / drifted baseline, inconclusive retest, rollback desync)
 * are final: re-authoring cannot fix them. The loop ends when the author session ends (`patch-workflow-author.ts`).
 */
import { randomUUID } from 'node:crypto'
import { redact } from '../redact.ts'
import { exactRedactPatchCode } from './patch-code-redaction.ts'
import { createPatchAuthorSession } from './patch-workflow-author.ts'
import {
  runGate6LabTrial,
  type Gate6State,
  type Gate6TrialReasonCode,
} from './patch-workflow-gate6.ts'
import { evaluatePatchStaticGates } from './patch-workflow-static-gates.ts'
import {
  patchWorkflowHost,
  type PatchAuthorOutput,
  type PatchProposalResult,
  type PatchWorkflowParams,
} from './patch-workflow-types.ts'

const PATCH_REPAIR_ROUNDS_COUNTER = 'remediation.patch_author.repair_rounds'

const REPAIRABLE_GATE6: ReadonlySet<Gate6TrialReasonCode> = new Set([
  'still_reproduced',
  'baseline_regressed',
])

const PATCH_EXPORT_BLOCKED_NOTE =
  'Export blocked: the verified diff contains exact credential material; a redacted copy would no longer be the verified patch.'

interface PatchAttempt {
  readonly author: PatchAuthorOutput
  readonly st: Gate6State
  /** Feedback for the author when this attempt failed for a patch-attributable reason. */
  readonly repairFeedback: string | null
}

/** Host gates + (when approved statically and a lab exists) the Gate-6 trial for one authored patch. */
async function evaluateAttempt(
  params: PatchWorkflowParams,
  author: PatchAuthorOutput,
  proposalId: string,
): Promise<PatchAttempt> {
  const statics = evaluatePatchStaticGates(author)
  const st: Gate6State = {
    finalStatus: statics.status,
    callerCompatibility: statics.callerCompatibility,
    dynamicRetestVerdict: 'skipped',
    gates: [...statics.gates],
  }
  if (!params.labRetest) {
    return { author, st, repairFeedback: statics.repairFeedback }
  }
  if (st.finalStatus !== 'approved') {
    st.gates[5] = {
      gate: 6,
      name: 'dynamic_retest',
      passed: false,
      detail: `Dynamic retest skipped because static gate status was "${st.finalStatus}".`,
    }
    return { author, st, repairFeedback: statics.repairFeedback }
  }
  const lr = params.labRetest
  await patchWorkflowHost().withGate6RunLock(lr.runId, () =>
    runGate6LabTrial(params, lr, author, proposalId, st),
  )
  const repairable = st.reasonCode !== undefined && REPAIRABLE_GATE6.has(st.reasonCode)
  return {
    author,
    st,
    repairFeedback: repairable
      ? `Gate 6 (${st.reasonCode}) FAILED on the patched lab: ${st.dynamicRetestSummary ?? ''}`
      : null,
  }
}

export async function generateAndReviewPatch(
  params: PatchWorkflowParams,
): Promise<PatchProposalResult> {
  const now = Date.now(),
    proposalId = randomUUID()
  const session = createPatchAuthorSession(params)
  const first = await session.propose()
  if (!first) throw new Error(`Patch author produced no patch: ${session.endReason ?? 'unknown'}`)
  let attempt = await evaluateAttempt(params, first, proposalId)
  const repairNotes: string[] = []
  while (attempt.repairFeedback !== null && session.repairable) {
    let next: PatchAuthorOutput | null
    try {
      next = await session.propose(attempt.repairFeedback)
    } catch (err) {
      // A failed repair round never discards the earlier evaluated attempt (aborts still propagate).
      params.signal?.throwIfAborted()
      repairNotes.push(
        `Author repair round failed (${err instanceof Error ? err.message : String(err)}); kept the earlier evaluated attempt.`,
      )
      break
    }
    if (!next) {
      repairNotes.push(`Author repair loop ended: ${session.endReason ?? 'unknown'}.`)
      break
    }
    params.onCounter?.(PATCH_REPAIR_ROUNDS_COUNTER)
    repairNotes.push(`Author repaired the patch after: ${attempt.repairFeedback.split('\n')[0]}`)
    attempt = await evaluateAttempt(params, next, proposalId)
  }

  const { author, st } = attempt
  // Code fields: exact-value redaction only (patch-code-redaction.ts); altered bytes => export_blocked, never shipped.
  const diff = exactRedactPatchCode(author.diff, params.secrets)
  const fixBefore = exactRedactPatchCode(author.fixBefore, params.secrets)
  const fixAfter = exactRedactPatchCode(author.fixAfter, params.secrets)
  const exportBlocked = diff.altered || fixBefore.altered || fixAfter.altered
  return {
    id: proposalId,
    runId: params.runId,
    findingId: params.finding.id,
    repo: params.repo,
    status: exportBlocked ? 'export_blocked' : st.finalStatus,
    callerCompatibility: st.callerCompatibility,
    fixBefore: fixBefore.code,
    fixAfter: fixAfter.code,
    diff: diff.code,
    codeLocations: author.codeLocations,
    coverageInventory: author.coverageInventory,
    gates: st.gates,
    reviewNotes: redact(
      [
        ...(exportBlocked ? [PATCH_EXPORT_BLOCKED_NOTE] : []),
        ...repairNotes,
        ...st.gates.map(
          g => `Gate ${g.gate} (${g.name}): ${g.passed ? 'PASS' : 'FAIL'} — ${g.detail}`,
        ),
      ].join('\n'),
      params.secrets,
    ),
    dynamicRetestVerdict: st.dynamicRetestVerdict,
    dynamicRetestSummary: st.dynamicRetestSummary
      ? redact(st.dynamicRetestSummary, params.secrets)
      : undefined,
    ...(st.patchBrokeHopId !== undefined ? { patchBrokeHopId: st.patchBrokeHopId } : {}),
    ...(st.compositeVerdict !== undefined ? { compositeVerdict: st.compositeVerdict } : {}),
    ...(st.compositeRetestProof ? { compositeRetestProof: st.compositeRetestProof } : {}),
    ...(st.labRevision ? { labRevision: st.labRevision } : {}),
    createdAt: now,
    updatedAt: Date.now(),
  }
}
