/**
 * Remediation patch workflow facade: tool-equipped author repair loop -> host static gates -> Gate-6 dynamic retest
 * (before/after benign baseline replay). The stages live in sibling modules (`patch-workflow-*.ts`: types, git, generate,
 * author, author-tools, static-gates, repair-loop, baseline, gate6, gate6-baseline, gate6-prove, validate); this module
 * re-exports their public API unchanged and binds the stages' `PatchWorkflowHostPort` below.
 */
import { withLabExclusiveLease } from '../runtime/lab/lab-exclusive-lease.ts'
import {
  buildSafeBaselineCandidate, controlArmOnly, synthesizeFromDeclarativeSpec,
} from './patch-workflow-baseline.ts'
import {
  bindPatchWorkflowHostPort, type Gate6BaselineCallerParams, type SynthesizedBaselineCaller,
} from './patch-workflow-types.ts'

export type {
  PatchStatus, CallerCompatibility, DynamicRetestVerdict, PatchCodeLocation, CoverageInventoryEntry, PatchSyntaxCheckResult,
  PatchApplicabilityResult, PatchAuthorOutput, PatchGateResult, PatchGateEvaluation, PatchProposalResult, PatchLlmCall,
  PatchLabRetestContext, PatchWorkflowParams, SynthesizedBaselineCaller,
} from './patch-workflow-types.ts'
export { copyRepoTreeWithoutSymlinks, buildUnifiedDiffFromSnippet } from './patch-workflow-git.ts'
export { verifyPatchApplicability } from './patch-workflow-validate.ts'
export { createPatchAuthorSession } from './patch-workflow-author.ts'
export { evaluatePatchStaticGates } from './patch-workflow-static-gates.ts'
export { deriveGate6EnvelopeTrust } from './patch-workflow-gate6.ts'
export { generateAndReviewPatch } from './patch-workflow-repair-loop.ts'

/**
 * Gate-6 benign baseline caller: the explicit caller authored with the finding (the replay spec's control request),
 * else the spec's declarative control step. Every candidate passes the same `buildSafeBaselineCandidate` envelope
 * (GET/HEAD only, grant read scope, CRLF / credential-header strip) and `controlArmOnly` custody (never a probe arm or
 * `authMutation` step); no candidate ⇒ `null` (fail closed).
 */
export function synthesizeGate6BaselineCaller(params: Gate6BaselineCallerParams): SynthesizedBaselineCaller | null {
  const expectStatus = params.explicitExpectStatus ?? [200, 201, 202, 204]
  const explicit = params.explicitBaselineCaller
  const fromExplicit = explicit
    ? controlArmOnly(params.replaySpec, buildSafeBaselineCandidate({
      origin: explicit.origin, method: explicit.method, pathAndQuery: explicit.pathAndQuery,
      persona: explicit.persona, ...(explicit.headers !== undefined ? { headers: explicit.headers } : {}), grant: params.grant,
    }))
    : null
  if (fromExplicit) return { caller: fromExplicit, expectStatus, source: 'explicit' }

  const fromSpec = synthesizeFromDeclarativeSpec(params.replaySpec, params.grant)
  return fromSpec ? { caller: fromSpec, expectStatus, source: 'spec_control' } : null
}

/** Gate-6 trials hold the per-run lab exclusivity lease from patch apply through rollback completion. */
const withGate6RunLock = <T>(runId: string, fn: () => Promise<T>): Promise<T> =>
  withLabExclusiveLease(runId, 'patch_trial', fn)

bindPatchWorkflowHostPort({ synthesizeGate6BaselineCaller, withGate6RunLock })
