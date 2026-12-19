/**
 * Host static gates (`RETIRE-PATCH-REVIEWER: a`): gate rows derived only from host-observed facts about the authored
 * patch — the diff applied, offline syntax / static AST, the repo's own build/test run (`kovo.repoExec`), the cited
 * enforcing file actually changed, and the author's sibling coverage inventory. No LLM reviewer, no source regexes.
 *
 * Gate 4 (caller compatibility) is NEVER decided here: only the Gate-6 lab trial's before/after benign baseline caller
 * replay settles it (`evaluateGate6BaselineDecision`). Until then it stays unverified (`needs_operator_step`).
 */
import { assertNever } from '../run-status.ts'
import { PATCH_GATE_NAMES, type PatchGateNumber } from './spi.ts'
import type {
  CallerCompatibility,
  PatchApplicabilityResult,
  PatchAuthorOutput,
  PatchGateEvaluation,
  PatchGateResult,
  PatchStatus,
  PatchSyntaxCheckResult,
} from './patch-workflow-types.ts'

const gateRow = (
  gate: PatchGateNumber,
  passed: boolean,
  detail: string,
  extra: Pick<PatchGateResult, 'enforcingLocation'> = {},
): PatchGateResult => ({ gate, name: PATCH_GATE_NAMES[gate - 1]!, passed, detail, ...extra })

/** Only an affirmative `passed` syntax verdict clears Gate 1; every other kind fails closed. */
function syntaxCheckClearsGate1(check: PatchSyntaxCheckResult): boolean {
  switch (check.kind) {
    case 'passed':
      return true
    case 'failed':
    case 'toolchain_unavailable':
    case 'not_applicable':
      return false
    default:
      return assertNever(check, 'Unhandled PatchSyntaxCheckResult kind in Gate 1')
  }
}

/** Author-facing syntax verdict text for repair feedback (`null` when there is nothing to show). */
function syntaxCheckFeedback(check: PatchSyntaxCheckResult): string | null {
  switch (check.kind) {
    case 'passed':
      return check.output ?? null
    case 'failed':
      return check.output
    case 'toolchain_unavailable':
      return check.output ?? check.reason
    case 'not_applicable':
      return check.reason
    default:
      return assertNever(check, 'Unhandled PatchSyntaxCheckResult kind in repair feedback')
  }
}

const isGate1Passing = (app: PatchApplicabilityResult): boolean =>
  app.applicable && syntaxCheckClearsGate1(app.syntaxCheck) && app.repoExec?.status !== 'failed'

const GATE4_UNVERIFIED_DETAIL =
  'Unverified: caller compatibility is decided only by the Gate-6 before/after benign baseline caller replay; operator must confirm legitimate callers.'

/** Verbatim repair feedback for the author: every failing static gate plus the repo-exec output tail. */
function repairFeedback(
  gates: readonly PatchGateResult[],
  app: PatchApplicabilityResult,
): string | null {
  const failing = gates.filter(g => g.gate !== 4 && g.gate !== 6 && g.gate !== 5 && !g.passed)
  if (failing.length === 0) return null
  const lines = failing.map(g => `Gate ${g.gate} (${g.name}) FAILED: ${g.detail}`)
  const syntaxText = syntaxCheckFeedback(app.syntaxCheck)
  if (syntaxText) lines.push(`Syntax/static check (${app.syntaxCheck.kind}):\n${syntaxText}`)
  if (app.repoExec) {
    lines.push(
      `repoExec (${app.repoExec.tier}) ${app.repoExec.status}${app.repoExec.reason ? ` [${app.repoExec.reason}]` : ''} ` +
        `exit ${app.repoExec.exitCode ?? 'none'}${app.repoExec.outputTruncated ? ' (output tail)' : ''}:\n` +
        `stdout:\n${app.repoExec.stdout}\nstderr:\n${app.repoExec.stderr}`,
    )
  }
  return lines.join('\n')
}

export interface PatchStaticGateResult extends PatchGateEvaluation {
  /** Author repair feedback when a blocking static gate failed (`null` when gates 1-3 pass). */
  readonly repairFeedback: string | null
}

/** Host-decided gate rows for one authored patch; status `approved` = gates 1-3 pass (4 + 6 settle in the lab). */
export function evaluatePatchStaticGates(author: PatchAuthorOutput): PatchStaticGateResult {
  const app: PatchApplicabilityResult = author.applicability ?? {
    applicable: false,
    filesModified: [],
    syntaxCheck: author.syntaxCheck,
    hasSubstantiveDiffChange: false,
    citedFileModified: false,
    fixAppliedToCitedFile: false,
    error: 'Patch applicability was never checked.',
  }
  const primary = author.codeLocations[0]
  const enforcingLocation = primary ? `${primary.file}:${primary.startLine}` : undefined
  const gate1 = isGate1Passing(app)
  const gate2 = Boolean(
    enforcingLocation &&
    author.fixBefore.trim() !== author.fixAfter.trim() &&
    app.hasSubstantiveDiffChange &&
    app.citedFileModified &&
    app.fixAppliedToCitedFile,
  )
  const uncovered = author.coverageInventory.filter(
    i => (i.role === 'sibling_route' || i.role === 'sibling_writer') && !i.coveredByPatch,
  )
  const gate3 = uncovered.length === 0
  const repoTests = app.repoExec?.status === 'passed'

  const gates: PatchGateResult[] = [
    gateRow(
      1,
      gate1,
      gate1
        ? `Diff applied cleanly to ${app.filesModified.join(', ')}${app.syntaxCheck.kind === 'passed' ? ` and passed the ${app.syntaxCheck.command}` : ''}${repoTests ? ' and the repo test command' : ''}.`
        : app.error || 'Patch failed applicability, syntax, or repo test check.',
    ),
    gateRow(
      2,
      gate2,
      gate2
        ? `Diff changes the cited enforcing location ${enforcingLocation} (dynamic closure is proven by Gate 6).`
        : !app.citedFileModified
          ? `Patch diff does not modify the cited enforcing file (${primary?.file ?? 'unknown'}).`
          : !app.fixAppliedToCitedFile
            ? `Patch diff does not apply fixBefore -> fixAfter in ${primary?.file ?? 'cited file'}.`
            : 'Patch lacks a concrete enforcing file:line location or substantive fix.',
      enforcingLocation ? { enforcingLocation } : {},
    ),
    gateRow(
      3,
      gate3,
      gate3
        ? `All ${author.coverageInventory.length} inventoried sibling/primary handlers covered.`
        : `Uncovered sibling handler(s): ${uncovered.map(s => `${s.file}:${s.symbol}`).join(', ')}.`,
    ),
    gateRow(4, false, GATE4_UNVERIFIED_DETAIL),
    gateRow(
      5,
      repoTests,
      repoTests
        ? `The repository's own build/test command passed on the patched copy (${app.repoExec!.tier}).`
        : app.repoExec
          ? `Repository tests unverified (${app.repoExec.status}${app.repoExec.reason ? `: ${app.repoExec.reason}` : ''}).`
          : 'Repository tests unverified (the author supplied no test command).',
    ),
    gateRow(
      6,
      false,
      'Dynamic retest unverified (runs only in an authorized local-lab trial with a baseline caller).',
    ),
  ]
  const status: PatchStatus = gate1 && gate2 && gate3 ? 'approved' : 'rejected'
  const callerCompatibility: CallerCompatibility = 'needs_operator_step'
  return {
    approved: status === 'approved',
    status,
    callerCompatibility,
    gates,
    ...(enforcingLocation ? { enforcingLocation } : {}),
    reviewNotes: gates
      .map(g => `Gate ${g.gate} (${g.name}): ${g.passed ? 'PASS' : 'FAIL'} — ${g.detail}`)
      .join('\n'),
    repairFeedback: repairFeedback(gates, app),
  }
}
