/**
 * Bounded 1-round auto-repair of a failed `--target-branch` preflight gate (`runTargetPreflightGate`,
 * kovo-dispatch-preflight-review.mjs): a mechanical 1–3 test-file bounce gets ONE focused repair session on the
 * same worktree + branch and ONE gate re-run instead of a manual retry wakeup. Never a weaker gate:
 *
 *   - classifyPreflightRepairability(): the shared merge-gate classifier (kovo-dispatch-gate-repair.mts
 *     `classifyGateFailure`, the ONE gate-log grammar) bounded to PREFLIGHT_REPAIR_TEST_FILES files; a failed
 *     static check (kernel purity / evidence firewall / lossless binding / ...), an unlocated typecheck, a typecheck
 *     file outside the lease, no failing test file, an unleased job, a kernel-fenced file without `allowKernel`, or a
 *     spent round is `not_repairable`.
 *   - preflightAutoRepair(): the round loop. `priorRounds` feeds the classifier, which escalates every round >= 1
 *     (`round_budget_exhausted`), so at most one repair session ever runs. The repair diff must stay inside the job
 *     lease + the admitted failing test files and (without `allowKernel`) off the kernel lane, else fail closed.
 *     A moved head is re-attested by runPreMergeChain (R3-05 re-review on the new SHA when the kernel lane applies).
 *   - buildSelfRepairPrompt() / preflightGateCommand(): the `--preflight-review` chain's self-repair brief (gate
 *     tail + seam findings) and the ONE preflight gate command string, re-exported by kovo-dispatch-preflight-review.
 */
import { spawnSync } from 'node:child_process'
import { readFileSync } from 'node:fs'
import { join, matchesGlob } from 'node:path'
import {
  type AutoRepairDecision,
  classifyGateFailure,
  isRepairableTestPath,
  parseFailedGatePhases,
  parseFailingTestFilesFromGateLog,
  renderBoundedRepairBrief,
} from './kovo-dispatch-gate-repair.mts'
import { DEFER_UNWIRED_FLAG } from './dispatch-preflight.mts'
import { changedPathsArgv, changedPathsOf } from './git-branch-cas.mts'
import { citedSeamRuleIds, renderSeamReviewerRules } from './seam-rules-contract.mts'
import { KERNEL_MANIFEST_REL, isTrainSpecialPath, kernelLaneFilesTouched } from './kernel-lane.mts'

/** Operator-set bound on failing test files one preflight repair round may own (brief: THROUGHPUT-WAVE3 A). */
const PREFLIGHT_REPAIR_TEST_FILES = 3
const PREFIX = '[kovo-dispatch]'

/** Gate / session output lines a repair prompt or failure reason quotes. */
export const PREFLIGHT_TAIL_LINES = 20
/** Claim prefix of one review finding's proof in the self-repair brief. */
const MAX_PROOF_CHARS = 300 // kovo-cap: render:self-repair brief proof clip (full proof in the rejection ledger)
/** One seam-review finding a self-repair round must clear (opus-diff-review.mjs `--json`). */
export interface SelfRepairFinding {
  readonly severity: string
  readonly ruleId: string
  readonly file: string
  readonly line?: number | null
  readonly proof?: unknown
}
export interface SelfRepairPromptInput {
  readonly stream: string
  readonly branch: string
  readonly base: string
  readonly gate: { readonly ok: boolean; readonly tail?: string }
  readonly findings: readonly SelfRepairFinding[]
  readonly deferUnwired?: boolean
}
export const PREFLIGHT_GATE_CMD = Object.freeze(['bash', 'scripts/worker-gate.sh', '--preflight'])
/**
 * The preflight gate shell command for a placed (pool remote-gate) run and the self-repair brief: ONE string, so a
 * cutover (`deferUnwired`) repair re-runs exactly the gate the dispatcher ran, wherever it was placed.
 */
export const preflightGateCommand = (deferUnwired: boolean): string =>
  [...PREFLIGHT_GATE_CMD, ...(deferUnwired ? [DEFER_UNWIRED_FLAG] : [])].join(' ')

/** The focused self-repair brief (rule IDs, files, proofs; no secrets, no raw probe strings). */
export function buildSelfRepairPrompt({
  stream,
  branch,
  base,
  gate,
  findings,
  deferUnwired = false,
}: SelfRepairPromptInput): string {
  // A cutover repair re-runs the same deferred gate the dispatcher ran (check-unwired stays strict on main).
  const gateCmd = preflightGateCommand(deferUnwired)
  const lines = [
    `# Pre-merge self-repair: \`${branch}\` (stream ${stream})`,
    '',
    'Your branch failed the worker-side pre-merge preflight. Fix ONLY the issues below, minimally,',
    'inside the files your diff already touches. Defensive QA framing; follow AGENTS.md.',
    '',
  ]
  if (!gate.ok) {
    lines.push(`## \`${gateCmd}\` failed (last ${PREFLIGHT_TAIL_LINES} lines)`, '```')
    lines.push(gate.tail || '(no output)', '```', '')
  }
  if (findings.length) {
    lines.push(`## Opus seam review findings (\`git diff ${base.slice(0, 12)}..HEAD\`)`)
    for (const f of findings) {
      const at = f.line ? `${f.file}:${f.line}` : f.file
      lines.push(
        `- ${f.severity} ${f.ruleId} \`${at}\` — ${String(f.proof).slice(0, MAX_PROOF_CHARS)}`,
      )
    }
    const cited = citedSeamRuleIds(findings)
    if (cited.length)
      lines.push(
        '',
        '## Cited seam rules (shared contract)',
        renderSeamReviewerRules({ ids: cited }),
      )
    lines.push(
      '',
      'A finding you judge a false positive may instead carry a commit trailer',
      '`Review-override: R<n> <concrete reason>` (never a placeholder reason).',
      '',
    )
  }
  lines.push(
    '## Then',
    `1. Re-run \`${gateCmd}\` until it passes.`,
    `2. Commit on \`${branch}\` (never push / merge / touch main). Exit non-zero if you cannot fix it.`,
    '',
  )
  return lines.join('\n')
}

export type PreflightRepairability =
  | {
      readonly kind: 'repairable'
      readonly failingTests: readonly string[]
      readonly summary: string
      readonly decision: AutoRepairDecision
    }
  | { readonly kind: 'not_repairable'; readonly reason: string }

/** The fence one repair round runs inside: the job's lease globs, its kernel opt-in and rounds already spent. */
export interface PreflightRepairLease {
  readonly paths: readonly string[] | null
  readonly allowKernel: boolean
  readonly priorRounds: number
}

const notRepairable = (reason: string): PreflightRepairability => ({
  kind: 'not_repairable',
  reason,
})
const inLease = (paths: readonly string[], file: string) =>
  paths.some(g => g === file || matchesGlob(file, g))

/** Pure: may this failed `worker-gate.sh --preflight` output get the one bounded repair round? */
export function classifyPreflightRepairability(
  gateOutput: string,
  lease: PreflightRepairLease,
): PreflightRepairability {
  const paths = lease.paths ?? []
  if (paths.length === 0) return notRepairable('unleased job: a repair round has no fence')
  const decision = classifyGateFailure({
    conflictFiles: [],
    failingTestFiles: parseFailingTestFilesFromGateLog(gateOutput),
    failedPhases: parseFailedGatePhases(gateOutput),
    isRedLock: false,
    isR305ReviewRejection: false,
    touchesKernel: false,
    priorRepairRounds: lease.priorRounds,
    maxFailingTests: PREFLIGHT_REPAIR_TEST_FILES,
  })
  switch (decision.kind) {
    case 'escalate':
      return notRepairable(`${decision.reason}: ${decision.detail}`)
    case 'auto_regenerate':
      return notRepairable(`unexpected artifact conflict: ${decision.files.join(', ')}`)
    case 'auto_repair':
      break
    default: {
      const never: never = decision
      throw new TypeError(`classifyPreflightRepairability: unhandled ${JSON.stringify(never)}`)
    }
  }
  const tests = decision.failingTests
  if (tests.length === 0) return notRepairable('typecheck-only failure names no failing test file')
  const tscFiles = [...new Set(decision.typecheckErrors.map(l => l.file))]
  const unleased = tscFiles.filter(f => !tests.includes(f) && !inLease(paths, f))
  if (unleased.length)
    return notRepairable(`typecheck error outside the lease: ${unleased.join(', ')}`)
  const kernel = decision.requiresKernelReview || tscFiles.some(isTrainSpecialPath)
  if (kernel && !lease.allowKernel)
    return notRepairable('the failure names a kernel-fenced file and the job has no allowKernel')
  const tsc = decision.typecheckErrors.length
  const summary = `${tests.length} failing test file(s)${tsc ? ` + ${tsc} typecheck error(s)` : ''}`
  return { kind: 'repairable', failingTests: tests, summary, decision }
}

/** The job-done ctx fields one repair round reads (kernelGuardJobCtx / premergeJobCtx). */
export interface PreflightRepairJob {
  readonly stream: string
  readonly branch: string
  readonly localWorktree: string
  readonly lease: readonly string[] | null
  readonly allowKernel?: boolean
  readonly noPreflightRepair?: boolean
}
export interface PreflightGateRun {
  readonly ok: boolean
  readonly infra: string | null
  readonly output?: string
  readonly tail?: string
}
export interface PreflightGateRound {
  readonly range: { readonly head: string; readonly base: string; readonly gateBase: string }
  readonly gate: PreflightGateRun
}
export interface PreflightRepairPorts {
  readonly repoRoot: string
  readonly say: (line: string) => void
  readonly runRepair: (a: { worktree: string; prompt: string; job: PreflightRepairJob }) => {
    readonly ok: boolean
    readonly infra: string | null
    readonly exit?: number | null
  }
  /** Re-resolve the branch range and re-run the preflight gate on its (new) head; null = unresolvable. */
  readonly regate: () => PreflightGateRound | null
}
/** `gated`: judge this round's gate as before (pass / FAIL / infra); `rejected`: the repair itself failed closed. */
export type PreflightRepairOutcome =
  | ({ readonly kind: 'gated' } & PreflightGateRound)
  | { readonly kind: 'rejected'; readonly reason: string }

function repairPrompt(job: PreflightRepairJob, round: PreflightGateRound, v: AutoRepairDecision) {
  const brief = renderBoundedRepairBrief({
    stream: job.stream,
    branch: job.branch,
    lease: job.lease ?? [],
    decision: v,
  })
  const tail = round.gate.tail || '(no output)'
  return [
    brief,
    `## Preflight gate output (diff \`git diff ${round.range.base.slice(0, 12)}..HEAD\`)`,
    '```',
    tail,
    '```',
    '',
    '- Re-run `bash scripts/worker-gate.sh --preflight`; commit on the branch (never push / merge / touch main).',
    '',
  ].join('\n')
}

/** Paths the repair commits changed, or a fail-closed reason (outside lease + admitted tests, kernel lane). */
function repairDiffProblem(
  job: PreflightRepairJob,
  admitted: readonly string[],
  from: string,
  to: string,
  repoRoot: string,
): string | null {
  const r = spawnSync('git', ['-C', repoRoot, ...changedPathsArgv(from, to)], {
    encoding: 'utf8',
  })
  if (r.status !== 0) return `cannot diff the repair commits: ${String(r.stderr).trim()}`
  const touched = changedPathsOf(String(r.stdout))
  const lease = job.lease ?? []
  const outside = touched.filter(f => !admitted.includes(f) && !inLease(lease, f))
  if (outside.length) return `auto-repair touched files outside the lease: ${outside.join(', ')}`
  if (job.allowKernel === true) return null
  let manifest: Set<string>
  try {
    const files = JSON.parse(readFileSync(join(repoRoot, KERNEL_MANIFEST_REL), 'utf8'))?.files
    if (!Array.isArray(files)) return `${KERNEL_MANIFEST_REL} has no files[]`
    manifest = new Set(files.map(String))
  } catch (err) {
    return `${KERNEL_MANIFEST_REL} unreadable: ${(err as Error).message}`
  }
  const kernel = kernelLaneFilesTouched(touched, manifest)
  return kernel.length
    ? `auto-repair touched kernel files without allowKernel: ${kernel.join(', ')}`
    : null
}

/**
 * At most one bounded repair round for a failed preflight gate. Not repairable on the first round (or opted out
 * with `--no-preflight-repair`): the first round is returned unchanged, so the caller fails exactly as before.
 */
export function preflightAutoRepair(
  job: PreflightRepairJob,
  first: PreflightGateRound,
  ports: PreflightRepairPorts,
): PreflightRepairOutcome {
  let cur = first
  let tests = 0
  const done = (outcome: 'ok' | 'fail', r: PreflightRepairOutcome) => {
    ports.say(`${PREFIX} PREFLIGHT_AUTO_REPAIR job=${job.stream} tests=${tests} outcome=${outcome}`)
    return r
  }
  const rejected = (reason: string) => done('fail', { kind: 'rejected', reason })
  for (let round = 0; ; round += 1) {
    if (cur.gate.ok || cur.gate.infra || (round === 0 && job.noPreflightRepair === true))
      return round === 0
        ? { kind: 'gated', ...cur }
        : done(cur.gate.ok ? 'ok' : 'fail', { kind: 'gated', ...cur })
    const lease = { paths: job.lease, allowKernel: job.allowKernel === true, priorRounds: round }
    const v = classifyPreflightRepairability(cur.gate.output ?? '', lease)
    if (v.kind === 'not_repairable') {
      if (round > 0)
        return rejected(`gate still FAIL after ${round} auto-repair round(s): ${v.reason}`)
      ports.say(
        `${PREFIX} PREFLIGHT_AUTO_REPAIR_SKIPPED job=${job.stream} reason=${JSON.stringify(v.reason)}`,
      )
      return { kind: 'gated', ...cur }
    }
    tests = v.failingTests.length
    ports.say(`${PREFIX} PREFLIGHT_AUTO_REPAIR_START job=${job.stream} ${v.summary}`)
    const rep = ports.runRepair({
      worktree: job.localWorktree,
      prompt: repairPrompt(job, cur, v.decision),
      job,
    })
    // An inconclusive session is an infra fault on this head (never blamed on the branch).
    if (rep.infra)
      return done('fail', {
        kind: 'gated',
        range: cur.range,
        gate: { ok: false, infra: rep.infra },
      })
    if (!rep.ok) return rejected(`auto-repair session exit=${rep.exit ?? 'signal'}`)
    const next = ports.regate()
    if (!next) return rejected('cannot resolve the branch after auto-repair')
    if (next.range.head === cur.range.head) return rejected('auto-repair made no commit')
    const admitted = v.failingTests.filter(isRepairableTestPath)
    const problem = repairDiffProblem(
      job,
      admitted,
      cur.range.head,
      next.range.head,
      ports.repoRoot,
    )
    if (problem) return rejected(problem)
    cur = next
  }
}
