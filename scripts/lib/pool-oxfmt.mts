/**
 * The merge host's half of formatting a finished branch: the host has no formatter, so one pool node runs the pass a
 * worker runs after its job (pool-oxfmt-node.mts, `main`'s copy, on the branch tip) and its commit comes back as a
 * finished job's does (pool-trusted-tool.mts). The host then only moves the branch.
 *
 * No node, a lost transport or an off-contract answer is `no_verdict`: never "clean", never the branch's fault.
 */
import type { AutofixPlan } from './enqueue-autofix.mts'
import { moveFormattedBranch } from './formatted-branch-move.mts'
import type { PreGateOxfmtResult } from './kovo-dispatch-results.mjs'
import { KERNEL_REVIEW_CHILD_TIMEOUT_MS } from './merge-train-kernel-review.mts'
import { FORMATTER_NO_VERDICT } from './pre-gate-oxfmt-sha.mts'
import { runTrustedToolOnPool } from './pool-trusted-tool.mts'

type Env = Record<string, string | undefined>
type Git = (cwd: string, args: string[]) => { code: number; stdout: string }

const NODE_CLI = 'scripts/lib/pool-oxfmt-node.mts'
const SHA_RE = /^[0-9a-f]{40}$/

/** The two passes: the pre-gate one (code + Markdown) and the enqueue autofix (code, under its own bot commit). */
export type FormatPass = 'pre-gate' | 'enqueue-autofix'
/** pool-oxfmt-node.mts's one JSON line; `commit` is the formatting commit it left on the tip, null = none. */
export type NodeAnswer =
  | {
      readonly pass: 'pre-gate'
      readonly commit: string | null
      readonly result: PreGateOxfmtResult
    }
  | { readonly pass: 'enqueue-autofix'; readonly commit: string | null; readonly plan: AutofixPlan }

interface PoolFormat {
  readonly repoRoot: string
  readonly branch: string
  /** The branch tip to format, and the commit its changed files are counted from. */
  readonly tip: string
  readonly base: string
  readonly env: Env
  readonly git: Git
  readonly say: (line: string) => void
}
type NoVerdict = { readonly kind: 'no_verdict'; readonly reason: string }
type AnswerOf<P extends FormatPass> = Extract<NodeAnswer, { readonly pass: P }>

/** One pass on one pool node: its answer, with a commit that is here and sits directly on the tip. */
function formatOnPool<P extends FormatPass>(
  pass: P,
  i: PoolFormat,
): { readonly kind: 'answered'; readonly answer: AnswerOf<P> } | NoVerdict {
  const run = runTrustedToolOnPool({
    label: `oxfmt-${pass}`,
    repoRoot: i.repoRoot,
    tip: i.tip,
    commits: [i.base],
    script: NODE_CLI,
    args: [pass, '--stream', i.branch, '--base', i.base],
    timeoutMs: KERNEL_REVIEW_CHILD_TIMEOUT_MS,
    env: i.env,
    say: i.say,
  })
  if (run.kind === 'no_verdict') return run
  const answer = run.answer as Partial<NodeAnswer>
  if (answer.pass !== pass || !(answer.commit === null || SHA_RE.test(answer.commit ?? '')))
    return { kind: 'no_verdict', reason: 'off-contract formatter answer' }
  if (answer.commit) {
    const parent = i.git(i.repoRoot, ['rev-parse', '--verify', '--quiet', `${answer.commit}^`])
    if (parent.code !== 0 || parent.stdout.trim() !== i.tip)
      return {
        kind: 'no_verdict',
        reason: `commit ${answer.commit.slice(0, 12)} did not come back`,
      }
  }
  return { kind: 'answered', answer: answer as AnswerOf<P> }
}

/** The enqueue autofix's plan of `i.tip` (enqueue-autofix.mts moves the branch). */
export function planAutofixOnPool(i: PoolFormat): AutofixPlan | NoVerdict {
  const run = formatOnPool('enqueue-autofix', i)
  if (run.kind === 'no_verdict') return run
  const { plan, commit } = run.answer
  return plan.kind === 'planned' ? { ...plan, commit } : plan
}

/** `runPreGateOxfmtAll` for a branch of `i.repoRoot`, the branch moved to the formatting commit. */
export function preGateOxfmtOnPool(
  i: Omit<PoolFormat, 'tip'>,
): PreGateOxfmtResult & { readonly files: readonly string[]; readonly legacy: number } {
  const failed = (reason: string, legacy = 0) => ({ fixed: false, reason, files: [], legacy })
  const shaOf = (ref: string): string | null => {
    const r = i.git(i.repoRoot, ['rev-parse', '--verify', '--quiet', `${ref}^{commit}`])
    return r.code === 0 && r.stdout ? r.stdout.trim() : null
  }
  const tip = shaOf(`refs/heads/${i.branch}`)
  if (!tip) return failed('no-head')
  const base = shaOf(i.base)
  if (!base) return failed('check-error')
  const run = formatOnPool('pre-gate', { ...i, tip, base })
  if (run.kind === 'no_verdict') {
    i.say(`PRE_GATE_OXFMT_NO_VERDICT branch=${i.branch} reason=${JSON.stringify(run.reason)}`)
    return failed(FORMATTER_NO_VERDICT)
  }
  const { commit, result } = run.answer
  const legacy = result.legacy ?? 0
  if (!commit) return { ...result, files: result.files ?? [], legacy }
  const refused = moveFormattedBranch({ ...i, tag: 'PRE_GATE_OXFMT' }, tip, commit)
  return refused ? failed(refused, legacy) : { ...result, files: result.files ?? [], legacy }
}
