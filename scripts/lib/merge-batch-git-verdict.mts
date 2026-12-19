/**
 * merge-batch's git verdict seams: the compose step of `buildTip` (merge-tree onto the running tip) and the batch
 * preflight merge (`git merge` in the preflight worktree). Only a real git exit among the command's documented verdict
 * codes is a verdict (merge-tree / merge 1: a conflict); a killed, timed-out or unspawned git (ENOBUFS included), or
 * any other exit, is an infra fault the caller re-queues — never a conflict, never CONFLICT_DEFERRED. The same holds
 * for a generated-JSON resolution that faulted (`ManifestRegenOutcome` `infra_fault`).
 */
import { git } from './merge-batch-default-gate.mts'
import {
  type ChildExit,
  childVerdict,
  type InfraFault,
  type InfraVerdict,
  inconclusive,
} from './merge-infra-verdict.mts'
import {
  isGeneratedJsonOnlyConflict,
  type ManifestRegenOutcome,
  resolveManifestConflictDetached,
} from './merge-train-manifest-conflict.mts'

type Env = Record<string, string | undefined>
type Member = { readonly name: string; readonly sha: string }

/**
 * One git run -> git's own exit code when it is one of `verdicts` (the command's documented verdict codes), else
 * inconclusive: a run with no exit status of its own (spawn / timeout / signal) or an undocumented exit.
 */
export function gitExitVerdict(
  r: { readonly exit: ChildExit; readonly err: string },
  label: string,
  verdicts: readonly number[],
): InfraVerdict<number> {
  const v = childVerdict(r.exit, label, code => (verdicts.includes(code) ? code : null))
  if (v.kind === 'conclusive') return v
  const stderr = r.err.trim().split('\n')[0]
  return stderr ? inconclusive(v.fault, `${v.detail}: ${stderr}`) : v
}

/** How one member's merge step ended: merged (clean tree / resolved commit), a conflict verdict, or an infra fault. */
export type MergeStep =
  | { readonly kind: 'clean'; readonly tree: string }
  | { readonly kind: 'resolved'; readonly sha: string }
  | { readonly kind: 'conflict'; readonly reason: string }
  | { readonly kind: 'fault'; readonly fault: InfraFault; readonly detail: string }

/** The preflight merge's outcome: merged (cleanly or resolved), a conflict verdict, or an infra fault. */
export type PreflightStep =
  | { readonly kind: 'merged' }
  | Extract<MergeStep, { readonly kind: 'conflict' | 'fault' }>

/** A failed generated-JSON resolution: its `violation` is the conflict verdict, its `infra_fault` stays a fault. */
function unresolved(
  rr: Extract<ManifestRegenOutcome, { readonly ok: false }>,
): Extract<MergeStep, { readonly kind: 'conflict' | 'fault' }> {
  return rr.outcome.kind === 'infra_fault'
    ? { kind: 'fault', fault: rr.outcome.fault, detail: rr.reason }
    : { kind: 'conflict', reason: rr.reason }
}

/**
 * buildTip's compose step: merge `branch` onto `head` without a worktree (one `merge-tree --name-only` run: line 1 is
 * the tree, the rest the conflicted paths). A generated-JSON-only conflict resolves through
 * `resolveManifestConflictDetached`; every other conflict fails closed as `conflict`.
 */
export function composeMergeStep(o: {
  readonly repo: string
  readonly head: string
  readonly branch: Member
  readonly message: string
  readonly env: Env
}): MergeStep {
  const args = ['merge-tree', '--write-tree', '--name-only', '--no-messages', o.head, o.branch.sha]
  const mt = git(o.repo, args, { allowFail: true })
  const v = gitExitVerdict(mt, `git merge-tree ${o.head.slice(0, 12)} ${o.branch.name}`, [0, 1])
  if (v.kind === 'inconclusive') return { kind: 'fault', fault: v.fault, detail: v.detail }
  const [tree, ...paths] = mt.out.split('\n').filter(Boolean)
  if (!tree)
    return { kind: 'fault', fault: 'no_verdict', detail: `git ${args.join(' ')} printed no tree` }
  if (v.value === 0) return { kind: 'clean', tree }
  if (!isGeneratedJsonOnlyConflict([...new Set(paths)]))
    return { kind: 'conflict', reason: 'non-manifest conflict' }
  const rr = resolveManifestConflictDetached(o)
  return rr.ok ? { kind: 'resolved', sha: rr.sha } : unresolved(rr)
}

/**
 * The batch preflight merge of `branch` into the preflight worktree (HEAD = `base`). `merge` exit 1 is a conflict,
 * which `resolve` (merge-train-manifest-conflict `resolveManifestConflict`) settles; any unmerged outcome resets the
 * worktree to `base`. Never reads a faulted git or a faulted resolution as CONFLICT_DEFERRED.
 */
export function preflightMergeStep(o: {
  readonly worktree: string
  readonly base: string
  readonly branch: Member
  readonly depsSource: string
  readonly env: Env
  readonly resolve: (r: {
    readonly worktree: string
    readonly base: string
    readonly branch: string
    readonly depsSource: string
    readonly env: Env
  }) => ManifestRegenOutcome
}): PreflightStep {
  const { worktree, base, branch } = o
  const message = `Merge ${branch.name} (merge batch preflight)`
  const m = git(worktree, ['merge', '--no-edit', '-q', '-m', message, branch.sha], {
    env: o.env,
    allowFail: true,
  })
  const v = gitExitVerdict(m, `git merge ${branch.name}`, [0, 1])
  const reset = () => {
    git(worktree, ['merge', '--abort'], { allowFail: true })
    git(worktree, ['reset', '--hard', '-q', base], { allowFail: true })
  }
  if (v.kind === 'inconclusive') {
    reset()
    return { kind: 'fault', fault: v.fault, detail: v.detail }
  }
  if (v.value === 0) return { kind: 'merged' }
  const env = { ...process.env, ...o.env }
  const rr = o.resolve({ worktree, base, branch: branch.name, depsSource: o.depsSource, env })
  if (rr.ok) return { kind: 'merged' }
  reset()
  return unresolved(rr)
}
