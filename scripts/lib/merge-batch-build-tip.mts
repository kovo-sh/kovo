/**
 * merge-batch's ephemeral merge tip: base + branches composed as commits (merge-tree + commit-tree, no worktree
 * touched). `buildTip` blocks (row tools, pool capacity waits), so the train awaits it as `buildTipInChild`
 * (merge-train-compose-child.mts); the child loads this module, never all of merge-batch.mjs.
 */
import { git } from './merge-batch-git.mts'
import { composeMergeStep } from './merge-batch-git-verdict.mts'
import { identityEnv, tipDateEnv } from './merge-batch-landing.mts'
import type { InfraFault } from './merge-infra-verdict.mts'
import type { TipOwner } from './merge-train-inline-timings.mts'
import { type GeneratedTip, normalizeGeneratedTip } from './merge-train-generated-reset.mts'
import { regenStaleMergeDetached } from './merge-train-manifest-conflict.mts'

export type TipMember = { readonly name: string; readonly sha: string }

export interface BuiltTip<B extends TipMember> {
  readonly tip: string
  readonly generatedReset: GeneratedTip
  readonly included: readonly B[]
  readonly conflicts: readonly (B & { readonly reason: string })[]
  readonly faults: readonly (B & { readonly fault: InfraFault; readonly detail: string })[]
}

const isAncestor = (repo: string, a: string, b: string): boolean =>
  git(repo, ['merge-base', '--is-ancestor', a, b], { allowFail: true }).ok

/**
 * `head` is on `sha`'s first-parent line, so taking `sha` as the next tip keeps main's own line. A branch that merged
 * main in holds `head` only as a second parent: landing it as it is would make main's first-parent history the
 * branch's and hide every landing since the fork from whatever walks that line (2026-12-27, a 19-commit cutover).
 */
const extendsFirstParentLine = (repo: string, head: string, sha: string): boolean => {
  const own = git(repo, ['rev-list', '--first-parent', '--parents', `${head}..${sha}`]).out
  return own.split('\n').at(-1)?.split(' ')[1] === head
}

export function buildTip<B extends TipMember>(
  repo: string,
  baseSha: string,
  branches: readonly B[],
): BuiltTip<B> {
  // Pinned commit dates (merge-batch-landing.mts tipDateEnv): identical base + branch SHAs build the identical tip SHA.
  const idEnv = {
    ...identityEnv(repo, process.env),
    ...tipDateEnv(repo, [baseSha, ...branches.map(b => b.sha)]),
  }
  let head = baseSha
  let tipOwner: TipOwner = 'branch' // 'train' once head is a merge commit composed here (re-issuable)
  const included: B[] = []
  const conflicts: (B & { reason: string })[] = []
  const faults: (B & { fault: InfraFault; detail: string })[] = []
  const env = { ...process.env, ...idEnv }
  for (const b of branches) {
    if (isAncestor(repo, b.sha, head)) {
      included.push(b)
      continue
    }
    if (isAncestor(repo, head, b.sha) && extendsFirstParentLine(repo, head, b.sha)) {
      head = b.sha
      tipOwner = 'branch'
      included.push(b)
      continue
    }
    // generated-JSON-only conflicts resolve, all else fails closed; a git that named no verdict is a fault, never a
    // conflict
    const message = `Merge ${b.name} (merge batch)`
    const step = composeMergeStep({ repo, head, branch: b, message, env })
    if (step.kind === 'fault') {
      faults.push({ ...b, fault: step.fault, detail: step.detail })
      continue
    }
    if (step.kind === 'conflict') {
      conflicts.push({ ...b, reason: step.reason })
      continue
    }
    if (step.kind === 'resolved') head = step.sha
    else {
      // A clean merge can still leave a regen row stale (both sides changed its sources): the registry re-checks the
      // merged tree and regenerates into the merge commit; `unrepaired` keeps the plain merge so the gate reports it.
      const rg = regenStaleMergeDetached({ repo, head, branch: b, message, env })
      head =
        rg.kind === 'regenerated'
          ? rg.sha
          : git(repo, ['commit-tree', step.tree, '-p', head, '-p', b.sha, '-m', message], {
              env: idEnv,
            }).out
    }
    tipOwner = 'train'
    included.push(b)
  }
  // `generatedReset` infra_fault: tip left unnormalized; merge-batch settles the group as a retriable infra fault (a
  // `branch_defect` blames its culprits and re-composes the rest). A seed-only normalization of a `train` tip is folded
  // into its merge commit (merge-train-inline-timings.mts).
  const generatedReset = normalizeGeneratedTip({
    ...{ repo, base: baseSha, tip: head },
    ...{ branches: included, env, tipOwner },
  })
  return { tip: generatedReset.tip, generatedReset, included, conflicts, faults }
}
