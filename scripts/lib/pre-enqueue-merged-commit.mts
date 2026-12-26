/**
 * The pre-enqueue check's merged commit of a branch onto main. A conflict whose every path is a generated-JSON
 * registry row resolves through the SAME call merge-batch-build-tip.mts `buildTip` makes (`resolveManifestConflictDetached`,
 * merge-train-manifest-conflict.mts, in a temporary detached worktree; never the caller's checkout), so pre-enqueue
 * never refuses a branch the train would land. Any other conflict, and a failed or no-verdict resolution, stays a
 * `conflict` failure (the resolver's reason in `firstError`).
 *
 * `trainNormalizedCommit` is the tree the check attests: the merged commit with every train-owned generated JSON the
 * branch triggers reset to main and rebuilt by the SAME `normalizeGeneratedTip` merge-batch `buildTip` runs last
 * (timing seed, kernel manifest, ratchet baselines), so a one-branch batch on an unmoved main gates exactly the
 * checked tree (its gate units read the same blobs) instead of a seed-only delta.
 */
import { identityEnv } from './merge-batch-landing.mts'
import { gateVerdict, type InfraFault, verdictExitsReading } from './merge-infra-verdict.mts'
import { normalizeGeneratedTip } from './merge-train-generated-reset.mts'
import {
  isGeneratedJsonOnlyConflict,
  resolveManifestConflictDetached,
} from './merge-train-manifest-conflict.mts'

/**
 * One git run. `code` is the shell status of the run (merge-infra-verdict `exitStatus`): git's own exit, or 124 /
 * 127 / 128+n when git named none (timeout, spawn failure or ENOBUFS, kill).
 */
type GitOut = { code: number; stdout: string; stderr?: string }
type Git = (cwd: string, args: string[], timeout?: number) => GitOut
type Env = Record<string, string | undefined>

/** A merge that named no verdict (git exited with no status of its own): the caller defers, never blames the branch. */
export type MergeNoVerdict = { readonly fault: InfraFault; readonly detail: string }

/**
 * `out` -> git's own exit code when it is one of `verdicts`, else the no-verdict reason (a kill, timeout or spawn
 * fault, or any other git exit).
 */
function gitVerdict(
  what: string,
  out: GitOut,
  verdicts: readonly number[],
): { readonly code: number } | { readonly inconclusive: MergeNoVerdict } {
  const v = gateVerdict(
    out.code,
    what,
    verdictExitsReading(verdicts, code => code),
  )
  if (v.kind === 'conclusive') return { code: v.value }
  const stderr = (out.stderr ?? '').trim().split('\n')[0]
  return { inconclusive: { fault: v.fault, detail: stderr ? `${v.detail}: ${stderr}` : v.detail } }
}

/**
 * Detached merge commit of `tip` onto `main` (the tip itself when it already contains main). Only a real git exit
 * code is a verdict (merge-tree 1: a conflict); a killed, timed-out or unspawned git, or any other exit, is
 * `inconclusive`, never a zero-file conflict.
 */
export function mergedCommit(
  git: Git,
  repoRoot: string,
  main: string,
  tip: string,
): { sha: string } | { conflict: string[] } | { inconclusive: MergeNoVerdict } {
  const ancestor = gitVerdict(
    `git merge-base --is-ancestor ${main} ${tip}`,
    git(repoRoot, ['merge-base', '--is-ancestor', main, tip]),
    [0, 1],
  )
  if ('inconclusive' in ancestor) return ancestor
  if (ancestor.code === 0) return { sha: tip }
  const out = git(repoRoot, [
    'merge-tree',
    '--write-tree',
    '--name-only',
    '--no-messages',
    main,
    tip,
  ])
  const merge = gitVerdict(`git merge-tree ${main} ${tip}`, out, [0, 1])
  if ('inconclusive' in merge) return merge
  const [tree, ...conflicts] = out.stdout.split('\n').filter(Boolean)
  if (merge.code === 1) return { conflict: [...new Set(conflicts)] }
  if (!tree) throw new Error(`git merge-tree ${main} ${tip} printed no tree`)
  const ident = ['-c', 'user.name=kovo-pre-enqueue', '-c', 'user.email=pre-enqueue@localhost']
  const commitOut = git(repoRoot, [
    ...ident,
    'commit-tree',
    tree,
    '-p',
    main,
    '-p',
    tip,
    '-m',
    'pre-enqueue merge',
  ])
  const commit = gitVerdict(`git commit-tree ${tree}`, commitOut, [0])
  if ('inconclusive' in commit) return commit
  if (!commitOut.stdout) throw new Error(`git commit-tree ${tree} printed no commit`)
  return { sha: commitOut.stdout }
}

/** A merge conflict the check settles as `reason: 'conflict'`. */
export interface PreEnqueueConflict {
  readonly reason: 'conflict'
  readonly detail: string
  readonly failedFiles: string[]
  readonly firstError: string
}

/** The conflict of `files` with `main`; `unresolved`: why the generated-JSON resolution refused them (null = not tried). */
export function conflictFailure(
  main: string,
  files: readonly string[],
  unresolved: string | null,
): PreEnqueueConflict {
  const detail = `merge conflict with main ${main.slice(0, 12)}: ${files.join(' ')}`
  return {
    reason: 'conflict',
    detail: unresolved === null ? detail : `${detail}\n${unresolved}`,
    failedFiles: [...files],
    firstError: unresolved ?? detail,
  }
}

/**
 * `mergedCommit`, with a generated-JSON-only conflict resolved as merge-batch resolves it: `{ sha }` of the merged
 * (or resolved merge) commit, else the conflict failure, or `inconclusive` when git named no verdict.
 */
export function preEnqueueMergedCommit(
  git: Git,
  ref: {
    readonly repoRoot: string
    readonly branch: string
    readonly main: string
    readonly tip: string
  },
  env: Env,
):
  | { readonly sha: string }
  | { readonly conflict: PreEnqueueConflict }
  | { readonly inconclusive: MergeNoVerdict } {
  const { repoRoot, branch, main, tip } = ref
  const merged = mergedCommit(git, repoRoot, main, tip)
  if ('sha' in merged || 'inconclusive' in merged) return merged
  const files = merged.conflict
  if (!isGeneratedJsonOnlyConflict(files)) return { conflict: conflictFailure(main, files, null) }
  const r = resolveManifestConflictDetached({
    repo: repoRoot,
    head: main,
    branch: { name: branch, sha: tip },
    message: `Merge ${branch} (pre-enqueue)`,
    env: { ...env, ...identityEnv(repoRoot, env) },
  })
  if (r.ok) return { sha: r.sha }
  const unresolved = `generated-JSON resolution failed: ${r.reason}`
  return { conflict: conflictFailure(main, files, unresolved) }
}

/** The tree the pre-enqueue check attests (`normalized`), or why the train normalization left it unnormalized. */
export type AttestedTreeCommit =
  | { readonly kind: 'normalized'; readonly sha: string }
  | { readonly kind: 'unnormalized'; readonly line: string }

/**
 * `merged` (the branch `tip` merged onto `main`) normalized exactly as the merge train normalizes its composed tip
 * (`normalizeGeneratedTip`; a fast-forward `merged === tip` is a `branch` tip, a merge commit a `train` one). A failed
 * normalization is returned typed (its GENERATED_RESET_FAILED line): the caller defers to the merge gate, never
 * attests an unnormalized tree.
 */
export function trainNormalizedCommit(
  ref: {
    readonly repoRoot: string
    readonly branch: string
    readonly main: string
    readonly tip: string
    readonly merged: string
  },
  env: Env,
): AttestedTreeCommit {
  const out = normalizeGeneratedTip({
    repo: ref.repoRoot,
    base: ref.main,
    tip: ref.merged,
    branches: [{ name: ref.branch, sha: ref.tip }],
    env: { ...env, ...identityEnv(ref.repoRoot, env) },
    tipOwner: ref.merged === ref.tip ? 'branch' : 'train',
  })
  return out.kind === 'normalized'
    ? { kind: 'normalized', sha: out.tip }
    : { kind: 'unnormalized', line: out.line }
}
