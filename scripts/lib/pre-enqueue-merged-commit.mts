/**
 * The pre-enqueue check's merged commit of a branch onto main. A conflict whose every path is a generated-JSON
 * registry row resolves through the SAME call merge-batch.mjs `buildTip` makes (`resolveManifestConflictDetached`,
 * merge-train-manifest-conflict.mts, in a temporary detached worktree; never the caller's checkout), so pre-enqueue
 * never refuses a branch the train would land. Any other conflict, and a failed or no-verdict resolution, stays a
 * `conflict` failure (the resolver's reason in `firstError`).
 *
 * `trainNormalizedCommit` is the tree the check attests: the merged commit with every train-owned generated JSON the
 * branch triggers reset to main and rebuilt by the SAME `normalizeGeneratedTip` merge-batch `buildTip` runs last
 * (timing seed, kernel manifest, ratchet baselines), so a one-branch batch on an unmoved main gates exactly the
 * attested tree (`GATE_TREE_CACHE_HIT`) instead of a seed-only delta.
 */
import { identityEnv } from './merge-batch-landing.mts'
import { normalizeGeneratedTip } from './merge-train-generated-reset.mts'
import {
  isGeneratedJsonOnlyConflict,
  resolveManifestConflictDetached,
} from './merge-train-manifest-conflict.mts'

type GitOut = { code: number; stdout: string; stderr?: string }
type Git = (cwd: string, args: string[], timeout?: number) => GitOut
type Env = Record<string, string | undefined>

/** Detached merge commit of `tip` onto `main` (the tip itself when it already contains main). */
export function mergedCommit(
  git: Git,
  repoRoot: string,
  main: string,
  tip: string,
): { sha: string } | { conflict: string[] } {
  if (git(repoRoot, ['merge-base', '--is-ancestor', main, tip]).code === 0) return { sha: tip }
  const merge = git(repoRoot, [
    'merge-tree',
    '--write-tree',
    '--name-only',
    '--no-messages',
    main,
    tip,
  ])
  const [tree, ...conflicts] = merge.stdout.split('\n').filter(Boolean)
  if (merge.code === 1) return { conflict: [...new Set(conflicts)] }
  if (merge.code !== 0 || !tree) throw new Error(`git merge-tree ${main} ${tip} failed`)
  const ident = ['-c', 'user.name=kovo-pre-enqueue', '-c', 'user.email=pre-enqueue@localhost']
  const commit = git(repoRoot, [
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
  if (commit.code !== 0 || !commit.stdout) throw new Error(`git commit-tree ${tree} failed`)
  return { sha: commit.stdout }
}

/** A merge conflict the check settles as `reason: 'conflict'`. */
export interface PreEnqueueConflict {
  readonly reason: 'conflict'
  readonly detail: string
  readonly failedFiles: string[]
  readonly firstError: string
}

/**
 * `mergedCommit`, with a generated-JSON-only conflict resolved as merge-batch resolves it: `{ sha }` of the merged
 * (or resolved merge) commit, else the conflict failure.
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
): { readonly sha: string } | { readonly conflict: PreEnqueueConflict } {
  const { repoRoot, branch, main, tip } = ref
  const merged = mergedCommit(git, repoRoot, main, tip)
  if ('sha' in merged) return merged
  const files = merged.conflict
  const detail = `merge conflict with main ${main.slice(0, 12)}: ${files.join(' ')}`
  const fail = (firstError: string): { conflict: PreEnqueueConflict } => ({
    conflict: {
      reason: 'conflict',
      detail: firstError === detail ? detail : `${detail}\n${firstError}`,
      failedFiles: files,
      firstError,
    },
  })
  if (!isGeneratedJsonOnlyConflict(files)) return fail(detail)
  const r = resolveManifestConflictDetached({
    repo: repoRoot,
    head: main,
    branch: { name: branch, sha: tip },
    message: `Merge ${branch} (pre-enqueue)`,
    env: { ...env, ...identityEnv(repoRoot, env) },
  })
  return r.ok ? { sha: r.sha } : fail(`generated-JSON resolution failed: ${r.reason}`)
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
    branches: [{ name: ref.branch }],
    env: { ...env, ...identityEnv(ref.repoRoot, env) },
    tipOwner: ref.merged === ref.tip ? 'branch' : 'train',
  })
  return out.kind === 'normalized'
    ? { kind: 'normalized', sha: out.tip }
    : { kind: 'unnormalized', line: out.line }
}
