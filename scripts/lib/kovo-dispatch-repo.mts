/**
 * kovo-dispatch `--repo <dir>`: dispatch into an EXTERNAL git repository (e.g. `--repo ~/foundry`) through the same
 * worktree creation, placement and in-process exit-42 auto-escalation as the guardian checkout.
 *
 * Helper scripts resolve against THIS checkout (import.meta.url), never `process.cwd()`, so
 * `node ~/guardian/scripts/kovo-dispatch --repo ~/foundry ...` runs from any cwd. A repo is external when its
 * git common dir differs from the guardian checkout's (guardian worktrees share it). External dispatches:
 *   - default to hold (never enqueue the guardian merge train) and refuse guardian-only flags fail closed;
 *   - place a job remotely only on a pool node holding a mirror of the repo (pool-remote-worktree
 *     `discoverExternalMirrors`: declared `externalRepos` or a verified `~/<name>`); the remote job runs the node's own
 *     guardian checkout, and its commits pull back into the local `--repo`. With no mirror the job pins local, or fails
 *     closed (EXTERNAL_MIRROR_MISSING) when the registry disables `local`; `--pool local` / KOVO_POOL_OFF=1 pin local;
 *   - run `worker-exec` by absolute path with `--external-repo` (wt-new.sh by absolute path, no guardian tsc seed,
 *     no guardian oxfmt pre-gate) and skip the guardian job-done gates (kernel manifest, R3-05, salvage verify).
 * Omitting `--repo` keeps the guardian behavior unchanged (the repo is resolved from the cwd).
 */

import { realpathSync } from 'node:fs'
import { homedir } from 'node:os'
import { basename, dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { RELAY_REPO_NAMES } from './dispatch-from-node.mts'
import { EXTERNAL_REPO_NAME_RE, type PoolNodeConfig } from './pool-registry.mts'
import {
  discoverExternalMirrors,
  externalMirrorRepoDir,
  sshMirrorProbe,
  type MirrorProbe,
} from './pool-remote-worktree.mts'

export const REPO_FLAG = '--repo'
/** worker-exec flag: the job runs inside an external repo (local only; same coordinator script, no version skew). */
export const EXTERNAL_WORKER_EXEC_FLAG = '--external-repo'
/** The guardian checkout that owns these scripts (`<root>/scripts/lib/kovo-dispatch-repo.mts`). */
export const GUARDIAN_ROOT = dirname(dirname(dirname(fileURLToPath(import.meta.url))))

type GitRunner = (cwd: string, args: string[]) => { code: number; stdout: string }
type UsageErrorCtor = new (message: string) => Error

/** Absolute path of a guardian helper script (`scripts/...`), independent of the cwd. */
export const guardianScript = (rel: string): string => join(GUARDIAN_ROOT, rel)

/**
 * `--repo` value: a bare known host repo name (RELAY_REPO_NAMES, e.g. `foundry`) maps to its canonical checkout
 * `<home>/<name>` regardless of `cwd` (the same names the node relay accepts); a leading `~` / `~/` expands to the
 * home dir; anything else resolves against `cwd`.
 */
export function expandRepoDir(raw: string, cwd: string, home: string = homedir()): string {
  if (raw === '~') return home
  if ((RELAY_REPO_NAMES as readonly string[]).includes(raw)) return join(home, raw)
  return resolve(cwd, raw.startsWith('~/') ? join(home, raw.slice(2)) : raw)
}

function commonDir(dir: string, git: GitRunner): string | null {
  const r = git(dir, ['rev-parse', '--path-format=absolute', '--git-common-dir'])
  if (r.code !== 0 || !r.stdout) return null
  try {
    return realpathSync(r.stdout)
  } catch {
    return null // an unreadable common dir never matches the guardian checkout (fail closed: external)
  }
}

/** True unless `repoRoot` shares the guardian checkout's git common dir (fail closed when either is unreadable). */
export function isExternalRepo(repoRoot: string, git: GitRunner): boolean {
  const ours = commonDir(GUARDIAN_ROOT, git)
  return ours === null || commonDir(repoRoot, git) !== ours
}

type DagNode = {
  autoMerge?: boolean
  job?: { stream: string; kernelReview?: boolean; allowKernel?: boolean }
}
type RepoOpts = {
  repo: string
  hold: boolean
  autoMerge: boolean
  kernelReview: boolean
  allowKernel: boolean
  promoteMain: boolean
  preflightReview?: boolean
  mergePriority?: string
  drum?: string
  autoRepair?: number
  dag: DagNode[] | null
}

/** Guardian-only CLI flags an external dispatch refuses (merge train, R3-05 lane, kernel manifest, promotion). */
function guardianOnlyFlags(opts: RepoOpts, argv: readonly string[]): string[] {
  const flags: string[] = []
  if (argv.some(a => a.split('=')[0] === '--auto-merge')) flags.push('--auto-merge')
  if (opts.kernelReview) flags.push('--kernel-review')
  if (opts.allowKernel) flags.push('--allow-kernel')
  if (opts.promoteMain) flags.push('--promote-main')
  if (opts.preflightReview) flags.push('--preflight-review')
  if (opts.mergePriority !== undefined) flags.push('--merge-priority')
  if (opts.drum !== undefined) flags.push('--drum')
  if (opts.autoRepair !== undefined) flags.push('--auto-repair')
  for (const n of opts.dag ?? []) {
    const where = `job ${n.job?.stream ?? '?'}`
    if (n.autoMerge === true) flags.push(`${where} "autoMerge": true`)
    if (n.job?.kernelReview === true) flags.push(`${where} "kernelReview": true`)
    if (n.job?.allowKernel === true) flags.push(`${where} "allowKernel": true`)
  }
  return flags
}

export type DispatchRepo = { root: string; external: boolean }

/**
 * Resolve `opts.repo` to its git toplevel. An external repo is forced to hold (no guardian merge train); any
 * guardian-only flag is a usage error instead of a silent no-op.
 */
export function resolveDispatchRepo(
  opts: RepoOpts,
  argv: readonly string[],
  { git, UsageError }: { git: GitRunner; UsageError: UsageErrorCtor },
): DispatchRepo {
  const top = git(opts.repo, ['rev-parse', '--show-toplevel'])
  if (top.code !== 0 || !top.stdout)
    throw new UsageError(`${REPO_FLAG} ${opts.repo}: not inside a git repository`)
  const root = top.stdout
  if (!isExternalRepo(root, git)) return { root, external: false }
  const refused = guardianOnlyFlags(opts, argv)
  if (refused.length) {
    throw new UsageError(
      `${REPO_FLAG} ${root} is an external repo (not ${GUARDIAN_ROOT}): guardian-only ${refused.join(', ')} ` +
        'cannot apply (external dispatches always hold; land agents/<stream> with the repo-owned flow)',
    )
  }
  opts.hold = true
  opts.autoMerge = false
  return { root, external: true }
}

export const externalRepoLine = (repo: DispatchRepo): string =>
  `[kovo-dispatch] REPO root=${repo.root} external=${repo.external ? 1 : 0}` +
  (repo.external ? ` hold=1 guardian=${GUARDIAN_ROOT}` : '')

/** Why an external-repo job stays on the local node. */
export const externalPinReason = (repoRoot: string, why: string): string =>
  `external repo ${repoRoot} runs local only (${why})`

/** Typed refusal: no pool node mirrors the external repo and the registry disables `local`. */
export const EXTERNAL_MIRROR_MISSING = 'EXTERNAL_MIRROR_MISSING'

/** Where an external-repo job may run. */
export type ExternalPlacement =
  | { readonly kind: 'local'; readonly reason: string }
  | {
      readonly kind: 'mirrored'
      readonly repo: string
      readonly remoteRepoDir: string
      readonly nodes: readonly string[]
      readonly localEnabled: boolean
    }
  | { readonly kind: 'refused'; readonly reason: string }

type ExternalCtxBase = {
  mainRepo: string
  worktreesDir: string
  repoRoot: string
  poolConfig: () => PoolNodeConfig[]
}
export type ExternalRepoCtx<C extends ExternalCtxBase> = C & {
  external: true
  mirrorNodes: () => readonly string[]
}

/**
 * External repo context: worktrees in a per-repo namespace so `agents/<stream>` never collides with guardian's;
 * `mirrorNodes` discovers (once, on first remote-eligible placement) the pool nodes holding a mirror of the repo.
 */
export function externalRepoContext<C extends ExternalCtxBase>(
  ctx: C,
  {
    env,
    probe = sshMirrorProbe(env),
  }: { env: Readonly<Record<string, string | undefined>>; probe?: MirrorProbe },
): ExternalRepoCtx<C> {
  let mirrors: readonly string[] | null = null
  return {
    ...ctx,
    external: true,
    worktreesDir: join(ctx.worktreesDir, `ext-${basename(ctx.mainRepo)}`),
    mirrorNodes: () =>
      (mirrors ??= discoverExternalMirrors(ctx.poolConfig(), basename(ctx.mainRepo), probe)),
  }
}

/**
 * Placement of one external-repo job. `--pool local` / KOVO_POOL_OFF=1 and local-CLI models (codex / agy place
 * through their own registries) pin local; otherwise any mirrored node is a candidate; with none the job pins local,
 * or is refused when `local` is not in the registry.
 */
export function externalJobPlacement(
  ctx: ExternalRepoCtx<ExternalCtxBase>,
  { pool, localCli }: { pool: string; localCli: boolean },
): ExternalPlacement {
  const local = (why: string) =>
    ({ kind: 'local', reason: externalPinReason(ctx.repoRoot, why) }) as const
  if (pool === 'local') return local('--pool local / KOVO_POOL_OFF=1')
  if (localCli) return local('codex / agy jobs place through their own node registries')
  const repo = basename(ctx.mainRepo)
  if (!EXTERNAL_REPO_NAME_RE.test(repo))
    return local(`checkout name ${JSON.stringify(repo)} is not a pool mirror name`)
  const nodes = ctx.mirrorNodes()
  const localEnabled = ctx.poolConfig().some(n => n.local)
  if (nodes.length)
    return {
      kind: 'mirrored',
      repo,
      remoteRepoDir: externalMirrorRepoDir(repo),
      nodes,
      localEnabled,
    }
  const none = `no remote pool node has a ${repo} mirror (declare externalRepos.${repo} or clone ~/${repo})`
  if (localEnabled) return local(none)
  return {
    kind: 'refused',
    reason: `${EXTERNAL_MIRROR_MISSING}: external repo ${ctx.repoRoot}: ${none}, and local is disabled in the pool registry`,
  }
}

/** run-batch node set of an external plan: `local` (when enabled) plus the mirror nodes its jobs were placed on. */
export function externalBatchPoolNodes<N extends { name: string; local?: boolean }>(
  plan: {
    external?: boolean
    jobs: { placement: { externalMirror?: { nodes: readonly string[] } } }[]
  },
  poolNodes: N[] | undefined,
  registry: () => N[],
): N[] | undefined {
  const names = new Set(plan.jobs.flatMap(j => j.placement.externalMirror?.nodes ?? []))
  if (!plan.external || names.size === 0) return poolNodes
  return (poolNodes ?? registry()).filter(n => n.local === true || names.has(n.name))
}

/** `bash <argv...> --reuse <branch> <dir> <sha>`: guardian keeps its repo-relative script + tsc seed. */
export const wtNewArgs = (external: boolean): string[] =>
  external ? [guardianScript('scripts/wt-new.sh'), '--no-tsc-seed'] : ['scripts/wt-new.sh']

/** job-done ctx for external jobs: the guardian pre-merge seam (kernel manifest guard, R3-05, preflight) is off. */
export const EXTERNAL_JOB_GATES = Object.freeze({
  kernelReview: false,
  kernelLane: false,
  preflightReview: false,
  allowKernel: false,
})

/** job-done salvage of an exit-42 branch verifies with guardian tsc + sim-gate: never on an external repo. */
export function externalSalvageSkip(
  job: { stream: string },
  { say }: { say: (line: string) => void },
) {
  say(`[kovo-dispatch] SALVAGE_SKIPPED job=${job.stream} reason=external-repo`)
  return { salvaged: false, why: 'external-repo' }
}
