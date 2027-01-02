/**
 * kovo-dispatch repository context: the git facts a plan reads (`resolveRepoContext`, `targetContext`), worktree
 * dirtiness, and the detach / re-attach of a resumed agents/<stream> worktree around a remote run.
 */

import { existsSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { openAgyNodeStore } from './agy-node-registry.mts'
import { defaultGit } from './kovo-dispatch-kernel-overlap.mts'
import { MERGE_LOCK_NAME } from './kovo-dispatch-merge-lock.mjs'
import { KovoDispatchUsageError } from './kovo-dispatch-results.mjs'
import { detachForRemoteResume, gitFailure } from './kovo-dispatch-resume-placement.mts'
import { SELF_REL, SHA_RE } from './kovo-dispatch-usage.mts'
import { mainLandingSha } from './landing-base.mts'
import { loadPoolConfig } from './pool-registry.mts'
import type { Env, Git, RepoContext, Say } from './kovo-dispatch-types.mts'

/** Map `refs/heads/<branch>` -> worktree dir from `git worktree list --porcelain`. */
export function parseWorktreeList(text: string | null | undefined): Map<string, string> {
  const map = new Map<string, string>()
  let cur: string | null = null
  for (const line of String(text ?? '').split('\n')) {
    if (line.startsWith('worktree ')) cur = line.slice('worktree '.length)
    else if (line.startsWith('branch ') && cur)
      map.set(line.slice('branch '.length).replace(/^refs\/heads\//, ''), cur)
  }
  return map
}

export function resolveRepoContext(
  cwd = process.cwd(),
  { git = defaultGit, env = process.env }: { git?: Git; env?: Env } = {},
): RepoContext {
  const top = git(cwd, ['rev-parse', '--show-toplevel'])
  if (top.code !== 0 || !top.stdout)
    throw new KovoDispatchUsageError(`not inside a git repository: ${cwd}`)
  const repoRoot = top.stdout
  const common = git(repoRoot, ['rev-parse', '--path-format=absolute', '--git-common-dir'])
  if (common.code !== 0 || !common.stdout)
    throw new KovoDispatchUsageError(`cannot resolve git common dir in ${repoRoot}`)
  const commonDir = common.stdout
  const head = git(repoRoot, ['rev-parse', '--verify', 'HEAD^{commit}'])
  if (head.code !== 0 || !SHA_RE.test(head.stdout))
    throw new KovoDispatchUsageError(`cannot resolve HEAD in ${repoRoot}`)
  const mainRepo = dirname(commonDir)
  const worktreesDir = env.KOVO_WORKTREES_DIR?.trim()
    ? resolve(env.KOVO_WORKTREES_DIR.trim())
    : join(dirname(mainRepo), 'worktrees')
  const wtList = git(repoRoot, ['worktree', 'list', '--porcelain'])
  const branchExists = (branch: string) =>
    git(repoRoot, ['show-ref', '--verify', '--quiet', `refs/heads/${branch}`]).code === 0
  const selfInHead = git(repoRoot, ['cat-file', '-e', `${head.stdout}:${SELF_REL}`]).code === 0
  const branchTip = (branch: string) => {
    const r = git(repoRoot, ['rev-parse', '--verify', '--quiet', `refs/heads/${branch}^{commit}`])
    return r.code === 0 && SHA_RE.test(r.stdout) ? r.stdout : null
  }
  return {
    repoRoot,
    commonDir,
    mainRepo,
    worktreesDir,
    headSha: head.stdout,
    landingSha: mainLandingSha(git, repoRoot), // what an implement branch lands on (landing-base.mts); headSha = where it starts
    worktreeByBranch: parseWorktreeList(wtList.stdout),
    branchExists,
    branchTip,
    worktreeDirty: wt => worktreeIsDirty(wt, git),
    selfInHead,
    mergeLockDir: join(commonDir, MERGE_LOCK_NAME),
    agyNodes: openAgyNodeStore({ env }), // agy placement: node registry + session pins (read at plan time)
    poolConfig: () => loadPoolConfig({ env }), // codex placement: per-node codexAttested (read at plan time)
    env, // codex placement: post-job-remote-offload isLocalNodeDisabled reads the same registry
  }
}

/** Fail-closed dirtiness probe: uncommitted (staged, unstaged, or untracked) edits, or an unreadable status. */
export function worktreeIsDirty(wt: string, git: Git = defaultGit): boolean {
  const paths = worktreeDirtyPaths(wt, git)
  return paths === null || paths.length > 0
}

/** Porcelain paths of uncommitted edits ([] when clean); null when `git status` is unreadable. */
export function worktreeDirtyPaths(wt: string, git: Git): string[] | null {
  const st = git(wt, ['status', '--porcelain'])
  return st.code !== 0
    ? null
    : (st.stdout ?? '')
        .split('\n')
        .filter(l => l.trim())
        .map(l => l.slice(3))
}

/**
 * Re-attach a resume worktree that was detached for a remote run so it lands on agents/<stream>'s
 * (pulled-back) tip. Never clobbers: a dirty or foreign-branch worktree is refused with a reason.
 */
/** The re-attach verdict: what was done, or why the worktree was left untouched. */
export type ReattachResult =
  | { readonly ok: true; readonly action: 'absent' | 'attached' | 'reattached' }
  | { readonly ok: false; readonly reason: string }
export function reattachResumeWorktree({
  worktree,
  branch,
  git = defaultGit,
  exists = existsSync,
}: {
  worktree: string | null | undefined
  branch: string
  git?: Git
  exists?: (path: string) => boolean
}): ReattachResult {
  if (!worktree || !exists(worktree)) return { ok: true, action: 'absent' }
  const sym = git(worktree, ['symbolic-ref', '-q', 'HEAD'])
  if (sym.code === 0) {
    if (sym.stdout === `refs/heads/${branch}`) return { ok: true, action: 'attached' }
    return { ok: false, reason: `worktree is on ${sym.stdout || 'another branch'}` }
  }
  if (worktreeIsDirty(worktree, git))
    return { ok: false, reason: 'uncommitted edits in the detached worktree' }
  const co = git(worktree, ['checkout', '-q', branch])
  return co.code === 0
    ? { ok: true, action: 'reattached' }
    : { ok: false, reason: gitFailure(`git checkout ${branch}`, co) }
}

/**
 * Detach a CLEAN resume worktree so the remote pull-back can update agents/<stream> (git refuses a checked-out ref):
 * checkout, stale-index.lock retry, else REMOTE_PULL (lib/kovo-dispatch-resume-placement.mts).
 */
export function detachResumeWorktree({
  worktree,
  branchTipSha = null,
  git = defaultGit,
  say = () => {},
}: {
  worktree: string
  branchTipSha?: string | null
  git?: Git
  say?: Say
}) {
  return detachForRemoteResume({
    worktree,
    branchTipSha,
    git,
    say,
    isDirty: wt => worktreeIsDirty(wt, git),
  })
}

/**
 * Re-base a repo context on integration branch `ref`: jobs branch from its current tip (from main when the
 * branch does not exist yet, e.g. in --dry-run before ensureTargetBranch). `selfInHead` is re-probed at that sha.
 */
export function targetContext(ctx: RepoContext, ref: string, git: Git = defaultGit): RepoContext {
  const tip = ctx.branchTip(ref)
  const base = tip ?? ctx.branchTip('main')
  if (!base)
    throw new KovoDispatchUsageError(
      `--target-branch ${ref}: neither ${ref} nor main resolves to a commit`,
    )
  const selfInHead = git(ctx.repoRoot, ['cat-file', '-e', `${base}:${SELF_REL}`]).code === 0
  return { ...ctx, headSha: base, landingSha: base, selfInHead, targetFrom: tip ? ref : 'main' }
}
