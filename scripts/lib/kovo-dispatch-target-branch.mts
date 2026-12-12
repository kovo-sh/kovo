/**
 * kovo-dispatch `--target-branch` auto-sync + `--audit-branch` read-only mirror (git-injected, hermetic-testable).
 *
 *   1. `syncTargetBranch`: before a job launches onto an integration branch (and before `--promote-main`
 *      gates it), merge the upstream refs (`origin/main`, `main`) the branch does not yet contain. A pure
 *      fast-forward moves the ref by compare-and-swap; anything else is a `--no-edit` ort merge inside a
 *      clean temporary detached worktree (removed in `finally`), then a CAS `update-ref`. A branch checked
 *      out in a clean worktree merges in place; a dirty one, or a genuine conflict, fails with a clear line.
 *   1b. `--no-target-sync` (held experiments: keep the base, never with `--promote-main`) and
 *      `--auto-resolve-target-sync`: a sync conflict runs ONE nested implement job onto the branch
 *      (`resolveTargetSyncConflict`; its landing passes the target preflight gate incl. typecheck), then
 *      TARGET_SYNC re-runs and must come back clean, else the dispatch aborts TARGET_SYNC_FAILED.
 *   2. `openAuditMirror`: a detached read-only worktree of `<ref>` with `<ref>.diff` (three-dot diff vs the
 *      newest upstream) written inside it; `close()` removes the worktree + scratch dir.
 *
 * Both upstreams are candidates because a fleet checkout's `origin` can lag its local `main` (the ref every
 * integration branch is cut from and every promotion lands on); an upstream already contained in another
 * candidate (or in the branch) is skipped, so the merge set is always the minimal one.
 */

import { spawn as nodeSpawn } from 'node:child_process'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'

type GitResult = { code: number; stdout: string; stderr?: string }
export type Git = (cwd: string, args: string[]) => GitResult
type Upstream = { ref: string; sha: string }

/** Upstreams an integration branch is kept current with (freshest wins; diverged ones both merge). */
export const TARGET_SYNC_UPSTREAMS: readonly string[] = Object.freeze(['origin/main', 'main'])
export const AUDIT_BRANCH_FLAG = '--audit-branch'
/** Read-only modes an `--audit-branch` mirror serves. */
export const AUDIT_BRANCH_MODES: readonly string[] = Object.freeze(['research', 'review'])
const SHA_RE = /^[0-9a-f]{40}$/
const REF_RE = /^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$/

const revParse = (git: Git, cwd: string, ref: string): string | null => {
  const r = git(cwd, ['rev-parse', '--verify', '--quiet', `${ref}^{commit}`])
  return r.code === 0 && SHA_RE.test(r.stdout) ? r.stdout : null
}
const isAncestor = (git: Git, cwd: string, a: string, b: string) =>
  a === b || git(cwd, ['merge-base', '--is-ancestor', a, b]).code === 0
const identArgs = (git: Git, cwd: string) =>
  git(cwd, ['config', 'user.email']).stdout
    ? []
    : ['-c', 'user.name=kovo-dispatch', '-c', 'user.email=kovo-dispatch@localhost']

/** Error message for an unusable `--audit-branch` value, or null. */
export function auditBranchProblem(ref: unknown): string | null {
  const bad = `invalid branch name ${JSON.stringify(ref)}`
  if (typeof ref !== 'string' || !REF_RE.test(ref)) return bad
  if (/\/\/|\/$|\.\.|\.lock$|@\{/.test(ref) || ref.split('/').some(s => s.startsWith('.')))
    return bad
  return null
}

/** Resolvable upstreams with every candidate already contained in another candidate dropped. */
export function freshestUpstreams(git: Git, repoRoot: string): Upstream[] {
  const all: Upstream[] = []
  for (const ref of TARGET_SYNC_UPSTREAMS) {
    const sha = revParse(git, repoRoot, ref)
    if (sha && !all.some(u => u.sha === sha)) all.push({ ref, sha })
  }
  return all.filter(u => !all.some(o => o !== u && isAncestor(git, repoRoot, u.sha, o.sha)))
}

/** Upstreams `tip` does not contain yet (the merge set of a sync). */
export function pendingUpstreams(git: Git, repoRoot: string, tip: string): Upstream[] {
  return freshestUpstreams(git, repoRoot).filter(u => !isAncestor(git, repoRoot, u.sha, tip))
}

export type TargetSync =
  | { ok: true; status: 'up-to-date' | 'fast-forward' | 'merged'; sha: string; line: string }
  | { ok: false; status: 'conflict'; line: string; upstream: Upstream; files: string[] }
  | { ok: false; status: 'failed'; line: string }

type SyncInput = {
  repoRoot: string
  ref: string
  git: Git
  /** Parent dir for the temporary worktree (never the /tmp tmpfs: the caller passes the kovo tmp dir). */
  scratchRoot: string
  /** Worktree that has `<ref>` checked out (merge in place there), else null. */
  targetWorktree?: string | null
  isDirty?: (dir: string) => boolean
}

/** Merge `ups` into `dir`'s HEAD one by one; aborts a conflicting merge and reports its files. */
function mergeInto(git: Git, dir: string, ref: string, ups: Upstream[]): TargetSync | null {
  for (const u of ups) {
    const msg = `Merge ${u.ref} into ${ref} (kovo-dispatch target sync)`
    const r = git(dir, [...identArgs(git, dir), 'merge', '--no-edit', '-m', msg, u.sha])
    if (r.code === 0) continue
    const files = git(dir, ['diff', '--name-only', '--diff-filter=U'])
      .stdout.split('\n')
      .filter(Boolean)
    git(dir, ['merge', '--abort'])
    if (files.length)
      return {
        ok: false,
        status: 'conflict',
        line: `${ref}: conflicts with ${u.ref} in ${files.join(', ')}`,
        upstream: u,
        files,
      }
    const why = `git merge ${u.ref} failed: ${(r.stderr ?? r.stdout).split('\n')[0]}`
    return { ok: false, status: 'failed', line: `${ref}: ${why}` }
  }
  return null
}

/** Merge the pending upstreams into `refs/heads/<ref>` (see the module doc). Never throws on git failures. */
export function syncTargetBranch(input: SyncInput): TargetSync {
  const { repoRoot, ref, git, scratchRoot, targetWorktree = null, isDirty = () => false } = input
  const fail = (line: string): TargetSync => ({
    ok: false,
    status: 'failed',
    line: `${ref}: ${line}`,
  })
  const tip = revParse(git, repoRoot, `refs/heads/${ref}`)
  if (!tip) return fail('branch missing')
  const ups = pendingUpstreams(git, repoRoot, tip)
  const names = ups.map(u => u.ref).join('+')
  if (!ups.length)
    return { ok: true, status: 'up-to-date', sha: tip, line: `${ref} contains upstream` }
  if (targetWorktree) {
    if (isDirty(targetWorktree))
      return fail(`checked out at ${targetWorktree} with uncommitted changes`)
    const bad = mergeInto(git, targetWorktree, ref, ups)
    const sha = revParse(git, repoRoot, `refs/heads/${ref}`)
    if (bad || !sha) return bad ?? fail('tip unreadable after the merge')
    return { ok: true, status: 'merged', sha, line: `${ref} merged ${names} in ${targetWorktree}` }
  }
  const cas = (next: string, status: 'fast-forward' | 'merged'): TargetSync => {
    const msg = `kovo-dispatch target sync: ${names}`
    if (git(repoRoot, ['update-ref', '-m', msg, `refs/heads/${ref}`, next, tip]).code !== 0)
      return fail('moved during the sync (compare-and-swap refused)')
    return { ok: true, status, sha: next, line: `${ref} ${status} ${names} at ${next.slice(0, 8)}` }
  }
  if (ups.length === 1 && isAncestor(git, repoRoot, tip, ups[0].sha))
    return cas(ups[0].sha, 'fast-forward')
  const dir = mkdtempSync(join(scratchRoot, 'kovo-target-sync-'))
  const wt = join(dir, 'wt')
  try {
    const add = git(repoRoot, ['worktree', 'add', '--detach', '--quiet', wt, tip])
    if (add.code !== 0) return fail(`temporary worktree failed: ${add.stderr ?? add.stdout}`)
    const bad = mergeInto(git, wt, ref, ups)
    if (bad) return bad
    const next = revParse(git, wt, 'HEAD')
    return next ? cas(next, 'merged') : fail('merge head unreadable')
  } finally {
    git(repoRoot, ['worktree', 'remove', '--force', wt])
    rmSync(dir, { recursive: true, force: true })
    git(repoRoot, ['worktree', 'prune'])
  }
}

/** `<ref>.diff` file name (path separators flattened so it sits at the mirror root). */
export function auditDiffName(ref: string): string {
  return `${ref.replace(/[^A-Za-z0-9._-]/g, '_')}.diff`
}

/** Brief section telling a research/review worker where it runs and where the diff is. */
export function auditBriefSection(ref: string): string {
  return [
    '## Audit Mirror',
    `You run inside a detached read-only checkout of \`${ref}\` (removed when you exit).`,
    `\`./${auditDiffName(ref)}\` holds its three-dot diff vs the newest of ` +
      `${TARGET_SYNC_UPSTREAMS.join(' / ')}; never edit or commit here.`,
  ].join('\n')
}

export type AuditMirror =
  | { ok: true; dir: string; diffPath: string; base: string; close: () => void }
  | { ok: false; reason: string }

/** Detached worktree of `<ref>` + its `<ref>.diff`; the caller runs the worker inside and calls close(). */
export function openAuditMirror(input: {
  repoRoot: string
  ref: string
  git: Git
  scratchRoot: string
}): AuditMirror {
  const { repoRoot, ref, git, scratchRoot } = input
  const sha = revParse(git, repoRoot, ref)
  if (!sha) return { ok: false, reason: `${ref} does not resolve to a commit` }
  const base = freshestUpstreams(git, repoRoot)[0]
  if (!base) return { ok: false, reason: `none of ${TARGET_SYNC_UPSTREAMS.join(', ')} resolves` }
  const root = mkdtempSync(join(scratchRoot, 'kovo-audit-mirror-'))
  const dir = join(root, 'mirror')
  const close = () => {
    git(repoRoot, ['worktree', 'remove', '--force', dir])
    rmSync(root, { recursive: true, force: true })
    git(repoRoot, ['worktree', 'prune'])
  }
  const add = git(repoRoot, ['worktree', 'add', '--detach', '--quiet', dir, sha])
  if (add.code !== 0) {
    close()
    return { ok: false, reason: `worktree add failed: ${add.stderr ?? add.stdout}` }
  }
  const diffPath = join(dir, auditDiffName(ref))
  const diff = git(dir, [
    'diff',
    '--no-color',
    '--no-ext-diff',
    `--output=${diffPath}`,
    `${base.sha}...${sha}`,
  ])
  if (diff.code !== 0) {
    close()
    return {
      ok: false,
      reason: `git diff ${base.ref}...${ref} failed: ${diff.stderr ?? diff.stdout}`,
    }
  }
  return { ok: true, dir, diffPath, base: base.ref, close }
}

/** Held experiment: launch on the branch as-is (never with `--promote-main`, which needs a clean sync). */
export const NO_TARGET_SYNC_FLAG = '--no-target-sync'
/** A TARGET_SYNC conflict runs one bounded resolver job instead of rejecting the dispatch. */
export const AUTO_RESOLVE_TARGET_SYNC_FLAG = '--auto-resolve-target-sync'
/** CLI boolean flag -> dispatch option key. */
export const TARGET_SYNC_BOOL_FLAGS: Readonly<Record<string, string>> = Object.freeze({
  [NO_TARGET_SYNC_FLAG]: 'noTargetSync',
  [AUTO_RESOLVE_TARGET_SYNC_FLAG]: 'autoResolveTargetSync',
})

/** External repos always hold, so a resolver job could never land on the target branch there. */
export const EXTERNAL_RESOLVE_REFUSAL = `${AUTO_RESOLVE_TARGET_SYNC_FLAG} cannot apply to an external --repo (external dispatches always hold)`

type SyncFlagOpts = {
  targetBranch: string | null
  promoteMain: boolean
  noTargetSync?: boolean
  autoResolveTargetSync?: boolean
}

/** Usage error for an inconsistent target-sync flag set, or null. */
export function targetSyncFlagProblem(o: SyncFlagOpts): string | null {
  const set = [
    o.noTargetSync && NO_TARGET_SYNC_FLAG,
    o.autoResolveTargetSync && AUTO_RESOLVE_TARGET_SYNC_FLAG,
  ]
  const flags = set.filter((f): f is string => typeof f === 'string')
  if (flags.length && !o.targetBranch) return `${flags.join(' / ')} requires --target-branch <ref>`
  if (o.noTargetSync && o.promoteMain)
    return `${NO_TARGET_SYNC_FLAG} cannot be combined with --promote-main (promotion requires a clean origin/main sync)`
  if (flags.length === 2)
    return `${NO_TARGET_SYNC_FLAG} cannot be combined with ${AUTO_RESOLVE_TARGET_SYNC_FLAG}`
  return null
}

export type TargetSyncConflict = Extract<TargetSync, { status: 'conflict' }>
export type ResolverRequest = {
  ref: string
  stream: string
  upstream: Upstream
  files: string[]
  kernelFiles: string[]
  /** Full child argv (`<kovo-dispatch.mjs> ...flags`), run with `process.execPath`. */
  argv: string[]
}
export type ResolverRun = (req: ResolverRequest) => Promise<{ exit: number }>

/** Fresh `agents/<stream>` per attempt (a stale resolver branch is never resumed): `tsync-<ref slug>-<UTC stamp>`. */
export function resolverStream(ref: string, now: Date): string {
  const slug = ref
    .replace(/[^A-Za-z0-9._-]+/g, '-')
    .replace(/\.{2,}/g, '.')
    .slice(0, 40)
  return `tsync-${slug}-${now.toISOString().replace(/\D/g, '').slice(0, 14)}`
}

const kernelReview = (await import(
  new URL('./kovo-dispatch-kernel-review.mjs', import.meta.url).href
)) as {
  branchChangedFiles(repo: string, branch: string, o: { base: string }): string[] | null
  kernelLaneFilesTouched(changed: string[], kernel: Set<string>): string[]
  loadKernelManifest(repo: string): Set<string>
}

/**
 * Kernel-lane paths in `<upstream>...<ref>` plus the conflicted files. An unreadable manifest or diff yields
 * `[]` (reported via `say`): no `--allow-kernel`, so the resolver's kernel-manifest guard stays a hard stop.
 */
export function targetKernelFiles(
  repoRoot: string,
  ref: string,
  c: TargetSyncConflict,
  say: (line: string) => void,
): string[] {
  const unknown = (why: string) => {
    say(
      `[kovo-dispatch] TARGET_SYNC_KERNEL_SCOPE_UNKNOWN target=${ref} (${why}; --allow-kernel withheld)`,
    )
    return []
  }
  try {
    const changed = kernelReview.branchChangedFiles(repoRoot, ref, { base: c.upstream.sha })
    if (!changed) return unknown(`git diff ${c.upstream.ref}...${ref} failed`)
    const kernel = kernelReview.loadKernelManifest(repoRoot)
    return kernelReview.kernelLaneFilesTouched([...changed, ...c.files], kernel)
  } catch (err) {
    return unknown(`kernel manifest: ${(err as Error)?.message ?? err}`)
  }
}

/** The resolver's brief: the exact upstream sha + conflicted files, one attempt, no unrelated edits. */
export function resolverBrief(req: Omit<ResolverRequest, 'argv' | 'stream'>): string {
  const { ref, upstream: u, files, kernelFiles } = req
  return [
    `# Target-sync merge resolution: \`${ref}\``,
    '',
    `TARGET_SYNC could not merge \`${u.ref}\` (\`${u.sha}\`) into the integration branch \`${ref}\`.`,
    `This worktree starts at the tip of \`${ref}\`.`,
    '',
    `1. Run \`git merge --no-edit ${u.sha}\`.`,
    '2. Resolve exactly these conflicted files, keeping the intent of BOTH sides:',
    ...files.map(f => `   - \`${f}\``),
    '3. Touch other files only to fix a typecheck error the merge itself introduced.',
    '4. Run `npx tsc --noEmit --incremental --tsBuildInfoFile .kovo/tsc.tsbuildinfo`, then `git commit --no-edit`.',
    '',
    kernelFiles.length
      ? `Kernel-lane files in this branch's diff (edit only to resolve the merge): ${kernelFiles.join(', ')}`
      : 'No kernel-lane files are in this diff; do not edit any.',
    'One attempt only: never push, rebase or merge any other ref. If the merge cannot be resolved',
    'safely, run `git merge --abort` and stop without committing.',
    '',
  ].join('\n')
}

/** Child argv: one opus implement job onto `<ref>` (no nested sync, no repair/escalation retries). */
export function resolverArgv(o: {
  script: string
  repo?: string
  ref: string
  stream: string
  briefPath: string
  allowKernel: boolean
}): string[] {
  return [
    o.script,
    ...(o.repo ? ['--repo', o.repo] : []),
    ...[
      '--stream',
      o.stream,
      '--prompt-file',
      o.briefPath,
      '--mode',
      'implement',
      '--model',
      'opus',
      // Explicit landing decision (the default): the resolved merge fast-merges onto `<ref>`, never main.
      '--auto-merge',
    ],
    ...['--target-branch', o.ref, NO_TARGET_SYNC_FLAG, '--auto-repair', '0', '--no-auto-escalate'],
    // Local: the upstream sha the worker merges is only guaranteed in this checkout's object store.
    ...['--pool', 'local'],
    ...(o.allowKernel ? ['--allow-kernel'] : []),
  ]
}

/** Production resolver: the real kovo-dispatch child, output relayed to `write`. */
export function spawnResolverDispatch(o: {
  cwd: string
  env: NodeJS.ProcessEnv
  write: (chunk: string) => void
  spawn?: typeof nodeSpawn
}): ResolverRun {
  const spawn = o.spawn ?? nodeSpawn
  return req =>
    new Promise(done => {
      const child = spawn(process.execPath, req.argv, {
        cwd: o.cwd,
        env: o.env,
        stdio: ['ignore', 'pipe', 'pipe'],
      })
      child.stdout?.on('data', c => o.write(String(c)))
      child.stderr?.on('data', c => o.write(String(c)))
      child.once('error', err => {
        o.write(`[kovo-dispatch] TARGET_SYNC_RESOLVE_SPAWN_ERROR ${err?.message ?? err}\n`)
        done({ exit: 1 })
      })
      child.once('close', (code, signal) => done({ exit: code ?? (signal ? 128 : 1) }))
    })
}

/**
 * `--auto-resolve-target-sync`: ONE resolver job for a TARGET_SYNC conflict, then `resync()` must report a clean
 * sync. Returns the final TargetSync (a `failed` one names the resolver stream; its branch is kept).
 */
export async function resolveTargetSyncConflict(input: {
  conflict: TargetSyncConflict
  ref: string
  repoRoot: string
  repo?: string
  script: string
  scratchRoot: string
  run: ResolverRun
  resync: () => Promise<TargetSync>
  say: (line: string) => void
  now?: () => Date
}): Promise<TargetSync> {
  const { conflict: c, ref, run, resync, say } = input
  const stream = resolverStream(ref, (input.now ?? (() => new Date()))())
  const kernelFiles = targetKernelFiles(input.repoRoot, ref, c, say)
  const fail = (why: string): TargetSync => ({
    ok: false,
    status: 'failed',
    line: `${ref}: ${why}`,
  })
  const dir = mkdtempSync(join(input.scratchRoot, 'kovo-target-sync-resolve-'))
  const briefPath = join(dir, 'brief.md')
  const base = { ref, upstream: c.upstream, files: c.files, kernelFiles }
  writeFileSync(briefPath, resolverBrief(base))
  const allowKernel = kernelFiles.length > 0
  const argv = resolverArgv({
    script: input.script,
    repo: input.repo,
    ref,
    stream,
    briefPath,
    allowKernel,
  })
  say(
    `[kovo-dispatch] TARGET_SYNC_RESOLVE target=${ref} upstream=${c.upstream.ref}@${c.upstream.sha.slice(0, 8)} ` +
      `stream=${stream} attempt=1/1 allow_kernel=${allowKernel ? 1 : 0} files=${c.files.join(',')}`,
  )
  let exit: number
  try {
    exit = (await run({ ...base, stream, argv })).exit
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
  if (exit !== 0) return fail(`resolver agents/${stream} exit=${exit} (1/1 attempt, branch kept)`)
  const s = await resync()
  if (!s.ok) return fail(`still not synced after resolver agents/${stream}: ${s.line}`)
  return {
    ok: true,
    status: 'merged',
    sha: s.sha,
    line: `${ref} resolved via agents/${stream} at ${s.sha.slice(0, 8)}`,
  }
}
