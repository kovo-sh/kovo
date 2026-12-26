/**
 * kovo-dispatch `--target-branch` auto-sync + `--audit-branch` read-only mirror (git-injected, hermetic-testable).
 *
 *   1. `syncTargetBranch`: before a job launches onto an integration branch (and before `--promote-main`
 *      gates it), merge the upstream refs (`origin/main`, `main`) the branch does not yet contain. A pure
 *      fast-forward moves the ref by compare-and-swap; anything else is a `--no-edit` ort merge inside a
 *      clean temporary detached worktree (removed in `finally`), then a CAS `update-ref`. A branch checked
 *      out in a clean worktree merges in place; a dirty one, or a genuine conflict, fails with a clear line.
 *   1b. A sync conflict always runs ONE nested implement job onto the branch (`resolveTargetSyncConflict`), leased
 *      on the conflicted files plus the files both sides changed (`resolverLease`), so a failed preflight gate gets the
 *      normal bounded repair round (kovo-dispatch-preflight-repair.mts) inside that fence. Then TARGET_SYNC re-runs and must come back
 *      clean, else the dispatch aborts TARGET_SYNC_FAILED and `recordTargetSyncFailure` ledgers one
 *      `target_sync_failed` row for `merge-queue-daemon.mjs --status`. An external `--repo` always holds, so its
 *      conflict is ledgered without a resolver. `--no-target-sync` (held experiments: keep the base, never with
 *      `--promote-main`) skips the sync entirely.
 *   2. `openAuditMirror`: a detached read-only worktree of `<ref>` with `<ref>.diff` (three-dot diff vs the
 *      newest upstream) written inside it; `close()` removes the worktree + scratch dir.
 *
 * Both upstreams are candidates because a fleet checkout's `origin` can lag its local `main` (the ref every
 * integration branch is cut from and every promotion lands on); an upstream already contained in another
 * candidate (or in the branch) is skipped, so the merge set is always the minimal one.
 */

import { spawn as nodeSpawn } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync } from 'node:fs'
import { writeGeneratedBrief } from './log-redact.mts'
import { join } from 'node:path'
import { isAgentDocPath } from './agent-docs-dispatch.mts'
import { isAutofixOwnedLeasePath } from './dispatch-lease-rules.mts'
import { appendDispatchRejection } from './dispatch-rejection-ledger.mts'
import { splitTrainOwned } from './merge-train-owned-paths.mts'
import { generatedRawFactsLine } from './raw-facts-justification.mts'
import { resolveStateDir } from './post-merge-review-ledger.mts'
import {
  readFailedCheck,
  unresolvedFields,
  writeResolverRetry,
} from './kovo-dispatch-target-sync-report.mts'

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
  /** Merged with every conflicted file train-owned: main's copy taken for each `waived` file (never silent). */
  | { ok: true; status: 'merged-train-owned'; sha: string; line: string; waived: string[] }
  | { ok: false; status: 'conflict'; line: string; upstream: Upstream; files: string[] }
  /** A conflict its resolver job left unsynced: what failed, on which files, and the command that retries it. */
  | {
      ok: false
      status: 'unresolved'
      line: string
      files: readonly string[]
      failedCheck: string
      retry: string
    }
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

type MergeOutcome =
  | { kind: 'merged'; waived: string[] }
  | { kind: 'rejected'; result: Extract<TargetSync, { ok: false }> }

/** Take the upstream (theirs) side of each train-owned conflicted file and commit the merge; error line or null. */
function commitTrainOwned(git: Git, dir: string, msg: string, files: string[]): string | null {
  for (const f of files) {
    // Theirs deleted it (modify/delete): taking the upstream copy means removing it.
    const take = git(dir, ['checkout', '--theirs', '--', f])
    const r = take.code === 0 ? git(dir, ['add', '--', f]) : git(dir, ['rm', '--quiet', '--', f])
    if (r.code !== 0) return `taking upstream ${f} failed: ${(r.stderr ?? r.stdout).split('\n')[0]}`
  }
  const body = `train-owned, rebuilt by the merge train: ${files.join(', ')}`
  const c = git(dir, [
    ...identArgs(git, dir),
    'commit',
    '--quiet',
    '--no-edit',
    '-m',
    msg,
    '-m',
    body,
  ])
  return c.code === 0 ? null : `merge commit failed: ${(c.stderr ?? c.stdout).split('\n')[0]}`
}

/**
 * Merge `ups` into `dir`'s HEAD one by one. A conflict confined to train-owned generated JSONs takes upstream's copy and
 * completes the merge; any other conflict aborts and reports only the non-train-owned files.
 */
function mergeInto(git: Git, dir: string, ref: string, ups: Upstream[]): MergeOutcome {
  const waived: string[] = []
  for (const u of ups) {
    const msg = `Merge ${u.ref} into ${ref} (kovo-dispatch target sync)`
    const r = git(dir, [...identArgs(git, dir), 'merge', '--no-edit', '-m', msg, u.sha])
    if (r.code === 0) continue
    const files = git(dir, ['diff', '--name-only', '--diff-filter=U'])
      .stdout.split('\n')
      .filter(Boolean)
    const { owned, others } = splitTrainOwned(files)
    if (files.length && !others.length) {
      const bad = commitTrainOwned(git, dir, msg, owned)
      if (!bad) {
        waived.push(...owned)
        continue
      }
      git(dir, ['merge', '--abort'])
      return { kind: 'rejected', result: { ok: false, status: 'failed', line: `${ref}: ${bad}` } }
    }
    git(dir, ['merge', '--abort'])
    if (others.length)
      return {
        kind: 'rejected',
        result: {
          ok: false,
          status: 'conflict',
          line: `${ref}: conflicts with ${u.ref} in ${others.join(', ')}`,
          upstream: u,
          files: others,
        },
      }
    const why = `git merge ${u.ref} failed: ${(r.stderr ?? r.stdout).split('\n')[0]}`
    return { kind: 'rejected', result: { ok: false, status: 'failed', line: `${ref}: ${why}` } }
  }
  return { kind: 'merged', waived: [...new Set(waived)] }
}

/** The success result of a completed merge: `merged-train-owned` (naming the waived files) when any were taken. */
function mergedResult(sha: string, line: string, waived: string[]): TargetSync {
  if (!waived.length) return { ok: true, status: 'merged', sha, line }
  const note = `${line} (train-owned, rebuilt by the merge train: ${waived.join(', ')})`
  return { ok: true, status: 'merged-train-owned', sha, line: note, waived }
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
    const m = mergeInto(git, targetWorktree, ref, ups)
    if (m.kind === 'rejected') return m.result
    const sha = revParse(git, repoRoot, `refs/heads/${ref}`)
    if (!sha) return fail('tip unreadable after the merge')
    return mergedResult(sha, `${ref} merged ${names} in ${targetWorktree}`, m.waived)
  }
  const cas = (next: string, status: 'fast-forward' | 'merged', waived: string[]): TargetSync => {
    const msg = `kovo-dispatch target sync: ${names}`
    if (git(repoRoot, ['update-ref', '-m', msg, `refs/heads/${ref}`, next, tip]).code !== 0)
      return fail('moved during the sync (compare-and-swap refused)')
    const line = `${ref} ${status} ${names} at ${next.slice(0, 8)}`
    return status === 'merged'
      ? mergedResult(next, line, waived)
      : { ok: true, status, sha: next, line }
  }
  if (ups.length === 1 && isAncestor(git, repoRoot, tip, ups[0].sha))
    return cas(ups[0].sha, 'fast-forward', [])
  const dir = mkdtempSync(join(scratchRoot, 'kovo-target-sync-'))
  const wt = join(dir, 'wt')
  try {
    const add = git(repoRoot, ['worktree', 'add', '--detach', '--quiet', wt, tip])
    if (add.code !== 0) return fail(`temporary worktree failed: ${add.stderr ?? add.stdout}`)
    const m = mergeInto(git, wt, ref, ups)
    if (m.kind === 'rejected') return m.result
    const next = revParse(git, wt, 'HEAD')
    return next ? cas(next, 'merged', m.waived) : fail('merge head unreadable')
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
/** CLI boolean flag -> dispatch option key. */
export const TARGET_SYNC_BOOL_FLAGS: Readonly<Record<string, string>> = Object.freeze({
  [NO_TARGET_SYNC_FLAG]: 'noTargetSync',
})

type SyncFlagOpts = {
  targetBranch: string | null
  promoteMain: boolean
  noTargetSync?: boolean
}

/** Usage error for an inconsistent target-sync flag set, or null. */
export function targetSyncFlagProblem(o: SyncFlagOpts): string | null {
  if (o.noTargetSync && !o.targetBranch)
    return `${NO_TARGET_SYNC_FLAG} requires --target-branch <ref>`
  if (o.noTargetSync && o.promoteMain)
    return `${NO_TARGET_SYNC_FLAG} cannot be combined with --promote-main (promotion requires a clean origin/main sync)`
  return null
}

export type TargetSyncConflict = Extract<TargetSync, { status: 'conflict' }>
export type ResolverRequest = {
  ref: string
  stream: string
  upstream: Upstream
  files: string[]
  kernelFiles: string[]
  /** The job's file lease (`resolverLease`): the fence of its repair round. */
  lease: string[]
  /** Full child argv (`<kovo-dispatch.mjs> ...flags`), run with `process.execPath`. */
  argv: string[]
}
/** `failedCheck`: the gate check the job's own output names, null when it named none. */
export type ResolverRun = (
  req: ResolverRequest,
) => Promise<{ exit: number; failedCheck: string | null }>

/**
 * Fresh `agents/<stream>` per conflict (only its own retry script resumes one): `tsync-<ref slug>_<UTC stamp>`.
 * A resolver is a conflict merge, never a cutover: the slug and stamp join with `_` (no `-` after `tsync-`), so a
 * target named `*-cutover`, `*-delete-*` or `retire` never makes the resolver stream cutover-shaped.
 */
export function resolverStream(ref: string, now: Date): string {
  const slug = ref
    .replace(/[^A-Za-z0-9.]+/g, '_')
    .replace(/\.{2,}/g, '.')
    .slice(0, 40)
  return `tsync-${slug}_${now.toISOString().replace(/\D/g, '').slice(0, 14)}`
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

/** Files both `ref` and `upstreamSha` changed since their merge base (sorted), or null when git cannot say. */
export function bothSidesChanged(
  repoRoot: string,
  ref: string,
  upstreamSha: string,
): string[] | null {
  const ours = kernelReview.branchChangedFiles(repoRoot, ref, { base: upstreamSha })
  const theirs = kernelReview.branchChangedFiles(repoRoot, upstreamSha, { base: ref })
  if (!ours || !theirs) return null
  const upstream = new Set(theirs)
  return ours.filter(f => upstream.has(f)).sort()
}

/** A path `--lease a,b` cannot carry as a literal glob (glob syntax, a list separator). */
const NOT_A_LITERAL_GLOB_RE = /[*?{}[\]!\\,]/

/**
 * The resolver's lease: the conflicted files plus the files both sides changed. Left out (and named via `say`): paths
 * no worker lease may name (train-regenerated artifacts, agent docs: a lease naming one refuses the launch) and paths
 * that are no literal glob. Kernel files stay: the kernel lane, not the lease, decides whether they may change.
 */
export function resolverLease(
  repoRoot: string,
  ref: string,
  c: TargetSyncConflict,
  say: (line: string) => void,
): string[] {
  const both = bothSidesChanged(repoRoot, ref, c.upstream.sha)
  if (!both)
    say(
      `[kovo-dispatch] TARGET_SYNC_LEASE_NARROWED target=${ref} (git diff failed; conflicted files only)`,
    )
  const all = [...new Set([...c.files, ...(both ?? [])])].sort()
  const barred = (f: string) =>
    isAutofixOwnedLeasePath(f) || isAgentDocPath(f) || NOT_A_LITERAL_GLOB_RE.test(f)
  const omitted = all.filter(barred)
  if (omitted.length)
    say(`[kovo-dispatch] TARGET_SYNC_LEASE_OMITTED target=${ref} files=${omitted.join(',')}`)
  return all.filter(f => !barred(f))
}

/** The resolver's brief: the exact upstream sha + conflicted files, one attempt, no unrelated edits. */
export function resolverBrief(
  req: Pick<ResolverRequest, 'ref' | 'upstream' | 'files' | 'kernelFiles'>,
): string {
  const { ref, upstream: u, files, kernelFiles } = req
  return [
    `# Target-sync merge resolution: \`${ref}\``,
    '',
    generatedRawFactsLine('repair'),
    '',
    `TARGET_SYNC could not merge \`${u.ref}\` (\`${u.sha}\`) into the integration branch \`${ref}\`.`,
    `This worktree starts at the tip of \`${ref}\`.`,
    '',
    `1. Run \`git merge --no-edit ${u.sha}\`.`,
    '2. Resolve exactly these conflicted files, keeping the intent of BOTH sides:',
    ...files.map(f => `   - \`${f}\``),
    '   A generated JSON that also conflicts is not listed: take the upstream copy (`git checkout --theirs`).',
    '3. Touch other files only to fix a typecheck error the merge itself introduced. Never raise a ratchet',
    '   baseline above the upstream copy: change the code the check flags instead.',
    '4. Run `npx tsc --noEmit --incremental --tsBuildInfoFile .kovo/tsc.tsbuildinfo`, then `git commit --no-edit`.',
    '',
    kernelFiles.length
      ? `Kernel-lane files in this branch's diff (edit only to resolve the merge): ${kernelFiles.join(', ')}`
      : 'No kernel-lane files are in this diff; do not edit any.',
    'Never push, rebase or merge any other ref. If the merge cannot be resolved',
    'safely, run `git merge --abort` and stop without committing.',
    '',
  ].join('\n')
}

/**
 * The resolver's kernel lane: `none` (no kernel-lane file in the merge) or `review` (kernel-lane files present).
 * `review` always emits `--allow-kernel` AND `--kernel-review` together, so a resolver that may touch kernel files
 * takes the R3-05 independent review lane and never stops on KERNEL_REVIEW_REQUIRED.
 */
export type ResolverKernelLane =
  | { readonly kind: 'none' }
  | { readonly kind: 'review'; readonly files: readonly string[] }

const resolverKernelLane = (files: readonly string[]): ResolverKernelLane =>
  files.length ? { kind: 'review', files } : { kind: 'none' }

function resolverKernelFlags(lane: ResolverKernelLane): string[] {
  switch (lane.kind) {
    case 'none':
      return []
    case 'review':
      return ['--allow-kernel', '--kernel-review']
    default: {
      const never: never = lane
      throw new Error(`unknown resolver kernel lane: ${JSON.stringify(never)}`)
    }
  }
}

/** The parent's `--pool` choice, inherited by the resolver child (scripts/kovo-dispatch.mjs POOL_CHOICES). */
export type ResolverPool = 'auto' | 'local' | 'remote'

/**
 * Child argv: one leased opus implement job onto `<ref>` (no nested sync, no escalation; the normal repair budget).
 * An empty lease (every file barred, see `resolverLease`) stays unleased: its gate failure is then final. Placement
 * follows the parent's `--pool` (a registry with `local` disabled places it remote); the upstream sha the worker
 * merges always rides the remote in.bundle via `--extra-ref` (ignored by a local placement).
 */
export function resolverArgv(o: {
  script: string
  repo?: string
  ref: string
  stream: string
  briefPath: string
  kernelLane: ResolverKernelLane
  lease: readonly string[]
  pool: ResolverPool
  upstreamSha: string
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
    ...['--target-branch', o.ref, NO_TARGET_SYNC_FLAG, '--no-auto-escalate'],
    ...(o.lease.length ? ['--lease', o.lease.join(',')] : []),
    ...['--pool', o.pool, '--extra-ref', o.upstreamSha],
    ...resolverKernelFlags(o.kernelLane),
  ]
}

/**
 * Production resolver: the real kovo-dispatch child, output relayed to `write`. It runs verbose: the compact terminal
 * view drops middle lines, and with them the cause line `failedCheck` is read from.
 */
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
        env: { ...o.env, KOVO_DISPATCH_VERBOSE: '1' },
        stdio: ['ignore', 'pipe', 'pipe'],
      })
      let failedCheck: string | null = null
      let partial = ''
      child.stdout?.on('data', c => o.write(String(c)))
      child.stderr?.setEncoding('utf8').on('data', (c: string) => {
        o.write(c)
        const lines = `${partial}${c}`.split('\n')
        partial = lines.pop() ?? ''
        for (const l of lines) failedCheck = readFailedCheck(l, req.stream) ?? failedCheck
      })
      child.once('error', err => {
        o.write(`[kovo-dispatch] TARGET_SYNC_RESOLVE_SPAWN_ERROR ${err?.message ?? err}\n`)
        done({ exit: 1, failedCheck })
      })
      child.once('close', (code, signal) => done({ exit: code ?? (signal ? 128 : 1), failedCheck }))
    })
}

interface ResolveInput {
  conflict: TargetSyncConflict
  ref: string
  repoRoot: string
  repo?: string
  script: string
  scratchRoot: string
  pool: ResolverPool
  run: ResolverRun
  resync: () => Promise<TargetSync>
  say: (line: string) => void
  now?: () => Date
}

/** One resolver job for `c`, ready to run: its request, its brief on disk and the command that relaunches it. */
function prepareResolver(input: ResolveInput, c: TargetSyncConflict) {
  const { ref, repoRoot, say } = input
  const stream = resolverStream(ref, (input.now ?? (() => new Date()))())
  const kernelFiles = targetKernelFiles(repoRoot, ref, c, say)
  const kernelLane = resolverKernelLane(kernelFiles)
  const lease = resolverLease(repoRoot, ref, c, say)
  const dir = join(input.scratchRoot, stream)
  mkdirSync(dir, { recursive: true, mode: 0o700 })
  const briefPath = join(dir, 'brief.md')
  const base = { ref, upstream: c.upstream, files: c.files, kernelFiles }
  const brief = resolverBrief(base)
  writeGeneratedBrief(briefPath, brief)
  const argv = resolverArgv({
    script: input.script,
    repo: input.repo,
    ref,
    stream,
    briefPath,
    kernelLane,
    lease,
    pool: input.pool,
    upstreamSha: c.upstream.sha,
  })
  const req: ResolverRequest = { ...base, stream, lease, argv }
  const retry = writeResolverRetry(dir, repoRoot, argv)
  /** The kept branch already holds the merge: a retry must go straight at the check that failed. */
  const noteFailure = (failedCheck: string) =>
    writeGeneratedBrief(
      briefPath,
      `${brief}\n## Previous attempt\n\nThis branch may already contain the merge. It failed: ${failedCheck}.\n` +
        'Fix that on this branch and commit.\n',
    )
  return { req, dir, retry, kernelLane, noteFailure }
}

/**
 * The default for every TARGET_SYNC conflict: ONE resolver job, then `resync()` must report a clean
 * sync. Returns the final TargetSync; an `unresolved` one names the failed check, the conflicting files and the
 * command that retries it (the resolver's branch, brief and retry script are kept for it).
 */
export async function resolveTargetSyncConflict(input: ResolveInput): Promise<TargetSync> {
  const { conflict: c, ref, run, resync, say } = input
  const job = prepareResolver(input, c)
  const { stream, lease } = job.req
  const unresolved = (
    why: string,
    u: { files: readonly string[]; failedCheck: string; retry: string },
  ): TargetSync => ({
    ok: false,
    status: 'unresolved',
    line: `${ref}: ${why} ${unresolvedFields(u)}`,
    ...u,
  })
  say(
    `[kovo-dispatch] TARGET_SYNC_RESOLVE target=${ref} upstream=${c.upstream.ref}@${c.upstream.sha.slice(0, 8)} ` +
      `stream=${stream} pool=${input.pool} kernel_lane=${job.kernelLane.kind} files=${c.files.join(',')} ` +
      `lease=${lease.join(',') || '-'}`,
  )
  const { exit, failedCheck } = await run(job.req)
  if (exit !== 0) {
    const check = failedCheck ?? `resolver exit ${exit}, no gate check named`
    job.noteFailure(check)
    const u = { files: c.files, failedCheck: check, retry: job.retry }
    return unresolved(`resolver agents/${stream} exit=${exit} (branch kept)`, u)
  }
  rmSync(job.dir, { recursive: true, force: true })
  const s = await resync()
  if (s.ok)
    return {
      ok: true,
      status: 'merged',
      sha: s.sha,
      line: `${ref} resolved via agents/${stream} at ${s.sha.slice(0, 8)}`,
    }
  const still = `still not synced after resolver agents/${stream}`
  // Upstream moved into a new conflict meanwhile: the retry is a resolver for THAT conflict, prepared but not run.
  if (s.status === 'conflict') {
    const { retry } = prepareResolver(input, s)
    return unresolved(still, { files: s.files, failedCheck: 'merge conflict', retry })
  }
  return { ok: false, status: 'failed', line: `${ref}: ${still}: ${s.line}` }
}

/** `kind` of the `--status` ledger row a target sync that stays unsynced after its conflict leaves behind. */
export const TARGET_SYNC_FAILED_KIND = 'target_sync_failed'

/**
 * Ledger one unresolved TARGET_SYNC conflict in `<state>/dispatch-rejections.jsonl` (the `merge-queue-daemon.mjs
 * --status` silent-failure ledger) besides the TARGET_SYNC_FAILED log line. A ledger write failure is printed.
 */
export function recordTargetSyncFailure(
  rec: { readonly target: string; readonly files: readonly string[]; readonly reason: string },
  io: {
    readonly env: NodeJS.ProcessEnv
    readonly say: (line: string) => void
    readonly now?: () => Date
  },
): void {
  const dir = resolveStateDir(io.env)
  const code = appendDispatchRejection(dir, {
    ts: (io.now ?? (() => new Date()))().toISOString(),
    kind: TARGET_SYNC_FAILED_KIND,
    stream: rec.target,
    target: rec.target,
    files: [...rec.files],
    reason: rec.reason,
  })
  if (code !== null)
    io.say(
      `[kovo-dispatch] TARGET_SYNC_LEDGER_WRITE_FAILED target=${rec.target} dir=${dir} error=${code}`,
    )
}

/**
 * Settle a TARGET_SYNC conflict on the one path: run the bounded resolver (`resolve`, i.e.
 * `resolveTargetSyncConflict`), or, for an external `--repo` (it always holds, so a resolver could never land), keep
 * the conflict. Logs TARGET_SYNC_RESOLVED / TARGET_SYNC_FAILED and ledgers every outcome that stays unsynced.
 */
export async function settleTargetSyncConflict(input: {
  conflict: TargetSyncConflict
  ref: string
  external: boolean
  resolve: (conflict: TargetSyncConflict) => Promise<TargetSync>
  env: NodeJS.ProcessEnv
  say: (line: string) => void
  now?: () => Date
}): Promise<TargetSync> {
  const { conflict: c, ref, say } = input
  let s: TargetSync
  if (input.external) {
    s = c
    say(
      `[kovo-dispatch] TARGET_SYNC_FAILED status=external-hold ${c.line} (an external --repo always holds: ` +
        'no resolver can land; resolve with the repo-owned flow)',
    )
  } else {
    s = await input.resolve(c)
    say(
      `[kovo-dispatch] ${s.ok ? 'TARGET_SYNC_RESOLVED' : 'TARGET_SYNC_FAILED status=resolve-failed'} ${s.line}`,
    )
  }
  if (!s.ok) {
    const files = s.status === 'unresolved' ? s.files : c.files
    recordTargetSyncFailure({ target: ref, files, reason: s.line }, input)
  }
  return s
}
