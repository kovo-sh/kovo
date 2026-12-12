/**
 * Pre-review kernel-manifest sync (`PREFLIGHT-AND-TELEMETRY-AUTOMATIONS: b`).
 *
 * Adding or splitting a kernel file leaves `scripts/kernel-manifest.json` stale, which stalls preflight
 * (`gen-kernel-manifest.ts --check`) — and regenerating it AFTER an R3-05 reviewer signed the branch adds a
 * commit past the reviewed SHA. This helper regenerates the manifest BEFORE review, deterministically and
 * without an LLM:
 *
 *  1. If any commit in `<baseRef>..HEAD` already carries a `Reviewed-by:` trailer, it returns
 *     `already_kernel_reviewed` and touches nothing (never rewrites or extends signed history).
 *  2. Runs the generator exactly as the repo documents it: `node scripts/gen-kernel-manifest.ts --write`
 *     with `cwd = worktreeDir`.
 *  3. If `scripts/kernel-manifest.json` is unchanged, returns `manifest_unchanged`; otherwise commits ONLY
 *     that path as `chore(kernel): sync kernel-manifest pre-review`, carrying HEAD's `Fixes:` trailers so
 *     the kernel provenance lane still sees the fix ID on the tip commit.
 *
 * Every command goes through the injected `runCmd`; any non-zero exit throws `KernelManifestSyncError`
 * naming the command and its stderr (fail closed — never a silent no-op).
 */

import { spawnSync } from 'node:child_process'

export const KERNEL_MANIFEST_SYNC_PATH = 'scripts/kernel-manifest.json'
export const KERNEL_MANIFEST_SYNC_COMMIT_SUBJECT = 'chore(kernel): sync kernel-manifest pre-review'
export const KERNEL_MANIFEST_GENERATOR_ARGS: readonly string[] = [
  'scripts/gen-kernel-manifest.ts',
  '--write',
]
const RUN_CMD_MAX_BUFFER_BYTES = 64 << 20

export interface RunCmdResult {
  status: number | null
  stdout: string
  stderr: string
}
export type RunCmd = (cmd: string, args: readonly string[], opts: { cwd: string }) => RunCmdResult

export interface SyncKernelManifestArgs {
  worktreeDir: string
  /** Review base (sha or ref); commits in `<baseRef>..HEAD` are the branch's own. */
  baseRef: string
  runCmd: RunCmd
}

export type SyncKernelManifestResult =
  | { updated: false; skippedReason: 'already_kernel_reviewed'; reviewedCommits: readonly string[] }
  | { updated: false; skippedReason: 'manifest_unchanged' }
  | { updated: true; commitSha: string; preservedFixes: readonly string[] }

export class KernelManifestSyncError extends Error {
  readonly code = 'KERNEL_MANIFEST_SYNC_FAILED'
}

/** Real-process `RunCmd` (synchronous, utf8). */
export const spawnRunCmd: RunCmd = (cmd, args, opts) => {
  const res = spawnSync(cmd, [...args], {
    cwd: opts.cwd,
    encoding: 'utf8',
    maxBuffer: RUN_CMD_MAX_BUFFER_BYTES,
  })
  if (res.error) {
    return { status: null, stdout: '', stderr: `${cmd}: ${res.error.message}` }
  }
  return { status: res.status, stdout: res.stdout, stderr: res.stderr }
}

function runner(worktreeDir: string, runCmd: RunCmd) {
  return (cmd: string, args: readonly string[]): string => {
    const res = runCmd(cmd, args, { cwd: worktreeDir })
    if (res.status !== 0) {
      throw new KernelManifestSyncError(
        `kernel-manifest-sync: \`${cmd} ${args.join(' ')}\` exited ${res.status ?? 'signal'}: ${res.stderr.trim()}`,
      )
    }
    return res.stdout
  }
}

const nonEmptyLines = (text: string): string[] =>
  text
    .split('\n')
    .map(l => l.trim())
    .filter(l => l.length > 0)

export function syncKernelManifestPreReview(
  args: SyncKernelManifestArgs,
): SyncKernelManifestResult {
  const run = runner(args.worktreeDir, args.runCmd)
  const git = (...gitArgs: string[]) => run('git', gitArgs)

  // `%x1f` separates sha from trailer values so multi-line trailer output stays attributable.
  const reviewLog = git(
    'log',
    '--format=%H%x1f%(trailers:key=Reviewed-by,valueonly,separator=%x2c)',
    `${args.baseRef}..HEAD`,
  )
  const reviewedCommits = nonEmptyLines(reviewLog)
    .map(line => line.split('\x1f'))
    .filter(([, trailers]) => (trailers ?? '').trim().length > 0)
    .map(([sha]) => sha!)
  if (reviewedCommits.length > 0) {
    return { updated: false, skippedReason: 'already_kernel_reviewed', reviewedCommits }
  }

  run(process.execPath, KERNEL_MANIFEST_GENERATOR_ARGS)

  // `status` (not `diff`) so a first-time untracked manifest also counts as a change.
  const status = git(
    'status',
    '--porcelain=v1',
    '--untracked-files=all',
    '--',
    KERNEL_MANIFEST_SYNC_PATH,
  )
  if (nonEmptyLines(status).length === 0) {
    return { updated: false, skippedReason: 'manifest_unchanged' }
  }

  const preservedFixes = nonEmptyLines(
    git('log', '-1', '--format=%(trailers:key=Fixes,valueonly)', 'HEAD'),
  )
  const message = [
    KERNEL_MANIFEST_SYNC_COMMIT_SUBJECT,
    ...(preservedFixes.length > 0 ? ['', ...preservedFixes.map(id => `Fixes: ${id}`)] : []),
  ].join('\n')
  // Attribute the chore commit to the branch tip's author: dispatched worktrees may have no git identity.
  const [authorName, authorEmail] = git('log', '-1', '--format=%an%x1f%ae', 'HEAD')
    .trim()
    .split('\x1f')
  if (!authorName || !authorEmail) {
    throw new KernelManifestSyncError(
      'kernel-manifest-sync: HEAD has no author name/email to attribute the sync commit',
    )
  }
  git('add', '--', KERNEL_MANIFEST_SYNC_PATH)
  // Pathspec commit (`--only` semantics): any other staged change stays out of the sync commit.
  git(
    '-c',
    `user.name=${authorName}`,
    '-c',
    `user.email=${authorEmail}`,
    'commit',
    '-q',
    '-m',
    message,
    '--',
    KERNEL_MANIFEST_SYNC_PATH,
  )
  const commitSha = git('rev-parse', 'HEAD').trim()
  return { updated: true, commitSha, preservedFixes }
}
