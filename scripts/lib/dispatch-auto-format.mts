/**
 * Deterministic `$0` pre-review auto-format: formats a worker branch's touched leased files and records the
 * result as ONE new `style:` commit, so whitespace/import churn never costs an Opus `AUTO_REPAIR` round.
 *
 *  - Never touches history a kernel reviewer already attested: any `Reviewed-by:` trailer in
 *    `<baseRef>..HEAD` (one trailer grammar, `git-commit-trailers.mts`) skips the whole pass.
 *  - Candidates = files changed in `merge-base(baseRef, HEAD)..HEAD` ∩ lease globs (`fileInLease`) with an
 *    oxfmt-supported extension that still exist on disk. Candidates with uncommitted edits skip the pass
 *    (a style commit must never sweep in unreviewed work).
 *  - Formatting runs through the authoritative changed-files gate (`check-oxfmt-changed.mjs --write`), so
 *    only new or base-canonical files are rewritten; legacy files are never mass-reformatted.
 *  - Commits ONLY the formatted paths (`commit --only`), copying HEAD's `Fixes:` trailers; never amends.
 *
 * Any git or formatter failure throws `AutoFormatError` (fail closed; the caller reports it).
 */
import { spawnSync } from 'node:child_process'
import { existsSync } from 'node:fs'
import { createRequire } from 'node:module'
import { dirname, extname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { COMMIT_BODY_LOG_ARGS, parseCommitTrailerLog } from './git-commit-trailers.mts'

const { fileInLease }: { fileInLease: (file: string, lease: readonly string[]) => boolean } =
  createRequire(import.meta.url)('./kovo-dispatch-greening.mjs')

export const AUTO_FORMAT_COMMIT_SUBJECT = 'style: auto-oxfmt touched leased files'
export const OXFMT_EXTENSIONS: ReadonlySet<string> = new Set([
  '.ts',
  '.mts',
  '.tsx',
  '.js',
  '.mjs',
  '.json',
  '.md',
])
const FORMAT_GATE_SCRIPT = resolve(
  dirname(fileURLToPath(import.meta.url)),
  '..',
  'check-oxfmt-changed.mjs',
)
const CMD_MAX_BUFFER_BYTES = 64 << 20
const FALLBACK_IDENT = ['-c', 'user.name=kovo-dispatch', '-c', 'user.email=kovo-dispatch@localhost']

export class AutoFormatError extends Error {
  readonly code = 'AUTO_FORMAT_FAILED'
}

export type CmdResult = { status: number | null; stdout: string; stderr: string }
export type RunCmd = (cmd: string, args: readonly string[], opts: { cwd: string }) => CmdResult

export type AutoFormatSkipReason =
  | 'already_kernel_reviewed'
  | 'no_leased_changes'
  | 'uncommitted_leased_changes'
  | 'already_formatted'

export type AutoFormatResult =
  | { formatted: true; commitSha: string; files: string[] }
  | { formatted: false; skippedReason: AutoFormatSkipReason; files: [] }

export interface AutoFormatArgs {
  worktreeDir: string
  /** Dispatch base (sha or ref) the branch's own changes are measured from. */
  baseRef: string
  /** Lease globs (`kovo-dispatch-greening.mjs` grammar). */
  leasedFiles: readonly string[]
  runCmd?: RunCmd
}

export const spawnRunCmd: RunCmd = (cmd, args, { cwd }) => {
  const r = spawnSync(cmd, [...args], { cwd, encoding: 'utf8', maxBuffer: CMD_MAX_BUFFER_BYTES })
  if (r.error) return { status: null, stdout: '', stderr: r.error.message }
  return { status: r.status, stdout: r.stdout, stderr: r.stderr }
}

const skip = (skippedReason: AutoFormatSkipReason): AutoFormatResult => ({
  formatted: false,
  skippedReason,
  files: [],
})
const nulList = (out: string) => out.split('\0').filter(Boolean)

/** `git status --porcelain -z` entry paths (rename records carry a second, origin path token). */
function porcelainPaths(out: string): string[] {
  const tok = out.split('\0')
  const paths: string[] = []
  for (let i = 0; i < tok.length; i++) {
    const t = tok[i]
    if (t.length < 4) continue
    paths.push(t.slice(3))
    if (t[0] === 'R' || t[0] === 'C') i++
  }
  return paths
}

export function autoFormatLeasedFiles(args: AutoFormatArgs): AutoFormatResult {
  const { worktreeDir, baseRef, leasedFiles, runCmd = spawnRunCmd } = args
  const git = (gitArgs: readonly string[]) => {
    const r = runCmd('git', ['--literal-pathspecs', ...gitArgs], { cwd: worktreeDir })
    if (r.status !== 0)
      throw new AutoFormatError(`git ${gitArgs.join(' ')} exited ${r.status}: ${r.stderr.trim()}`)
    return r.stdout
  }

  const reviewed = parseCommitTrailerLog(
    git(['log', ...COMMIT_BODY_LOG_ARGS, `${baseRef}..HEAD`]),
    'Reviewed-by',
  )
  if (reviewed === null) throw new AutoFormatError(`unparseable git log for ${baseRef}..HEAD`)
  if (reviewed.some(c => c.values.length > 0)) return skip('already_kernel_reviewed')

  const mergeBase = git(['merge-base', baseRef, 'HEAD']).trim()
  const candidates = nulList(git(['diff', '--name-only', '-z', mergeBase, 'HEAD'])).filter(
    f =>
      OXFMT_EXTENSIONS.has(extname(f)) &&
      fileInLease(f, leasedFiles) &&
      existsSync(join(worktreeDir, f)),
  )
  if (candidates.length === 0) return skip('no_leased_changes')
  const commaPath = candidates.find(f => f.includes(','))
  if (commaPath)
    throw new AutoFormatError(`cannot pass path with ',' to the format gate: ${commaPath}`)

  const status = () =>
    porcelainPaths(
      git(['status', '--porcelain', '-z', '--untracked-files=no', '--', ...candidates]),
    )
  if (status().length > 0) return skip('uncommitted_leased_changes')

  const fmtArgs = [FORMAT_GATE_SCRIPT, '--write', '--json', '--base', mergeBase]
  const fmt = runCmd(process.execPath, [...fmtArgs, '--files', candidates.join(',')], {
    cwd: worktreeDir,
  })
  // Exit 1 = residual legacy/unparsable findings the gate reports later; only 2/spawn failure is fatal.
  if (fmt.status !== 0 && fmt.status !== 1)
    throw new AutoFormatError(`format gate exited ${fmt.status}: ${fmt.stderr.trim()}`)

  const changed = new Set(status())
  const files = candidates.filter(f => changed.has(f))
  if (files.length === 0) return skip('already_formatted')

  const head = parseCommitTrailerLog(git(['log', '-1', ...COMMIT_BODY_LOG_ARGS, 'HEAD']), 'Fixes')
  if (head === null) throw new AutoFormatError('unparseable git log for HEAD')
  const fixes = head.flatMap(c => c.values).map(v => `Fixes: ${v}`)
  const message = [AUTO_FORMAT_COMMIT_SUBJECT, ...(fixes.length ? ['', ...fixes] : [])].join('\n')
  const hasIdent = runCmd('git', ['config', 'user.email'], { cwd: worktreeDir }).stdout.trim()
  const ident = hasIdent ? [] : FALLBACK_IDENT
  git([...ident, 'commit', '--only', '-m', message, '--', ...files])
  return { formatted: true, commitSha: git(['rev-parse', 'HEAD']).trim(), files }
}
