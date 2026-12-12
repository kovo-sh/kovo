#!/usr/bin/env node
/**
 * R3-05 kernel review for the merge-train `consume` cycle, always run in a FRESH child process so a
 * long-lived `--dag` / daemon process never evaluates an ESM-cached (stale) copy of
 * `check-kernel-review.ts` / `kernel-format-equivalence.ts` after a fix lands on main.
 *
 *   1. `node scripts/check-kernel-review.ts --root <worktree> --base <ref> --json` (read from disk).
 *   2. Kernel-lane paths in the diff that the manifest does not list (a new `src/server/kernel/` file,
 *      the manifest itself) re-run the review in this module's own child CLI with a widened manifest.
 *
 * A non-zero exit always yields a diagnosable `note` (violations, else rc + stderr tail) so
 * `BLOCKED_KERNEL_REVIEW` never reaches the queue with an empty reason.
 *
 * Range CLI (merge-stream.sh run_kernel_review; same diff + filter as merge-batch `defaultKernelReview`):
 *   node scripts/lib/merge-train-kernel-review.mts --root <worktree> --base <sha> [--json]
 *   Exit 0 only on an ok verdict; otherwise the reason is printed and the exit code is 1.
 *
 * Child CLI (internal): node scripts/lib/merge-train-kernel-review.mts --script <check-kernel-review.ts>
 *   --root <worktree> --base <ref> --widen <path>[,<path>...]
 */
import { spawnSync } from 'node:child_process'
import { existsSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import type { KernelReviewEvalResult } from '../check-kernel-review.ts'
import { ensureKovoTmpEnv, resolveKovoTmpDir } from './kovo-tmpdir.mjs'

const SCRIPTS_DIR = dirname(dirname(fileURLToPath(import.meta.url)))
export const CHECK_KERNEL_REVIEW_SCRIPT = join(SCRIPTS_DIR, 'check-kernel-review.ts')
const SELF = fileURLToPath(import.meta.url)
/**
 * Wall-clock ceiling for one checker child (bls-04 C-7, operator-approved BL-R3-SCRIPTS-B). The child runs
 * under the merge-train consumer lock, so a hung checker (stuck git/oxfmt) would stall every queued ticket;
 * on expiry the child is SIGKILLed and the review fails closed (BLOCKED_KERNEL_REVIEW with a timeout note).
 * A healthy check takes ~1s; 10 min leaves ample headroom. Operator override:
 * KOVO_MERGE_KERNEL_REVIEW_TIMEOUT_MS (positive integer ms; anything else fails the review closed).
 */
// kovo-cap: physical:MERGE_TRAIN_KERNEL_REVIEW_WALL_CLOCK
export const KERNEL_REVIEW_CHILD_TIMEOUT_MS = 10 * 60 * 1000
export const KERNEL_REVIEW_TIMEOUT_ENV = 'KOVO_MERGE_KERNEL_REVIEW_TIMEOUT_MS'

type ReviewJson = {
  readonly ok: boolean
  readonly kernelFilesTouched: readonly string[]
  /** Kernel paths the checker's fail-closed oxfmt-equivalence predicate adjudicated (review skipped). */
  readonly formatEquivalentFiles: readonly string[]
  /** Kernel paths the checker adjudicated emit-equivalent (type-only: emitted JS token-identical; review skipped). */
  readonly typeOnlyEquivalentFiles: readonly string[]
  /** Kernel files whose only change the checker adjudicated as dead-export deletion (review skipped). */
  readonly deadExportDeletions: NonNullable<KernelReviewEvalResult['deadExportDeletions']>
  readonly violations: readonly string[]
}
export type TrainKernelReview = { readonly ok: boolean; readonly note: string }
type ChildReview =
  | { readonly kind: 'review'; readonly review: ReviewJson; readonly rc: number | null }
  | { readonly kind: 'error'; readonly note: string }

function parseReview(stdout: string): ReviewJson | null {
  try {
    const v = JSON.parse(stdout) as Partial<ReviewJson>
    if (typeof v.ok !== 'boolean') return null
    const list = (x: unknown) => (Array.isArray(x) ? x.map(String) : [])
    // The checker emits `{ file, exports }` objects; a malformed entry is dropped so its path stays uncovered
    // (fail closed) instead of collapsing to '[object Object]'.
    const deletions = (x: unknown) =>
      (Array.isArray(x) ? x : []).flatMap(d => {
        const { file, exports } = (d ?? {}) as { file?: unknown; exports?: unknown }
        if (typeof file !== 'string' || !Array.isArray(exports)) return []
        return [{ file, exports: exports.map(String) }]
      })
    return {
      ok: v.ok,
      kernelFilesTouched: list(v.kernelFilesTouched),
      formatEquivalentFiles: list(v.formatEquivalentFiles),
      typeOnlyEquivalentFiles: list(v.typeOnlyEquivalentFiles),
      deadExportDeletions: deletions(v.deadExportDeletions),
      violations: list(v.violations),
    }
  } catch {
    return null
  }
}

/** Operator override of the checker wall clock; invalid values are reported, never silently defaulted. */
function childTimeoutMs(env: NodeJS.ProcessEnv): number | string {
  const raw = env[KERNEL_REVIEW_TIMEOUT_ENV]
  if (raw === undefined || raw === '') return KERNEL_REVIEW_CHILD_TIMEOUT_MS
  const ms = Number(raw)
  if (Number.isSafeInteger(ms) && ms > 0) return ms
  return `${KERNEL_REVIEW_TIMEOUT_ENV} must be a positive integer (got '${raw}')`
}

function runChild(args: readonly string[], label: string): ChildReview {
  const env = ensureKovoTmpEnv()
  const timeout = childTimeoutMs(env)
  if (typeof timeout === 'string') return { kind: 'error', note: `${label}: ${timeout}` }
  const r = spawnSync(process.execPath, args, {
    env,
    encoding: 'utf8',
    maxBuffer: 16 << 20,
    timeout,
    killSignal: 'SIGKILL',
  })
  if ((r.error as NodeJS.ErrnoException | undefined)?.code === 'ETIMEDOUT')
    return {
      kind: 'error',
      note: `${label}: timed out after ${timeout}ms (killed; review fails closed)`,
    }
  if (r.error) return { kind: 'error', note: `${label}: spawn failed: ${r.error.message}` }
  const review = parseReview(r.stdout || '')
  // A JSON verdict that disagrees with the exit code is untrusted: fail closed with the raw evidence.
  if (review && review.ok === (r.status === 0)) return { kind: 'review', review, rc: r.status }
  const tail = `${r.stderr || ''}\n${r.stdout || ''}`.trim().split('\n').filter(Boolean).slice(-3)
  const rc = r.status ?? r.signal ?? 'unknown'
  return { kind: 'error', note: `${label} rc=${rc}: ${tail.join(' | ')}` }
}

/** Kernel review verdict for one merged candidate worktree (`special` = kernel-lane paths in its diff). */
export function trainKernelReview(opts: {
  readonly worktree: string
  readonly baseRef: string
  readonly special: readonly string[]
  readonly script?: string
}): TrainKernelReview {
  const script = opts.script ?? CHECK_KERNEL_REVIEW_SCRIPT
  const label = 'check-kernel-review'
  let res = runChild([script, '--root', opts.worktree, '--base', opts.baseRef, '--json'], label)
  // Covered = reviewed by R3-05 or adjudicated by one of the checker's fail-closed equivalence predicates
  // (oxfmt format-equivalent, type-only emit-equivalent, dead-export deletion) -- exactly the files
  // check-kernel-review.ts removes from `kernelFilesTouched`. The train must agree with the checker,
  // never be stricter or more permissive than it.
  const uncovered = (r: ReviewJson) => {
    const covered = new Set([
      ...r.kernelFilesTouched,
      ...r.formatEquivalentFiles,
      ...r.typeOnlyEquivalentFiles,
      ...r.deadExportDeletions.map(d => d.file),
    ])
    return opts.special.filter(p => !covered.has(p))
  }
  if (res.kind === 'review' && res.review.ok && uncovered(res.review).length) {
    const widen = [
      '--root',
      opts.worktree,
      '--base',
      opts.baseRef,
      '--widen',
      opts.special.join(','),
    ]
    res = runChild([SELF, '--script', script, ...widen], `${label} (widened manifest)`)
  }
  if (res.kind === 'error') return { ok: false, note: res.note }
  const missing = uncovered(res.review)
  const ok = res.review.ok && missing.length === 0
  if (ok) return { ok, note: '' }
  const note = res.review.violations.join('; ')
  if (note) return { ok, note }
  if (missing.length)
    return { ok, note: `kernel-lane paths outside the R3-05 review: ${missing.join(', ')}` }
  return { ok, note: `${label} rc=${res.rc ?? 'unknown'} without violations` }
}

/**
 * The one candidate-range R3-05 entry (merge-batch `defaultKernelReview` + the range CLI): diffs `<base>..HEAD`
 * in `worktree`, keeps the kernel-lane paths (`isSpecial` = kovo-dispatch-kernel-review `isTrainSpecialPath`),
 * and delegates to `trainKernelReview`. A missing checker or unreadable diff fails closed.
 */
export function reviewCandidateRange(opts: {
  readonly worktree: string
  readonly base: string
  readonly isSpecial: (path: string) => boolean
  readonly script?: string
}): TrainKernelReview {
  const script = opts.script ?? CHECK_KERNEL_REVIEW_SCRIPT
  if (!existsSync(script)) return { ok: false, note: `kernel review script missing: ${script}` }
  const diffArgs = [
    '-C',
    opts.worktree,
    'diff',
    '--name-only',
    '--no-renames',
    '-z',
    `${opts.base}..HEAD`,
  ]
  const diff = spawnSync('git', diffArgs, { encoding: 'utf8', maxBuffer: 16 << 20 })
  if (diff.status !== 0) return { ok: false, note: 'could not read the candidate diff for R3-05' }
  const special = (diff.stdout || '').split('\0').filter(Boolean).filter(opts.isSpecial)
  return trainKernelReview({ worktree: opts.worktree, baseRef: opts.base, special, script })
}

/**
 * Land-time R3-05 binding (merge-batch `land()`): the preflight review only covered the start base, so every
 * tip about to land (a re-merge on a moved base, a bisect subset, an origin carry) is re-reviewed over
 * `<base>..<tip>` in a detached worktree AT the tip, so the checker reads the manifest from the landing tree.
 * Fails closed: an unbuildable worktree or a throwing review yields `ok: false` (the tip never lands).
 */
export async function reviewLandingTip(opts: {
  readonly repo: string
  readonly base: string
  readonly tip: string
  readonly review: (worktree: string) => TrainKernelReview | Promise<TrainKernelReview>
}): Promise<TrainKernelReview> {
  const dir = mkdtempSync(join(resolveKovoTmpDir(), 'kovo-merge-batch-land-'))
  const wt = join(dir, 'wt')
  const git = (args: readonly string[]) =>
    spawnSync('git', ['-C', opts.repo, ...args], { encoding: 'utf8', maxBuffer: 16 << 20 })
  try {
    const add = git(['worktree', 'add', '--quiet', '--detach', wt, opts.tip])
    if (add.status !== 0)
      return { ok: false, note: `landing-tip worktree failed: ${(add.stderr || '').trim()}` }
    return await opts.review(wt)
  } catch (err) {
    return { ok: false, note: `landing-tip kernel review threw: ${(err as Error)?.message ?? err}` }
  } finally {
    git(['worktree', 'remove', '--force', wt])
    rmSync(dir, { recursive: true, force: true })
  }
}

function requiredArg(argv: readonly string[], flag: string): string {
  const i = argv.indexOf(flag)
  const v = i >= 0 ? argv[i + 1] : undefined
  if (!v) throw new Error(`${flag} is required`)
  return v
}

/** Range CLI: always the checker beside this module (BH16-01), never the candidate worktree's copy. */
async function rangeCli(argv: readonly string[]): Promise<number> {
  const worktree = resolve(requiredArg(argv, '--root'))
  const base = requiredArg(argv, '--base')
  const lane = (await import(
    new URL('./kovo-dispatch-kernel-review.mjs', import.meta.url).href
  )) as {
    isTrainSpecialPath: (path: string) => boolean
  }
  const verdict = reviewCandidateRange({ worktree, base, isSpecial: lane.isTrainSpecialPath })
  if (argv.includes('--json')) process.stdout.write(`${JSON.stringify(verdict)}\n`)
  else if (verdict.ok) process.stdout.write('kernel review: ok\n')
  else process.stderr.write(`kernel review: BLOCKED — ${verdict.note}\n`)
  return verdict.ok ? 0 : 1
}

type KernelReviewModule = {
  checkKernelReviewRepo(o: { rootDir: string; baseRef: string; manifestPath: string }): ReviewJson
  loadConfirmationKernelManifest(rootDir: string): { files: readonly string[] }
}

async function widenedChild(argv: readonly string[]): Promise<number> {
  const arg = (flag: string) => requiredArg(argv, flag)
  const rootDir = resolve(arg('--root'))
  const baseRef = arg('--base')
  const extra = arg('--widen').split(',').filter(Boolean)
  const mod = (await import(pathToFileURL(resolve(arg('--script'))).href)) as KernelReviewModule
  const dir = mkdtempSync(join(resolveKovoTmpDir(), 'kovo-train-manifest-'))
  try {
    const manifestPath = join(dir, 'kernel-manifest.json')
    const { files } = mod.loadConfirmationKernelManifest(rootDir)
    writeFileSync(
      manifestPath,
      JSON.stringify({ version: 1, files: [...new Set([...files, ...extra])] }),
    )
    const review = mod.checkKernelReviewRepo({ rootDir, baseRef, manifestPath })
    process.stdout.write(`${JSON.stringify(review)}\n`)
    return review.ok ? 0 : 1
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
}

if (process.argv[1] && resolve(process.argv[1]) === SELF) {
  const argv = process.argv.slice(2)
  ;(argv.includes('--widen') ? widenedChild(argv) : rangeCli(argv)).then(
    code => {
      process.exitCode = code
    },
    (err: unknown) => {
      process.stderr.write(`merge-train-kernel-review: ${(err as Error)?.message ?? err}\n`)
      process.exitCode = 2
    },
  )
}
