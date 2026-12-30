/**
 * The deterministic checks around an R3-05 reviewer session (kovo-dispatch-kernel-review.mjs): the pre-review
 * format-equivalence and `Kernel-move:` lanes, the post-review gates, and merge-train parity on the reviewed head.
 */
import { fileURLToPath } from 'node:url'
import { runKernelCheckResult } from './kernel-check-offload.mts'
import { kernelGateFailure } from './kernel-gate-verdict.mts'
import { isTrainSpecialPath, KERNEL_MANIFEST_REL, kernelLaneFilesTouched } from './kernel-lane.mts'
import {
  branchChangedFiles,
  branchTrailerValues,
  KERNEL_REVIEW_BASE,
} from './kovo-dispatch-kernel-review-lane.mts'
import type { SpawnFn } from './kovo-dispatch-review-commit.mts'
import { behaviouralKernelFiles } from './kernel-review-staleness.mts'
import { reviewerSessionsFile } from './kernel-reviewer-sessions.mts'
import { ensureKovoTmpEnv } from './kovo-tmpdir.mjs'
import { KERNEL_REVIEW_CHILD_TIMEOUT_MS } from './merge-train-kernel-review.mts'
import { poolOpPorts } from './pool-op.mts'
import { wallClock } from './post-job-placement.mts'
import { spawnPoolScheduler } from './post-job-remote-offload.mts'

export const TRAIN_PARITY_CMD = 'train-parity'
/** The module whose CLI is the `train-parity` child. */
const TRAIN_PARITY_CLI = fileURLToPath(
  new URL('./kovo-dispatch-kernel-review.mjs', import.meta.url),
)
const OUT_TAIL_LINES = 12

type KernelCheckJob = {
  readonly stream: string
  readonly branch: string
  readonly localWorktree: string
}
type CheckDeps = {
  readonly spawnSync: SpawnFn
  readonly opts: {
    readonly cwd: string
    readonly env: Record<string, string | undefined>
    readonly encoding: 'utf8'
    readonly maxBuffer: number
  }
}

/**
 * The post-review range gate (run in the branch worktree with Node's native TS); it must exit 0. A `pass=delta`
 * review adds its proposed session record to the range gate (`--delta-session`: the chain must verify at HEAD).
 */
export function buildKernelCheckCommands(
  base: string = KERNEL_REVIEW_BASE,
  deltaSession: string | null = null,
): string[][] {
  const delta = deltaSession === null ? [] : ['--delta-session', deltaSession]
  return [[process.execPath, 'scripts/check-kernel-review.ts', '--base', base, ...delta]]
}

/**
 * Pre-review format-equivalence check in the branch worktree. `true` ONLY when the CLI exits 0 and its JSON
 * verdict lists every touched kernel file as format-equivalent; anything else keeps the full review.
 */
export function allKernelFilesFormatEquivalent(
  job: KernelCheckJob,
  kernelFiles: readonly string[],
  { spawnSync, opts }: CheckDeps,
): boolean {
  const args = ['scripts/lib/kernel-format-equivalence.ts', '--base', KERNEL_REVIEW_BASE, '--json']
  const r = worktreeKernelCheck(job, [process.execPath, ...args, ...kernelFiles], {
    spawnSync,
    opts,
  })
  if (r.status !== 0) return false
  try {
    const verdict = JSON.parse(String(r.stdout ?? ''))
    const proven = new Set(Array.isArray(verdict?.formatEquivalent) ? verdict.formatEquivalent : [])
    return verdict.behavioral?.length === 0 && kernelFiles.every(f => proven.has(f))
  } catch {
    return false // unparseable verdict: fail closed into the full review
  }
}

/**
 * Pre-review `Kernel-move:` lane: `check-kernel-review.ts --base main --json` (the merge gate's own verdict) must exit
 * 0 with an AST-verified `kernelMove` (verifyKernelMoveGit: 0 violations, 0 demotions), a single-token ticket, and
 * every touched kernel file (bar the manifest) among the verified files. Returns the ticket, else `null`.
 */
export function verifiedKernelMoveTicket(
  job: KernelCheckJob,
  kernelFiles: readonly string[],
  { repoRoot, spawnSync, opts }: CheckDeps & { readonly repoRoot: string },
): string | null {
  // No `Kernel-move:` trailer on the branch: the checker could not take the move lane (no spawn).
  const moves = branchTrailerValues(repoRoot, job.branch, 'Kernel-move', { spawnSync })
  if (!moves?.length) return null
  const args = ['scripts/check-kernel-review.ts', '--base', KERNEL_REVIEW_BASE, '--json']
  const r = worktreeKernelCheck(job, [process.execPath, ...args], { spawnSync, opts })
  if (r.status !== 0) return null
  try {
    const v = JSON.parse(String(r.stdout ?? ''))
    const move = v?.kernelMove
    const verified = new Set(Array.isArray(move?.verifiedFiles) ? move.verifiedFiles : [])
    const clean = v.ok === true && v.violations?.length === 0 && !(v.kernelMoveFailures?.length > 0)
    const ticket =
      typeof move?.ticket === 'string' && /^[A-Za-z0-9][A-Za-z0-9._:/-]{2,80}$/.test(move.ticket)
    const covered = kernelFiles.every(f => f === KERNEL_MANIFEST_REL || verified.has(f))
    return clean && ticket && covered ? move.ticket : null
  } catch {
    return null // unparseable verdict: fail closed into the full review
  }
}

/**
 * Every touched kernel file is format- or emit-equivalent since the merge-base (the predicates the range gate itself exempts
 * from review), so the branch changes no kernel behaviour. Any doubt is `false`: the full review; no parser answer throws
 * (kernel-review-staleness.mts).
 */
export function onlyEquivalentKernelEdits(
  job: KernelCheckJob,
  kernelFiles: readonly string[],
  { repoRoot, spawnSync, opts }: CheckDeps & { readonly repoRoot: string },
): boolean {
  const git = (...args: string[]) => {
    const r = spawnSync('git', ['-C', repoRoot, ...args], { encoding: 'utf8' })
    return r.status === 0 ? String(r.stdout ?? '').trim() : ''
  }
  const base = git('merge-base', KERNEL_REVIEW_BASE, job.branch)
  const head = git('rev-parse', '--verify', `${job.branch}^{commit}`)
  if (!base || !head) return false
  const range = { repoRoot, base, head }
  return behaviouralKernelFiles(range, kernelFiles, poolOpPorts(opts.env)).length === 0
}

/** The one-line output tail a failure detail quotes. */
export const tail = (r: { readonly stdout?: unknown; readonly stderr?: unknown }): string =>
  `${r.stdout ?? ''}\n${r.stderr ?? ''}`
    .trim()
    .split('\n')
    .slice(-OUT_TAIL_LINES)
    .join(' | ')
    .slice(0, 600)

/**
 * One worktree checker child (`node scripts/...` in the branch worktree): offloaded to a pool remote when `local` is
 * disabled, else serialized under the host-wide `kernel-check` post-job lock (kernel-check-offload.mts). A routing miss
 * or frameless remote run is status null (a failed check); a spent capacity wait throws (`kernel-check-unplaced`).
 */
function worktreeKernelCheck(
  job: KernelCheckJob,
  argv: readonly string[],
  { spawnSync, opts }: CheckDeps,
) {
  return runKernelCheckResult({
    label: 'kernel-check',
    cwd: job.localWorktree,
    local: argv,
    remote: argv.slice(1),
    checker: 'worktree',
    pinLocal: null,
    // `--delta-session` proves its chain against the sessions this host recorded, so they travel with the check.
    stateFile: argv.includes('--delta-session')
      ? reviewerSessionsFile(opts.env ?? process.env)
      : null,
    timeoutMs: KERNEL_REVIEW_CHILD_TIMEOUT_MS,
    clock: wallClock,
    env: opts.env ?? process.env,
    runLocal: (a, cwd, bounds) => {
      const r = spawnSync(a[0], a.slice(1), { ...opts, cwd, ...bounds })
      // The spawn error (a timeout's ETIMEDOUT included) is named in the failed gate's detail.
      const stderr = [r.stderr, r.error?.message].filter(Boolean).join('\n')
      return { status: r.status ?? null, stdout: `${r.stdout ?? ''}`, stderr }
    },
    scheduler: spawnPoolScheduler,
    say: line => void process.stderr.write(`${line}\n`),
  })
}

/** The plain range gate of `job` as the host review commit runs it (kovo-dispatch-review-commit.mts). */
export function kernelRangeGate(job: KernelCheckJob, deps: CheckDeps) {
  const argv = buildKernelCheckCommands()[0]!
  return { label: argv.slice(1).join(' '), run: () => worktreeKernelCheck(job, argv, deps) }
}

/** Re-attach the branch worktree when it is absent (remote jobs pull back only the branch). */
export function ensureWorktree(
  job: KernelCheckJob & { readonly baseSha: string },
  {
    repoRoot,
    env,
    spawnSync,
    exists,
  }: {
    readonly repoRoot: string
    readonly env: Record<string, string | undefined>
    readonly spawnSync: SpawnFn
    readonly exists: (path: string) => boolean
  },
): boolean {
  if (job.localWorktree && exists(job.localWorktree)) return true
  const args = ['scripts/wt-new.sh', '--reuse', job.branch, job.localWorktree, job.baseSha]
  return (
    spawnSync('bash', args, { cwd: repoRoot, env: ensureKovoTmpEnv(env), encoding: 'utf8' })
      .status === 0
  )
}

/**
 * The post-review gates in the branch worktree; returns the first failure detail, or null when both pass. Each exit
 * is graded through check-kernel-review.ts's declared vocabulary (kernel-gate-verdict.mts): exit 1 is a red gate,
 * a usage (2) / git-read (3) / host fault throws KernelCheckFaultError (settled `kernel-check-fault`, never a pass).
 */
export function kernelGatesFailure(
  job: KernelCheckJob,
  { spawnSync, opts }: CheckDeps,
  deltaSession: string | null = null,
): string | null {
  for (const cmd of buildKernelCheckCommands(KERNEL_REVIEW_BASE, deltaSession)) {
    const r = worktreeKernelCheck(job, cmd, { spawnSync, opts })
    const failure = kernelGateFailure(cmd, r, tail(r))
    if (failure !== null) return failure
  }
  return null
}

/** argv (after `node`) of the chain module's `train-parity` child: the merge train's verdict on `special`. */
export function buildTrainParityArgv({
  worktree,
  special,
  base = KERNEL_REVIEW_BASE,
}: {
  worktree: string
  special: readonly string[]
  base?: string
}): string[] {
  return [
    TRAIN_PARITY_CLI,
    TRAIN_PARITY_CMD,
    '--root',
    worktree,
    '--base',
    base,
    '--special',
    special.join(','),
  ]
}

/** `{ note }` from the child's JSON verdict line, else null (the caller then reports the raw tail). */
function parityVerdictNote(stdout: unknown): string | null {
  const line =
    String(stdout ?? '')
      .trim()
      .split('\n')
      .pop() ?? ''
  if (!line.startsWith('{')) return null
  const note = JSON.parse(line)?.note
  return typeof note === 'string' && note ? note : null
}

/**
 * Merge-train parity for the reviewed head: null when `trainKernelReview()` passes on the exact train `special`
 * list, else `{ missing, note }` (`missing` = lane paths the verdict names; every lane path when it names none).
 * The lane is re-derived from the reviewed head's NET diff (`main...HEAD` in the branch worktree, the same
 * merge-base range the checker reads): a path a review / revision round reverted to its merge-base bytes is not
 * in that diff and needs no coverage, while any path with a non-zero net diff (including one a round added)
 * stays required. An unreadable diff fails closed with the pre-review lane as `missing`.
 */
export function trainParityGap(
  job: KernelCheckJob,
  kernelFiles: readonly string[],
  kernel: ReadonlySet<string>,
  { say, spawnSync, opts }: CheckDeps & { readonly say: (line: string) => void },
): { missing: readonly string[]; note: string } | null {
  const changed = branchChangedFiles(job.localWorktree, 'HEAD', { spawnSync })
  if (!changed)
    return {
      missing: kernelFiles,
      note: `cannot diff ${KERNEL_REVIEW_BASE}...HEAD for train parity`,
    }
  const lane = kernelLaneFilesTouched(changed, kernel)
  const netZero = kernelFiles.filter(f => !lane.includes(f))
  if (netZero.length)
    say(`[kovo-dispatch] KERNEL_REVIEW_NET_ZERO job=${job.stream} dropped=${netZero.join(',')}`)
  const special = lane.filter(isTrainSpecialPath)
  const argv = buildTrainParityArgv({ worktree: job.localWorktree, special })
  const r = spawnSync(process.execPath, argv, opts)
  if (r.status === 0) return null
  let note: string | null
  try {
    note = parityVerdictNote(r.stdout)
  } catch (err) {
    note = `unparseable verdict (${(err as Error | null)?.message ?? err})`
  }
  note ??= `${TRAIN_PARITY_CMD} exit=${r.status ?? 'signal'}: ${tail(r)}`
  const named = lane.filter(f => note.includes(f))
  return { missing: named.length ? named : lane.length ? lane : kernelFiles, note }
}
