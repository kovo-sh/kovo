/**
 * The TP-invariance baseline of a reviewed branch: a passing reviewer may add a `side: "tp"` parity corpus case, whose cells
 * `scripts/tp-invariance-baseline.json` does not record yet. The host records them (`--update-baseline`) and commits that one
 * file before its review commit. The fuzzer refuses to record a dropped cell, so a refresh never hides a lost real catch.
 */
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { kernelCheckResult } from './kernel-check-offload.mts'
import { TP_INVARIANCE_FUZZER_REL } from './kernel-clean-twin-precheck.mts'
import { KernelCheckFaultError } from './kernel-gate-verdict.mts'
import { tail } from './kovo-dispatch-kernel-review-gates.mts'
import type { HeadMoved, ReviewPassDeps } from './kovo-dispatch-kernel-review-guards.mts'
import { KERNEL_REVIEW_BASE } from './kovo-dispatch-kernel-review-lane.mts'
import type { KernelReviewJob } from './kovo-dispatch-kernel-review-session.mts'
import { CORPUS_DIR_REL } from './kovo-dispatch-review-commit.mts'
import { gateVerdict, verdictExits } from './merge-infra-verdict.mts'
import { KERNEL_REVIEW_CHILD_TIMEOUT_MS } from './merge-train-kernel-review.mts'
import { newPoolJobId } from './pool-critical-waiter.mts'
import { offloadWithCapacityWait } from './post-job-capacity-wait.mts'
import { wallClock } from './post-job-placement.mts'
import { runOffloadedPostJobCommand, spawnPoolScheduler } from './post-job-remote-offload.mts'

const TP_BASELINE_REL = 'scripts/tp-invariance-baseline.json'
/** The fuzzer's exits: 0 written, 1 refused; 2 (incomplete run) and any host fault name no verdict. */
const UPDATE_EXITS = verdictExits({ 0: 'written', 1: 'refused' } as const)

/**
 * Refresh and commit the baseline when the branch adds a TP corpus case; null when it is current (no case added, or nothing
 * changed: no commit), else why the pass fails closed. The commit is attested through `headMoved`, like the review commit.
 * Throws KernelCheckFaultError / KernelCheckUnplacedError when the fuzzer reached no verdict (the chain settles both).
 */
export function refreshTpBaseline(
  job: KernelReviewJob,
  passDeps: ReviewPassDeps,
  headMoved: HeadMoved,
): string | null {
  const { say, spawnSync, opts, reviewer } = passDeps
  const cwd = job.localWorktree
  const env = opts.env ?? process.env
  const git = (...args: string[]) =>
    spawnSync('git', ['-C', cwd, ...args], { env, encoding: 'utf8', maxBuffer: 64 << 20 })
  // --no-renames: a renamed case has a new id, so its baseline cells are new too.
  const range = ['--no-renames', '--diff-filter=A', `${KERNEL_REVIEW_BASE}...HEAD`]
  const diff = git('diff', '--name-only', '-z', ...range, '--', `${CORPUS_DIR_REL}/*.json`)
  if (diff.status !== 0) return `cannot list the added parity corpus cases: ${tail(diff)}`
  const added = String(diff.stdout).split('\0').filter(Boolean)
  try {
    const isTp = (f: string) => JSON.parse(readFileSync(join(cwd, f), 'utf8'))?.side === 'tp'
    if (!added.some(isTp)) return null
  } catch (err) {
    return `cannot read the added parity corpus cases: ${(err as Error).message}`
  }
  // The fuzzer reads the working tree: an uncommitted case would leave cells in the baseline that no commit explains.
  const status = git('status', '--porcelain', '--untracked-files=all')
  if (status.status !== 0 || String(status.stdout).trim())
    return `uncommitted path(s) before the TP-invariance baseline refresh: ${tail(status)}`

  const args = [TP_INVARIANCE_FUZZER_REL, '--update-baseline']
  const label = `node ${args.join(' ')}`
  const placed = {
    label: 'tp-invariance-baseline',
    jobKind: 'merge-train-check',
    cwd,
    env,
    timeoutMs: KERNEL_REVIEW_CHILD_TIMEOUT_MS,
    clock: wallClock,
    say,
  }
  const jobId = newPoolJobId()
  const run = kernelCheckResult(
    offloadWithCapacityWait(placed, wait =>
      runOffloadedPostJobCommand({
        ...placed,
        wait,
        jobId,
        argv: [process.execPath, ...args],
        writes: [TP_BASELINE_REL],
        requiredCap: null,
        runLocal: argv => {
          const bounds = { timeout: placed.timeoutMs, killSignal: 'SIGKILL' } as const
          const r = spawnSync(argv[0]!, argv.slice(1), { ...opts, cwd, ...bounds })
          const stderr = [r.stderr, r.error?.message].filter(Boolean).join('\n')
          return { status: r.status, stdout: String(r.stdout ?? ''), stderr }
        },
        scheduler: spawnPoolScheduler,
      }),
    ),
  )
  if (run.status === null) return `${label} exit=signal: ${tail(run)}`
  const verdict = gateVerdict(run.status, label, UPDATE_EXITS)
  if (verdict.kind === 'inconclusive')
    throw new KernelCheckFaultError(`${verdict.detail}: ${tail(run)}`)
  if (verdict.value === 'refused') {
    const why = run.stderr.split('\n').find(l => l.includes('baseline not written:'))
    return `${label} exit=1: ${why ?? tail(run)}`
  }

  const changed = git('diff', '--quiet', 'HEAD', '--', TP_BASELINE_REL)
  if (changed.status === 0) return null
  if (changed.status !== 1) return `cannot diff ${TP_BASELINE_REL}: ${tail(changed)}`
  const subject = 'chore(tp-invariance): refresh the baseline for the new TP corpus case'
  const trailer = `Author-model: ${reviewer.model}`
  const commit = git('commit', '-q', '-m', subject, '-m', trailer, '--', TP_BASELINE_REL)
  if (commit.status !== 0) return `git commit ${TP_BASELINE_REL}: ${tail(commit)}`
  const moved = headMoved(passDeps.attestedHead)
  if (moved) return `TP-invariance baseline commit failed attestation: ${moved}`
  const sha = passDeps.attestedHead?.slice(0, 12)
  say(`[kovo-dispatch] KERNEL_REVIEW_TP_BASELINE_REFRESHED job=${job.stream} sha=${sha}`)
  return null
}
