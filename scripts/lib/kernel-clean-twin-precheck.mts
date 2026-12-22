/**
 * Pre-R3-05 clean-twin fuzz pre-check: runs the branch worktree's own `scripts/kernel-clean-twin-fuzzer.mts` (so the
 * mutants replay through the BRANCH kernel) right before the dispatcher spawns an independent kernel reviewer. It runs
 * the `--fast` lane (every `CLEAN_TWIN_MUTATORS` mutator over the corpus causal seeds, the exhaustive 1,024-cell
 * relational model checker, and the fuzzer's default 10,000 seeded property worlds of 1–3 stacked mutators); a
 * confirming model cell or world arrives as a `CLEAN_TWIN_FP {"model"|"property": <shrunk witness>}` line and rejects
 * exactly like a confirming mutant. `--worlds` is left at the fuzzer's 10,000 default, never passed: a branch cut
 * before the flag landed still runs (an unknown flag would fail it closed as exit 2).
 *
 * - exit 0: `null` (the review proceeds; `KERNEL_CLEAN_TWIN_FUZZ_PASS` logged);
 * - exit 1 with >= 1 `CLEAN_TWIN_FP` line: a structured rejection `{ detail, rejection }` — the counterexample lines persist to the canonical
 *   `review-rejects/` artifact (kernel-review-reject-log.mts) and feed the single author auto-revise round, so a
 *   standard clean-twin FP never costs a 15–20 minute reviewer turn;
 * - any other exit / signal, or exit 1 without counterexamples (Node's uncaught-throw code): a fail-closed failure
 *   detail (`rejection: null`, no reviewer spawned, no auto-revise round spent).
 * A branch cut before the fuzzer landed has no script to run: logged `KERNEL_CLEAN_TWIN_FUZZ_SKIP`, review proceeds.
 * The fuzzer is one worktree kernel check (kernel-check-offload.mts `runKernelCheck`, `checker: 'worktree'`): on a
 * host whose registry parks `local` it runs on a pool node, never here. A routing miss fails closed (no reviewer); a
 * spent capacity wait throws KernelCheckUnplacedError (via `kernelCheckResult`) so the caller settles it as the
 * infra fault `kernel-check-unplaced` (`settleKernelCheckUnplaced`), never as a kernel-review verdict.
 */
import type { spawnSync as nodeSpawnSync } from 'node:child_process'
import { existsSync } from 'node:fs'
import { join } from 'node:path'

import { kernelCheckResult, runKernelCheck } from './kernel-check-offload.mts'
import { persistReviewReject, reviewRejectsDir } from './kernel-review-reject-log.mts'
import { KERNEL_REVIEW_CHILD_TIMEOUT_MS } from './merge-train-kernel-review.mts'
import type { WaitClock } from './post-job-placement.mts'
import type { SchedulerSpawn } from './post-job-remote-offload.mts'
import { KERNEL_REVIEW_REJECT } from './kovo-dispatch-repair-brief.mts'

export const CLEAN_TWIN_FUZZER_REL = join('scripts', 'kernel-clean-twin-fuzzer.mts')
/** The fuzzer argv after the script (its `--worlds` default is the 10,000-world lane). */
const FUZZER_ARGS = ['--fast'] as const
const FUZZER_MODEL_LABEL = 'kernel-clean-twin-fuzzer'
const FP_LINE_PREFIX = 'CLEAN_TWIN_FP '

export interface CleanTwinPrecheckJob {
  readonly stream: string
  readonly branch: string
  readonly localWorktree: string
}
export interface CleanTwinPrecheckDeps {
  readonly say: (line: string) => void
  readonly spawnSync: typeof nodeSpawnSync
  readonly env: NodeJS.ProcessEnv
  /** The branch head the fuzzer judged (the reject artifact's `head`). */
  readonly head: () => string | null
  /** The pool-scheduler wire (`spawnPoolScheduler` in production). */
  readonly scheduler: SchedulerSpawn
  /** The capacity-wait clock (`wallClock` in production). */
  readonly clock: WaitClock
}
export interface CleanTwinPrecheckFailure {
  readonly detail: string
  readonly rejection: string | null
}

const tailOf = (s: string): string => s.trim().split('\n').slice(-3).join(' | ')

/**
 * `null` = clean (or no fuzzer on this branch); else the failure the review pass returns. Throws
 * KernelCheckUnplacedError when the pool's capacity wait ran out (no verdict exists; the caller settles it).
 */
export function cleanTwinFuzzPrecheck(
  job: CleanTwinPrecheckJob,
  deps: CleanTwinPrecheckDeps,
): CleanTwinPrecheckFailure | null {
  const tag = `[kovo-dispatch] KERNEL_CLEAN_TWIN_FUZZ`
  if (!existsSync(join(job.localWorktree, CLEAN_TWIN_FUZZER_REL))) {
    deps.say(`${tag}_SKIP job=${job.stream} reason=fuzzer_absent_on_branch`)
    return null
  }
  // The local child's spawn error / signal (a remote run reports neither: its status carries the outcome).
  const child: { error: Error | undefined; signal: NodeJS.Signals | null } = {
    error: undefined,
    signal: null,
  }
  const run = runKernelCheck({
    label: 'kernel-check',
    cwd: job.localWorktree,
    local: [process.execPath, CLEAN_TWIN_FUZZER_REL, ...FUZZER_ARGS],
    remote: [CLEAN_TWIN_FUZZER_REL, ...FUZZER_ARGS],
    checker: 'worktree',
    pinLocal: null,
    timeoutMs: KERNEL_REVIEW_CHILD_TIMEOUT_MS,
    clock: deps.clock,
    env: deps.env,
    runLocal: (argv, cwd) => {
      const c = deps.spawnSync(argv[0]!, argv.slice(1), {
        cwd,
        env: deps.env,
        encoding: 'utf8',
        maxBuffer: 64 << 20,
      })
      child.error = c.error
      child.signal = c.signal
      return { status: c.status, stdout: String(c.stdout ?? ''), stderr: String(c.stderr ?? '') }
    },
    scheduler: deps.scheduler,
    say: deps.say,
  })
  if (run.where === 'unplaced' && run.cause === 'routing') {
    const detail = `clean-twin fuzzer not run (routing: ${run.reason}); failing closed`
    deps.say(`${tag}_FAILED job=${job.stream} ${detail}`)
    return { detail, rejection: null }
  }
  // A capacity miss throws KernelCheckUnplacedError here (the one shared unplaced → result fold).
  const r = { ...kernelCheckResult(run), ...child }
  const stdout = r.stdout
  const stderr = r.stderr
  if (r.status === 0) {
    deps.say(`${tag}_PASS job=${job.stream} ${tailOf(stdout)}`)
    return null
  }
  const counterexamples = stderr.split('\n').filter(l => l.startsWith(FP_LINE_PREFIX))
  // Exit 1 is ALSO Node's code for an uncaught throw (fuzzer/kernel crash): only exit 1 that carries
  // >= 1 `CLEAN_TWIN_FP` counterexample is a rejection; a counterexample-free exit 1 fails closed as infra.
  if (r.status !== 1 || counterexamples.length === 0) {
    const why = r.error
      ? r.error.message
      : r.status === 1
        ? 'exit=1 without CLEAN_TWIN_FP counterexamples'
        : `exit=${r.status ?? `signal:${r.signal ?? '?'}`}`
    const detail = `clean-twin fuzzer failed closed (${why}): ${tailOf(stderr || stdout)}`
    deps.say(`${tag}_FAILED job=${job.stream} ${detail}`)
    return { detail, rejection: null }
  }
  const rejection = [
    `${KERNEL_REVIEW_REJECT} pre-R3-05 clean-twin fuzzer: ${counterexamples.length} adversarial clean-twin mutant(s) ` +
      `confirmed through the branch kernel (0.0% FP contract broken).`,
    `Reproduce: node ${CLEAN_TWIN_FUZZER_REL} --fast --json (full run: node scripts/kernel-clean-twin-scenario-fuzzer.mts --json; ` +
      `mutators: scripts/lib/clean-twin-mutator.mts, ` +
      `model checker: scripts/lib/clean-twin-model-checker.mts).`,
    ...counterexamples,
  ].join('\n')
  deps.say(`${tag}_REJECT job=${job.stream} counterexamples=${counterexamples.length}`)
  const first = counterexamples[0] ?? tailOf(stderr)
  const detail = persistReviewReject(
    {
      stream: job.stream,
      branch: job.branch,
      head: deps.head(),
      reviewerModel: FUZZER_MODEL_LABEL,
      detail: `clean-twin fuzzer rejected: ${first}`,
      excerpt: rejection,
      stdout: rejection,
      verdict: { kind: 'absent' },
    },
    deps.say,
    reviewRejectsDir(deps.env),
  )
  return { detail, rejection }
}
