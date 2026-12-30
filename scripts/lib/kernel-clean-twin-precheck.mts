/**
 * Pre-R3-05 fuzz pre-check, both directions of the kernel contract: the clean-twin fuzzer (0.0% FP), then the
 * TP-invariance + mirror-decoy fuzzer (`scripts/kernel-tp-invariance-fuzzer.mts`: no TP cell its shrink-only baseline
 * records as surviving may drop, no transformed clean twin may confirm). The first lane that fails ends the pre-check;
 * both share one runner (`fuzzLane`) and one outcome contract.
 *
 * Clean-twin lane: runs the branch worktree's own `scripts/kernel-clean-twin-fuzzer.mts` (so the
 * mutants replay through the BRANCH kernel) right before the dispatcher spawns an independent kernel reviewer. It runs
 * the `--fast` lane (every `CLEAN_TWIN_MUTATORS` mutator over the corpus seeds, the constructive bounded model checker's
 * families and the Tier-B axiom check); a confirming BMC cell or axiom edit arrives as a
 * `CLEAN_TWIN_FP {"bmc"|"tierB": <witness>}` line and rejects exactly like a confirming mutant.
 *
 * - exit 0: the lane passes (`<tag>_PASS` logged; the review proceeds once both lanes pass);
 * - exit 1 with >= 1 counterexample line (`CLEAN_TWIN_FP`; `MIRROR_DECOY_FP` / `FP_IDENTITY_MISS` / `TP_INVARIANCE_REGRESSION`): a
 *   structured rejection `{ detail, rejection }` — the counterexample lines persist to the canonical
 *   `review-rejects/` artifact (kernel-review-reject-log.mts) and feed the single author auto-revise round, so a
 *   standard clean-twin FP or TP drop never costs a 15–20 minute reviewer turn;
 * - any other exit / signal, or exit 1 without counterexamples (Node's uncaught-throw code): a fail-closed failure
 *   detail (`rejection: null`, no reviewer spawned, no auto-revise round spent).
 * A branch cut before a fuzzer landed has no script to run: logged `<tag>_SKIP`, that lane is skipped.
 * Each fuzzer is one worktree kernel check (kernel-check-offload.mts `runKernelCheck`, `checker: 'worktree'`): on a
 * host whose registry parks `local` it runs on a pool node, never here. A routing miss fails closed (no reviewer); a
 * spent capacity wait throws KernelCheckUnplacedError (via `kernelCheckResult`) so the caller settles it as the
 * infra fault `kernel-check-unplaced` (`settleKernelCheckUnplaced`), never as a kernel-review verdict.
 */
import type { spawnSync as nodeSpawnSync } from 'node:child_process'
import { existsSync } from 'node:fs'
import { join } from 'node:path'

import { kernelCheckResult, runKernelCheck } from './kernel-check-offload.mts'
import { persistReviewReject, reviewRejectsDir } from './kernel-review-reject-log.mts'
import type { WaitClock } from './post-job-placement.mts'
import type { SchedulerSpawn } from './post-job-remote-offload.mts'
import {
  boundRejection,
  KERNEL_REVIEW_REJECT,
  KERNEL_REVIEW_REJECT_EXCERPT_BYTES,
} from './kovo-dispatch-repair-brief.mts'

export const CLEAN_TWIN_FUZZER_REL = join('scripts', 'kernel-clean-twin-fuzzer.mts')
export const TP_INVARIANCE_FUZZER_REL = join('scripts', 'kernel-tp-invariance-fuzzer.mts')

/** One fuzzer the pre-check runs: its argv, its counterexample lines and how a rejection reads. */
interface FuzzLane {
  /** The dispatch-log tag stem (`<tag>_PASS` / `_SKIP` / `_FAILED` / `_REJECT`). */
  readonly tag: string
  readonly name: string
  readonly rel: string
  readonly args: readonly string[]
  /** The reject artifact's `reviewer`. */
  readonly model: string
  /** The stderr line prefixes that carry a counterexample. */
  readonly counterexamplePrefixes: readonly string[]
  /** Which stream ends with the fuzzer's summary line. */
  readonly summary: 'stdout' | 'stderr'
  /** What `n` counterexamples mean (completes `<name>: `). */
  readonly verdict: (n: number) => string
  readonly reproduce: string
}

const CLEAN_TWIN_LANE: FuzzLane = {
  tag: 'KERNEL_CLEAN_TWIN_FUZZ',
  name: 'clean-twin fuzzer',
  rel: CLEAN_TWIN_FUZZER_REL,
  args: ['--fast'],
  model: 'kernel-clean-twin-fuzzer',
  counterexamplePrefixes: ['CLEAN_TWIN_FP '],
  summary: 'stdout',
  verdict: n =>
    `${n} adversarial clean-twin mutant(s) confirmed through the branch kernel (0.0% FP contract broken).`,
  reproduce:
    `node ${CLEAN_TWIN_FUZZER_REL} --fast --json (full run: node scripts/kernel-clean-twin-scenario-fuzzer.mts --json; ` +
    `mutators: scripts/lib/clean-twin-mutator.mts, ` +
    `bounded model checker: scripts/lib/clean-twin-bmc.mts and its clean-twin-bmc-family-*.mts).`,
}

const TP_INVARIANCE_LANE: FuzzLane = {
  tag: 'KERNEL_TP_INVARIANCE_FUZZ',
  name: 'TP-invariance fuzzer',
  rel: TP_INVARIANCE_FUZZER_REL,
  args: [],
  model: 'kernel-tp-invariance-fuzzer',
  counterexamplePrefixes: ['MIRROR_DECOY_FP ', 'FP_IDENTITY_MISS ', 'TP_INVARIANCE_REGRESSION '],
  summary: 'stderr',
  verdict: n =>
    `${n} counterexample(s) through the branch kernel: MIRROR_DECOY_FP = a transformed clean twin confirmed ` +
    `and FP_IDENTITY_MISS = an untransformed one confirmed (0.0% FP contract broken), TP_INVARIANCE_REGRESSION = a TP cell the baseline records as surviving now drops.`,
  reproduce:
    `node ${TP_INVARIANCE_FUZZER_REL} (transforms: scripts/lib/tp-invariance-transforms*.mts; ` +
    `scripts/tp-invariance-baseline.json is shrink-only: fix the kernel, never re-record a drop).`,
}

export interface CleanTwinPrecheckJob {
  readonly stream: string
  readonly branch: string
  readonly localWorktree: string
}
export interface CleanTwinPrecheckDeps {
  readonly say: (line: string) => void
  readonly spawnSync: typeof nodeSpawnSync
  readonly env: NodeJS.ProcessEnv
  /** The branch head the fuzzers judged (the reject artifact's `head`). */
  readonly head: () => string | null
  /** The pool-scheduler wire (`spawnPoolScheduler` in production). */
  readonly scheduler: SchedulerSpawn
  /** The capacity-wait clock (`wallClock` in production). */
  readonly clock: WaitClock
  /** Each fuzzer's run timeout (KernelCheckSpec `timeoutMs`; `KERNEL_REVIEW_CHILD_TIMEOUT_MS` in production). */
  readonly timeoutMs: number
}
export interface CleanTwinPrecheckFailure {
  readonly detail: string
  readonly rejection: string | null
}

const tailOf = (s: string): string => s.trim().split('\n').slice(-3).join(' | ')

/**
 * `null` = both fuzzers clean (or absent on this branch); else the failure the review pass returns. Throws
 * KernelCheckUnplacedError when the pool's capacity wait ran out (no verdict exists; the caller settles it).
 */
export function cleanTwinFuzzPrecheck(
  job: CleanTwinPrecheckJob,
  deps: CleanTwinPrecheckDeps,
): CleanTwinPrecheckFailure | null {
  return fuzzLane(CLEAN_TWIN_LANE, job, deps) ?? fuzzLane(TP_INVARIANCE_LANE, job, deps)
}

/** One lane's verdict: `null` = passed or skipped, else the failure (module doc). */
function fuzzLane(
  lane: FuzzLane,
  job: CleanTwinPrecheckJob,
  deps: CleanTwinPrecheckDeps,
): CleanTwinPrecheckFailure | null {
  const tag = `[kovo-dispatch] ${lane.tag}`
  if (!existsSync(join(job.localWorktree, lane.rel))) {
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
    local: [process.execPath, lane.rel, ...lane.args],
    remote: [lane.rel, ...lane.args],
    checker: 'worktree',
    pinLocal: null,
    stateFile: null,
    timeoutMs: deps.timeoutMs,
    clock: deps.clock,
    env: deps.env,
    runLocal: (argv, cwd, bounds) => {
      const c = deps.spawnSync(argv[0]!, argv.slice(1), {
        cwd,
        env: deps.env,
        encoding: 'utf8',
        maxBuffer: 64 << 20,
        ...bounds,
      })
      child.error = c.error
      child.signal = c.signal
      return { status: c.status, stdout: String(c.stdout ?? ''), stderr: String(c.stderr ?? '') }
    },
    scheduler: deps.scheduler,
    say: deps.say,
  })
  if (run.where === 'unplaced' && run.cause === 'routing') {
    const detail = `${lane.name} not run (routing: ${run.reason}); failing closed`
    deps.say(`${tag}_FAILED job=${job.stream} ${detail}`)
    return { detail, rejection: null }
  }
  // A capacity miss throws KernelCheckUnplacedError here (the one shared unplaced → result fold).
  const r = { ...kernelCheckResult(run), ...child }
  const stdout = r.stdout
  const stderr = r.stderr
  if (r.status === 0) {
    deps.say(`${tag}_PASS job=${job.stream} ${tailOf(r[lane.summary])}`)
    return null
  }
  const counterexamples = stderr
    .split('\n')
    .filter(l => lane.counterexamplePrefixes.some(p => l.startsWith(p)))
  // Exit 1 is ALSO Node's code for an uncaught throw (fuzzer/kernel crash): only exit 1 that carries
  // >= 1 counterexample line is a rejection; a counterexample-free exit 1 fails closed as infra.
  if (r.status !== 1 || counterexamples.length === 0) {
    const why = r.error
      ? r.error.message
      : r.status === 1
        ? `exit=1 without ${lane.counterexamplePrefixes.map(p => p.trim()).join(' / ')} counterexamples`
        : `exit=${r.status ?? `signal:${r.signal ?? '?'}`}`
    const detail = `${lane.name} failed closed (${why}): ${tailOf(stderr || stdout)}`
    deps.say(`${tag}_FAILED job=${job.stream} ${detail}`)
    return { detail, rejection: null }
  }
  const rejection = [
    `${KERNEL_REVIEW_REJECT} pre-R3-05 ${lane.name}: ${lane.verdict(counterexamples.length)}`,
    `Reproduce: ${lane.reproduce}`,
    ...counterexamples,
  ].join('\n')
  deps.say(`${tag}_REJECT job=${job.stream} counterexamples=${counterexamples.length}`)
  const first = counterexamples[0] ?? tailOf(stderr)
  const detail = persistReviewReject(
    {
      stream: job.stream,
      branch: job.branch,
      head: deps.head(),
      reviewerModel: lane.model,
      detail: `${lane.name} rejected: ${first}`,
      excerpt: rejection,
      stdout: rejection,
      verdict: { kind: 'absent' },
    },
    deps.say,
    reviewRejectsDir(deps.env),
  )
  // The artifact keeps every counterexample; the author revision brief gets the bounded excerpt.
  const excerpt = boundRejection(rejection, bytes =>
    deps.say(
      `${tag}_EXCERPT_TRUNCATED job=${job.stream} bytes=${bytes} kept=${KERNEL_REVIEW_REJECT_EXCERPT_BYTES}`,
    ),
  )
  return { detail, rejection: excerpt }
}
