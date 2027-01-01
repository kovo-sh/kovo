/**
 * The steps of one kernel review in kovo-dispatch job-done, side by side: the review chain starts at once, and the checks
 * that used to run before it (the kernel fast guard, the clean-twin and true-positive fuzzers) run beside it.
 *
 * The chain is synchronous from end to end (every session, gate and git step blocks its process), so whoever may cancel it
 * must be another process. `startKernelReview` runs it as a child (`--review-child`) that leads its own process group:
 *   - before a reviewer session the child names the head it reviews (`session`) and this process starts the fuzzers on a
 *     scratch checkout of exactly that commit (`--fuzz-child`), never on the worktree a session may be editing;
 *   - after the session, before it judges, records or attests anything, the child asks for that verdict (`settle`) and
 *     blocks until it has it: no review passes, and no memo or reviewer ledger is written, before the fuzzers did;
 *   - a fuzzer counterexample while the session still runs ends the child's group, and a new child starts with that
 *     verdict in hand: the chain then does with it what it always did (one author revision, else a failed review);
 *   - a fuzzer without a verdict (a crash, no room in the pool) cancels nothing, and the review fails closed on it;
 *   - before an author session repairs a rejection, the child asks what else is red on that head (`repair`), and its brief
 *     names that too. From then on no check of the replaced head decides anything (`StepDeps.onRepair`).
 * The guard and the pre-enqueue check are the caller's (kovo-dispatch-kernel-overlap.mts): it `cancel`s the run when one of
 * them failed for good. That ends a session that still runs. One that asked for the fuzzers' verdict has given its own, and
 * is never thrown away: the chain first records it, repairs it, or starts another session (which is then ended).
 * A review that is not run beside a pre-enqueue check (`--hold`) keeps the serial order: `serialReviewChecks`.
 *
 * Wire: the child reads `ReviewChildInput` from a file and writes `ReviewChildOutput` to another; events go up fd 3 and
 * verdicts come down stdin, one JSON line each; its log lines are stderr. A closed stdin (this process died) is a failure.
 *
 * `KERNEL_REVIEW_STEP job=<s> step=<step> ms=<n> start=<iso> end=<iso>` is the one line per step for other programs.
 */
import { type ChildProcess, spawn, spawnSync } from 'node:child_process'
import {
  existsSync,
  mkdtempSync,
  readFileSync,
  readSync,
  realpathSync,
  rmSync,
  writeFileSync,
  writeSync,
} from 'node:fs'
import { join } from 'node:path'
import { createInterface } from 'node:readline'
import type { Readable } from 'node:stream'
import { fileURLToPath } from 'node:url'
import { pipedChildExit } from './exit-settled-spawn.mts'
import { KernelCheckUnplacedError } from './kernel-check-offload.mts'
import {
  type CleanTwinPrecheckFailure,
  type CleanTwinPrecheckJob,
  cleanTwinFuzzPrecheck,
} from './kernel-clean-twin-precheck.mts'
import { REMOTE_RESCUE_GRACE_MS } from './kovo-dispatch-timeout-rescue.mjs'
import { resolveKovoTmpDir } from './kovo-tmpdir.mjs'
import { exitStatus } from './merge-infra-verdict.mts'
import { KERNEL_REVIEW_CHILD_TIMEOUT_MS } from './merge-train-kernel-review.mts'
import { readLeaseSnapshot } from './pool-leases.mjs'
import { wallClock } from './post-job-placement.mts'
import { spawnPoolScheduler } from './post-job-remote-offload.mts'
import type { PreEnqueueFailure } from './pre-enqueue-check.mts'
import { ProcessGroupSet, reapGroup } from './process-group-reaper.mts'
import { besideReviewReceiptLines, preReviewReceiptLines } from './r305-review-receipt.mts'
import {
  dropScratchWorktreesOf,
  formatWorktreeAddFailure,
  withScratchWorktree,
} from './with-scratch-worktree.mts'

type Env = NodeJS.ProcessEnv
type Say = (line: string) => void
type Git = (
  cwd: string,
  args: string[],
  timeout?: number,
) => { code: number; stdout: string; stderr: string }

/** `wait` = for a node that may run the session of `review` or `repair`; `repro` = this host re-runs its findings. */
export type KernelReviewStep = 'guard' | 'fuzz' | 'wait' | 'review' | 'repro' | 'repair'

/** The one line of a finished step (`note`: more `key=value` fields). */
export function sayKernelStep(
  say: Say,
  job: string,
  step: KernelReviewStep,
  startedAt: number,
  note = '',
  endedAt = Date.now(),
): void {
  const at = `start=${new Date(startedAt).toISOString()} end=${new Date(endedAt).toISOString()}`
  const more = note ? ` ${note}` : ''
  say(
    `[kovo-dispatch] KERNEL_REVIEW_STEP job=${job} step=${step} ms=${endedAt - startedAt} ${at}${more}`,
  )
}

// --- The checks of a reviewer session, as the chain sees them ------------------------------------------------------

/** The checks that must pass on the head a session reviews; each failure is what the review pass returns. */
export interface ReviewChecks {
  /** Before the session on `head`: a failure that is already known, else null (passed, or running beside it). */
  begin(head: string | null): CleanTwinPrecheckFailure | null
  /** What the reviewer's brief says about them. */
  receipt(head: string | null): string[]
  /** After the session, before anything is made of it: the verdict on `begin`'s head (null: passed). */
  settle(): CleanTwinPrecheckFailure | null
  /** Right before an author session repairs a rejected head: the other failure known of it, for the same brief. */
  repairing(): PreEnqueueFailure | null
}
interface ReviewChecksDeps {
  readonly say: Say
  readonly spawnSync: typeof spawnSync
  readonly env: Env
  readonly base: string
}
export type ReviewChecksOf = (job: CleanTwinPrecheckJob, deps: ReviewChecksDeps) => ReviewChecks

/** Both fuzzers on `job.localWorktree`. A spent pool capacity wait throws KernelCheckUnplacedError. */
function fuzzHead(
  job: CleanTwinPrecheckJob,
  head: string | null,
  deps: Pick<ReviewChecksDeps, 'say' | 'spawnSync' | 'env'>,
): CleanTwinPrecheckFailure | null {
  return cleanTwinFuzzPrecheck(job, {
    ...deps,
    head: () => head,
    clock: wallClock,
    scheduler: spawnPoolScheduler,
    timeoutMs: KERNEL_REVIEW_CHILD_TIMEOUT_MS,
  })
}

/** Everything before the session, in the chain's own process. */
export const serialReviewChecks: ReviewChecksOf = (job, deps) => ({
  begin: head => {
    const startedAt = Date.now()
    try {
      return fuzzHead(job, head, deps)
    } finally {
      sayKernelStep(deps.say, job.stream, 'fuzz', startedAt)
    }
  },
  receipt: head => {
    const { base, env, spawnSync } = deps
    const at = { worktree: job.localWorktree, base, env, spawnSync }
    return preReviewReceiptLines({ ...at, head: head ?? job.branch })
  },
  settle: () => null,
  repairing: () => null,
})

type FuzzVerdict =
  | { readonly kind: 'pass' }
  | ({ readonly kind: 'failed' } & CleanTwinPrecheckFailure)
  /** The pool had no room for a fuzzer within its wait: no verdict exists. */
  | { readonly kind: 'unplaced'; readonly reason: string }

/** The verdict as the chain's serial check returns it. */
function verdictFailure(v: FuzzVerdict): CleanTwinPrecheckFailure | null {
  switch (v.kind) {
    case 'pass':
      return null
    case 'failed':
      return { detail: v.detail, rejection: v.rejection }
    case 'unplaced':
      throw new KernelCheckUnplacedError(v.reason)
    default:
      return assertNever(v)
  }
}

function assertNever(x: never): never {
  throw new Error(`kernel review steps: unhandled variant ${JSON.stringify(x)}`)
}

type ReviewEvent =
  | {
      readonly kind: 'session'
      readonly head: string
      readonly revisionsUsed: number
      /** No uncommitted edit before the session: whatever a cancelled one leaves is its own. */
      readonly clean: boolean
    }
  | { readonly kind: 'settle'; readonly head: string }
  | { readonly kind: 'repair' }
const EVENT_FD = 3
const emit = (event: ReviewEvent) => void writeSync(EVENT_FD, `${JSON.stringify(event)}\n`)

/** One line of this process's stdin; the whole process waits for it. Null at its end. */
function readAnswer(): string | null {
  const byte = Buffer.alloc(1)
  const line: number[] = []
  while (readSync(0, byte, 0, 1, null) === 1) {
    if (byte[0] === 0x0a) return Buffer.from(line).toString('utf8')
    line.push(byte[0]!)
  }
  return null
}

/** The chain's side of the wire; `known` = the failures that already ended a session, by head. */
const besideReviewChecks =
  (known: Readonly<Record<string, FuzzVerdict>>): ReviewChecksOf =>
  (job, { spawnSync, env }) => {
    let running: string | null = null
    const isClean = () => {
      const at = { cwd: job.localWorktree, env, encoding: 'utf8' } as const
      const status = spawnSync('git', ['status', '--porcelain'], at)
      return status.status === 0 && !status.stdout
    }
    return {
      begin: head => {
        if (!head) return { detail: `cannot resolve ${job.branch}`, rejection: null }
        const failed = known[head]
        if (failed) return verdictFailure(failed)
        const { kernelReviewRevisionsUsed = 0 } = job as ReviewJobState
        // Asked here: the session starts right after, and may write before the dispatcher could look.
        const clean = isClean()
        emit({ kind: 'session', head, revisionsUsed: kernelReviewRevisionsUsed, clean })
        running = head
        return null
      },
      receipt: head => besideReviewReceiptLines(job.localWorktree, head ?? job.branch),
      settle: () => {
        if (running === null) return null
        emit({ kind: 'settle', head: running })
        running = null
        const answer = readAnswer()
        if (answer === null)
          return { detail: 'the dispatcher ended before the fuzzers did', rejection: null }
        return verdictFailure(JSON.parse(answer) as FuzzVerdict)
      },
      repairing: () => {
        emit({ kind: 'repair' })
        const answer = readAnswer()
        if (answer === null) throw new Error('the dispatcher ended before the repair')
        return JSON.parse(answer) as PreEnqueueFailure | null
      },
    }
  }

// --- The dispatcher's side -----------------------------------------------------------------------------------------

/** What the chain records on the job for a later run of it. */
interface ReviewJobState {
  kernelReviewRevisionsUsed?: number
  kernelReviewCounterexampleRepairHead?: string
}
export type StepJob = CleanTwinPrecheckJob & ReviewJobState
type ReviewResult = { ok: boolean; detail?: string; head?: string | null }
interface ReviewChildInput {
  readonly job: StepJob
  readonly repoRoot: string
  readonly known: Readonly<Record<string, FuzzVerdict>>
}
interface ReviewChildOutput {
  readonly review: ReviewResult
  readonly state: ReviewJobState
}
/** A started step: its result, and the way to end it early (resolves once nothing of it runs any more). */
export interface StepRun<T> {
  readonly done: Promise<T>
  cancel(why: string): Promise<void>
}
export interface ReviewRun {
  readonly done: Promise<ReviewResult>
  /**
   * End the running session (true: nothing of the review runs any more). False: a session had given its verdict, and `done`
   * carries what the chain made of it, or an author session repairs it now.
   */
  cancel(why: string): Promise<boolean>
}
export interface StepDeps {
  readonly repoRoot: string
  readonly env: Env
  readonly say: Say
  readonly git: Git
  /** The row detail of a failed review. */
  readonly reviewFailureDetail: string
  /** An author session replaces the reviewed head now; returns what else is known to fail on it. */
  readonly onRepair: () => PreEnqueueFailure | null
}

const SELF = fileURLToPath(import.meta.url)
const REVIEW_CHILD_FLAG = '--review-child'
const FUZZ_CHILD_FLAG = '--fuzz-child'
const STDERR_TAIL_LINES = 6

/**
 * Run node on `argv` and resolve with the JSON it prints; its stderr lines go to `say`. A failing child rejects with its
 * last lines. A child given to `onChild` leads its own process group, so its owner's kill also reaches its children.
 */
export async function runJsonChild<T>(
  what: string,
  argv: readonly string[],
  o: {
    readonly cwd: string
    readonly env: Env
    readonly say: Say
    readonly onChild?: ((c: ChildProcess) => void) | undefined
  },
): Promise<T> {
  const child = spawn(process.execPath, argv, {
    cwd: o.cwd,
    env: o.env,
    stdio: ['ignore', 'pipe', 'pipe'],
    detached: o.onChild !== undefined,
  })
  o.onChild?.(child)
  let out = ''
  child.stdout.setEncoding('utf8').on('data', (c: string) => (out += c))
  await childEnd(what, child, o.say)
  try {
    return JSON.parse(out) as T
  } catch (e) {
    throw new Error(`${what}: unparseable child result (${e})`, { cause: e })
  }
}

/** Relay a child's stderr lines until it ends; anything but exit 0 rejects. */
async function childEnd(what: string, child: ChildProcess, say: Say): Promise<void> {
  const last: string[] = []
  let pending = ''
  const line = (l: string) => {
    if (!l.trim()) return
    last.push(l)
    if (last.length > STDERR_TAIL_LINES) last.shift()
    say(l)
  }
  child.stderr!.setEncoding('utf8').on('data', (c: string) => {
    const lines = `${pending}${c}`.split('\n')
    pending = lines.pop() ?? ''
    lines.forEach(line)
  })
  const exit = await pipedChildExit(child)
  line(pending)
  if (exitStatus(exit) !== 0)
    throw new Error(`${what} failed (exit=${exitStatus(exit)}: ${last.join(' | ')})`)
}

/** The children of one step, each the leader of its own process group. */
export class StepChildren {
  // A cancelled remote session is ended over ssh: its scheduler gets as long as the rescue takes.
  readonly #groups = new ProcessGroupSet(REMOTE_RESCUE_GRACE_MS)
  readonly #pids: number[] = []

  track(child: ChildProcess): void {
    this.#groups.track(child)
    if (child.pid) this.#pids.push(child.pid)
  }

  /** End every group that still runs. */
  reapAll(): Promise<void> {
    return this.#groups.reapAll()
  }

  /**
   * Undo what the killed children could not: their scratch checkouts go, and the lease ledger drops the machines of
   * owners that are gone (it does so on every read). Only after `reapAll`.
   */
  clearAfterKill(at: Pick<StepDeps, 'repoRoot' | 'env' | 'say' | 'git'>): void {
    try {
      dropScratchWorktreesOf(this.#pids, at)
      readLeaseSnapshot({ env: at.env })
    } catch (err) {
      at.say(`[kovo-dispatch] KERNEL_REVIEW_STEP_CLEANUP_FAILED ${(err as Error).message}`)
    }
  }

  /** End every live group when this process does: they are no part of the group its own caller kills. */
  endWithThisProcess(): () => void {
    return endWithThisProcess(this.#groups)
  }
}

function endWithThisProcess(groups: ProcessGroupSet): () => void {
  const onExit = () => groups.signalAll('SIGTERM')
  const onTerm = () => process.exit(143)
  const onInt = () => process.exit(130)
  process.on('exit', onExit).on('SIGTERM', onTerm).on('SIGINT', onInt)
  return () => void process.off('exit', onExit).off('SIGTERM', onTerm).off('SIGINT', onInt)
}

/**
 * A child step that can be cancelled: `start` hands its child to `onChild`. A cancelled one rejects and leaves no process,
 * checkout or lease; cancelling an ended one does nothing. `name` = the step in its `<name>_CANCELLED` line.
 */
export function startStep<T>(
  name: string,
  job: string,
  start: (onChild: (c: ChildProcess) => void) => Promise<T>,
  at: Pick<StepDeps, 'repoRoot' | 'env' | 'say' | 'git'>,
): StepRun<T> {
  const children = new StepChildren()
  const release = children.endWithThisProcess()
  let live = true
  const done = start(c => children.track(c)).finally(() => {
    live = false
    release()
  })
  return {
    done,
    cancel: async why => {
      if (!live) return
      at.say(`[kovo-dispatch] ${name}_CANCELLED job=${job} why=${why}`)
      await children.reapAll()
      await done.catch(() => undefined) // killed: its exit is no verdict
      children.clearAfterKill(at)
    },
  }
}

/** Start the job-done review of `job` (module doc). The chain's bookkeeping lands on `job`, as if it ran in here. */
export function startKernelReview(job: StepJob, deps: StepDeps): ReviewRun {
  const { repoRoot, env, say, git, reviewFailureDetail, onRepair } = deps
  const what = `kernel review of ${job.stream}`
  const groups = new StepChildren()
  const fuzzers = new Map<string, Promise<FuzzVerdict>>()
  const known: Record<string, FuzzVerdict> = {}
  let session: { head: string; startedAt: number; clean: boolean } | null = null
  let cancelled = false
  let ended = false
  /** The last session gave its verdict (or a fuzzer refuted its head), and no new one has started. */
  let judged = false
  let onNext: (next: 'session' | 'repair') => void = () => {}

  const fuzzerOf = (head: string): Promise<FuzzVerdict> => {
    const running = fuzzers.get(head)
    if (running) return running
    const startedAt = Date.now()
    const { stream, branch, localWorktree } = job
    const input = JSON.stringify({ job: { stream, branch, localWorktree }, repoRoot, head })
    const verdict = runJsonChild<FuzzVerdict>(
      `fuzzers of ${stream}`,
      [SELF, FUZZ_CHILD_FLAG, input],
      { cwd: repoRoot, env, say: l => cancelled || say(l), onChild: c => groups.track(c) },
    ).catch(
      (e: Error): FuzzVerdict => ({ kind: 'failed', detail: e.message, rejection: null }), // no verdict: fail closed
    )
    const told = verdict.then(v => {
      const end = cancelled ? 'cancelled' : v.kind
      sayKernelStep(say, stream, 'fuzz', startedAt, `head=${head.slice(0, 12)} outcome=${end}`)
      return v
    })
    fuzzers.set(head, told)
    return told
  }

  /** The ended session's uncommitted edits go (a repair needs a clean worktree); a commit is never dropped. */
  const endSession = (why: string): string | null => {
    if (!session) return null
    const { head, startedAt, clean } = session
    session = null
    sayKernelStep(say, job.stream, 'review', startedAt, `outcome=cancelled why=${why}`)
    if (clean && git(job.localWorktree, ['status', '--porcelain']).stdout) {
      git(job.localWorktree, ['reset', '--quiet', '--hard'])
      git(job.localWorktree, ['clean', '-fdq'])
    }
    const at = git(repoRoot, ['rev-parse', '--verify', `refs/heads/${job.branch}^{commit}`])
    return at.stdout === head ? null : `branch moved during the cancelled review of ${head}`
  }

  /** One child: its result, or null when a fuzzer's counterexample ended it. */
  const attempt = async (): Promise<ReviewResult | null> => {
    const dir = mkdtempSync(join(resolveKovoTmpDir(env), 'kovo-kernel-review-run-'))
    const [input, output] = [join(dir, 'input.json'), join(dir, 'output.json')]
    try {
      writeFileSync(input, JSON.stringify({ job, repoRoot, known } satisfies ReviewChildInput))
      const child = spawn(process.execPath, [SELF, REVIEW_CHILD_FLAG, input, output], {
        cwd: repoRoot,
        env,
        stdio: ['pipe', 'inherit', 'pipe', 'pipe'],
        detached: true,
      })
      groups.track(child)
      let gone = false
      let refuted = false
      let asked: string | null = null
      child.stdin!.on('error', () => (gone = true)) // it is gone: its exit is the answer
      const answer = (v: FuzzVerdict) => {
        asked = null
        session = null
        child.stdin!.write(`${JSON.stringify(v)}\n`)
      }
      const onVerdict = (head: string, v: FuzzVerdict) => {
        if (gone || cancelled || refuted) return
        if (asked === head) return answer(v)
        if (v.kind !== 'failed' || v.rejection === null || session?.head !== head) return
        refuted = judged = true
        known[head] = v
        void reapGroup(child.pid, REMOTE_RESCUE_GRACE_MS)
      }
      const onEvent = (e: ReviewEvent) => {
        if (cancelled || refuted) return
        switch (e.kind) {
          case 'session': {
            job.kernelReviewRevisionsUsed = e.revisionsUsed
            session = { head: e.head, startedAt: Date.now(), clean: e.clean }
            judged = false
            onNext('session')
            void fuzzerOf(e.head).then(v => onVerdict(e.head, v))
            return
          }
          case 'settle':
            asked = e.head
            judged = true
            void fuzzerOf(e.head).then(v => onVerdict(e.head, v))
            return
          case 'repair':
            child.stdin!.write(`${JSON.stringify(onRepair())}\n`)
            onNext('repair')
            return
          default:
            return assertNever(e)
        }
      }
      const events = createInterface({ input: child.stdio[EVENT_FD] as Readable })
      events.on('line', l => onEvent(JSON.parse(l) as ReviewEvent))
      try {
        await childEnd(what, child, l => cancelled || refuted || say(l))
      } catch (err) {
        if (!refuted && !cancelled) throw err
      } finally {
        gone = true
        events.close()
        // A daemon the chain left behind (an ssh master) may hold the other ends: never wait for theirs.
        for (const end of [child.stdin, child.stdio[EVENT_FD] as Readable]) end?.destroy()
        await reapGroup(child.pid, REMOTE_RESCUE_GRACE_MS) // the chain is gone at once, its session may not be
      }
      if (cancelled || refuted) return null
      const { review, state } = JSON.parse(readFileSync(output, 'utf8')) as ReviewChildOutput
      Object.assign(job, state)
      return review
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  }

  const run = async (): Promise<ReviewResult> => {
    const release = groups.endWithThisProcess()
    try {
      for (;;) {
        const review = await attempt()
        if (review) return review
        const moved = endSession(cancelled ? 'cancelled' : 'fuzz')
        if (cancelled) return { ok: false, detail: reviewFailureDetail }
        say(`[kovo-dispatch] KERNEL_REVIEW_CANCELLED job=${job.stream} why=fuzz`)
        if (!moved) continue
        say(`[kovo-dispatch] KERNEL_REVIEW_FAILED job=${job.stream} ${moved}`)
        return { ok: false, detail: reviewFailureDetail }
      }
    } finally {
      await groups.reapAll()
      release()
      ended = true
    }
  }
  const done = run()
  const end = () => 'end' as const
  return {
    done,
    cancel: async why => {
      if (ended) return false
      if (judged) {
        const next = new Promise<'session' | 'repair'>(resolve => (onNext = resolve))
        if ((await Promise.race([next, done.then(end, end)])) !== 'session') return false
      }
      cancelled = true
      say(`[kovo-dispatch] KERNEL_REVIEW_CANCELLED job=${job.stream} why=${why}`)
      await groups.reapAll()
      await done.catch((e: Error) => say(`[kovo-dispatch] ${what} ended with ${e.message}`))
      groups.clearAfterKill(deps)
      return true
    },
  }
}

// --- Child entries ------------------------------------------------------------------------------------------------

type Stdout = { write(text: string): unknown }
const sayOnStderr: Say = line => void process.stderr.write(`${line}\n`)

async function reviewChildMain(inputFile: string, outputFile: string): Promise<void> {
  const { job, repoRoot, known } = JSON.parse(readFileSync(inputFile, 'utf8')) as ReviewChildInput
  // By URL: job-done's types reach the kernel, which the strict scripts typecheck must not load.
  const url = new URL('./kovo-dispatch-job-done.mts', import.meta.url).href
  const { preMergeReview } = (await import(url)) as {
    preMergeReview: (job: StepJob, deps: object) => ReviewResult
  }
  const checks = besideReviewChecks(known)
  const gateDeps = { repoRoot, env: process.env, say: sayOnStderr, reviewChecks: checks }
  const review = preMergeReview(job, gateDeps)
  const { kernelReviewRevisionsUsed, kernelReviewCounterexampleRepairHead } = job
  const state = { kernelReviewRevisionsUsed, kernelReviewCounterexampleRepairHead }
  writeFileSync(outputFile, JSON.stringify({ review, state }))
}

async function fuzzChildMain(input: string, stdout: Stdout): Promise<void> {
  const { job, repoRoot, head } = JSON.parse(input) as {
    job: CleanTwinPrecheckJob
    repoRoot: string
    head: string
  }
  const { defaultGit } = await import('./kovo-dispatch-kernel-overlap.mts')
  const at = { repoRoot, sha: head, env: process.env, git: defaultGit, prefix: 'kovo-kernel-fuzz-' }
  const verdict = withScratchWorktree(at, (localWorktree, env): FuzzVerdict => {
    try {
      const deps = { say: sayOnStderr, spawnSync, env: env as Env }
      const failure = fuzzHead({ ...job, localWorktree }, head, deps)
      return failure ? { kind: 'failed', ...failure } : { kind: 'pass' }
    } catch (err) {
      if (!(err instanceof KernelCheckUnplacedError)) throw err
      return { kind: 'unplaced', reason: err.reason }
    }
  })
  const answer: FuzzVerdict =
    'kind' in verdict
      ? verdict
      : { kind: 'failed', detail: formatWorktreeAddFailure(verdict), rejection: null }
  stdout.write(JSON.stringify(answer))
}

/** The child entries by flag; a fault rejects. A review talks to its dispatcher on this process's stdin and `EVENT_FD`. */
export function main(argv: readonly string[], { stdout }: { stdout: Stdout }): Promise<void> {
  const [flag, a = '', b = ''] = argv
  if (flag === REVIEW_CHILD_FLAG) return reviewChildMain(a, b)
  if (flag === FUZZ_CHILD_FLAG) return fuzzChildMain(a, stdout)
  return Promise.reject(new Error(`unknown entry ${flag}`))
}

const entry = process.argv[1]
if (entry && existsSync(entry) && realpathSync(entry) === realpathSync(SELF)) {
  // Never a top-level await: the modules these entries load import this one back.
  main(process.argv.slice(2), process).catch((err: Error) => {
    process.stderr.write(`${err.stack ?? err.message}\n`)
    process.exitCode = 1
  })
}
