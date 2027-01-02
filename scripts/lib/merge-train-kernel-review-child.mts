/**
 * Merge-train work that blocks (a pool capacity wait, a post-job lock, a checker's `spawnSync`) runs in a child process
 * the consumer awaits, so the consumer's event loop keeps answering the batch requests of its gates in flight:
 *   - `reviewRangeInChild`: the R3-05 range review (merge-train-kernel-review.mts range CLI, `--json`);
 *   - `runTrainChild`: the shared runner (also merge-train-compose-child.mts and merge-batch-landing.mts).
 *
 * The child leads its own process group. Its stderr (`POST_JOB_OFFLOAD*` lines included) is relayed line by line as it
 * is written. The group never outlives either end: it is SIGKILLed once the child exits (a killed checker's
 * stragglers), and it is ended (SIGTERM, `TRAIN_CHILD_KILL_AFTER_MS`, SIGKILL) when the caller's `stop` aborts or the
 * owner dies however it dies: a watcher inside the group sees that, since only the owner holds the write end of the
 * child's fd 3. SIGTERM comes first because a pool run under it passes the signal on to its node
 * (kovo-dispatch-timeout-rescue.mjs); it needs no handler in a child that blocks in `spawnSync`.
 * There is no wall clock here: the work keeps its own (`KERNEL_REVIEW_CHILD_TIMEOUT_MS` per checker / capacity wait).
 */
import { type ChildProcessByStdio, spawn } from 'node:child_process'
import { dirname, join } from 'node:path'
import type { Readable } from 'node:stream'
import { fileURLToPath } from 'node:url'
import type { ReviewedTree } from './kernel-check-offload.mts'
import { ensureKovoTmpEnv } from './kovo-tmpdir.mjs'
import {
  assertNever,
  type ChildExit,
  childVerdict,
  closeExit,
  foldInfraVerdict,
  outcomeExitCode,
  reviewOutcome,
} from './merge-infra-verdict.mts'
import type { TrainKernelReview } from './merge-train-kernel-review.mts'
import { reapGroup, signalGroup } from './process-group-reaper.mts'

/** The range CLI that runs one review; it always runs the trusted checker beside itself (BH16-01). */
export const TRAIN_KERNEL_REVIEW_CLI = join(
  dirname(fileURLToPath(import.meta.url)),
  'merge-train-kernel-review.mts',
)

/** How long a train child told to end (SIGTERM) may take before SIGKILL; merge-docker-suite.mts ends a suite by it too. */
export const TRAIN_CHILD_KILL_AFTER_MS = 30_000

/** `exec` keeps the group leader's pid for the command; the watcher reads EOF on fd 3 when the owner is gone. */
export const WATCH_OWNER =
  `{ read -r _; trap '' TERM; kill -TERM 0; sleep ${TRAIN_CHILD_KILL_AFTER_MS / 1000}; kill -KILL 0; } ` +
  '<&3 >/dev/null 2>&1 &\nexec "$@" 3<&-'

export interface TrainChildEnd {
  readonly exit: ChildExit
  readonly stdout: string
  /** The last output lines, for a fault's note. */
  readonly tail: string
}

/**
 * Run `argv` in its own process group; settles on the child's own exit (never on a descendant's open pipe). An aborted
 * `stop` (null: never stopped) ends the group and rejects with its reason once the group is gone: a stopped child has
 * no result.
 */
export async function runTrainChild(o: {
  readonly argv: readonly string[]
  readonly cwd: string
  readonly env: NodeJS.ProcessEnv
  readonly say: (line: string) => void
  readonly stop: AbortSignal | null
}): Promise<TrainChildEnd> {
  o.stop?.throwIfAborted()
  const child = spawn('bash', ['-c', WATCH_OWNER, 'merge-train-child', ...o.argv], {
    cwd: o.cwd,
    env: ensureKovoTmpEnv(o.env),
    detached: true,
    stdio: ['ignore', 'pipe', 'pipe', 'pipe'],
  }) as ChildProcessByStdio<null, Readable, Readable> // node types a four-entry stdio as nullable streams
  let stdout = ''
  let partial = ''
  const errLines: string[] = []
  const relay = (line: string) => {
    errLines.push(line)
    o.say(line)
  }
  child.stdout.setEncoding('utf8').on('data', (d: string) => void (stdout += d))
  child.stderr.setEncoding('utf8').on('data', (d: string) => {
    const lines = (partial + d).split('\n')
    partial = lines.pop() ?? ''
    lines.forEach(relay)
  })
  let reaped: Promise<unknown> | null = null
  const onStop = () => void (reaped = reapGroup(child.pid, TRAIN_CHILD_KILL_AFTER_MS))
  o.stop?.addEventListener('abort', onStop, { once: true })
  const end = await new Promise<TrainChildEnd>(res => {
    const settle = (exit: ChildExit) => {
      child.stdout.destroy()
      child.stderr.destroy()
      child.stdio[3]?.destroy()
      if (partial) relay(partial)
      const tail = [...errLines, ...stdout.split('\n')].filter(l => l.trim()).slice(-3)
      res({ exit, stdout, tail: tail.join(' | ') })
    }
    child.once('error', err => {
      if (child.pid === undefined) settle({ kind: 'spawn_error', message: err.message })
    })
    child.once('exit', (code, signal) => {
      if (reaped === null) signalGroup(child.pid, 'SIGKILL')
      // Everything the exited child wrote is already in the pipes: one full loop turn (its poll phase) reads it.
      // `close` would also wait for a daemonized descendant that inherited them.
      setImmediate(() => setImmediate(() => settle(closeExit(code, signal, ''))))
    })
  })
  o.stop?.removeEventListener('abort', onStop)
  await reaped // the leader exits first: a pool run beside it still ends its remote job
  o.stop?.throwIfAborted()
  return end
}

export const stderrLine = (line: string): void => void process.stderr.write(`${line}\n`)

/** The CLI's `--json` verdict; null when it printed none, a malformed one, or one its exit code disagrees with. */
function parseVerdict(stdout: string, code: number): TrainKernelReview | null {
  let v: unknown
  try {
    v = JSON.parse(stdout)
  } catch {
    return null // no verdict printed: the caller reports an infra fault with the raw output
  }
  const { kind, ok, note, fault } = (v ?? {}) as Record<string, unknown>
  if (typeof note !== 'string') return null
  let review: TrainKernelReview
  if (kind === 'pass' && ok === true && note === '') review = { kind, ok, note }
  else if (kind === 'violation' && ok === false) review = { kind, ok, note }
  else if (
    kind === 'infra_fault' &&
    ok === false &&
    (fault === 'no_verdict' || fault === 'unplaced')
  )
    review = { kind, ok, fault, note }
  else return null
  return outcomeExitCode(reviewOutcome(review)) === code ? review : null
}

/** `tree` as the range CLI's arguments. */
function treeArgs(tree: ReviewedTree): string[] {
  switch (tree.kind) {
    case 'worktree':
      return ['--root', tree.worktree]
    case 'commit':
      return ['--repo', tree.repo, '--commit', tree.commit]
    default:
      return assertNever(tree)
  }
}

/**
 * The R3-05 review of `<base>..HEAD` of a worktree, or of `<base>..<commit>` in a repo, run by `cli` in a child.
 * `alsoKernel`: changed files reviewed as kernel files whatever the range's own manifests say. A child
 * that dies, prints no verdict or disagrees with its exit code is an `infra_fault`, never a pass. An aborted `stop` rejects.
 */
export async function reviewRangeInChild(
  o: ReviewedTree & {
    readonly base: string
    readonly alsoKernel: readonly string[]
    readonly cli: string
    readonly stop: AbortSignal | null
  },
): Promise<TrainKernelReview> {
  const also = o.alsoKernel.flatMap(path => ['--also-kernel', path])
  const end = await runTrainChild({
    argv: [process.execPath, o.cli, ...treeArgs(o), '--base', o.base, '--json', ...also],
    cwd: process.cwd(),
    env: process.env,
    say: stderrLine,
    stop: o.stop,
  })
  return foldInfraVerdict<TrainKernelReview, TrainKernelReview>(
    childVerdict(end.exit, 'kernel review child', code => parseVerdict(end.stdout, code)),
    {
      conclusive: review => review,
      inconclusive: (_fault, detail) => ({
        kind: 'infra_fault',
        ok: false,
        fault: 'no_verdict',
        note: `${detail}: ${end.tail || '(no output)'}`,
      }),
    },
  )
}
