/**
 * Merge-train work that blocks (a pool capacity wait, a post-job lock, a checker's `spawnSync`) runs in a child process
 * the consumer awaits, so the consumer's event loop keeps answering the batch requests of its gates in flight:
 *   - `reviewRangeInChild`: the R3-05 range review (merge-train-kernel-review.mts range CLI, `--json`);
 *   - `runTrainChild`: the shared runner (also merge-train-compose-child.mts).
 *
 * The child leads its own process group. Its stderr (`POST_JOB_OFFLOAD*` lines included) is relayed line by line as it
 * is written. The group never outlives either end: it is SIGKILLed once the child exits (a killed checker's
 * stragglers), and a watcher inside it does the same when the owner dies however it dies, since only the owner holds
 * the write end of the child's fd 3. A signal handler in the child could not: it blocks in `spawnSync`.
 * There is no wall clock here: the work keeps its own (`KERNEL_REVIEW_CHILD_TIMEOUT_MS` per checker / capacity wait).
 */
import { type ChildProcessByStdio, spawn } from 'node:child_process'
import { dirname, join } from 'node:path'
import type { Readable } from 'node:stream'
import { fileURLToPath } from 'node:url'
import { ensureKovoTmpEnv } from './kovo-tmpdir.mjs'
import {
  type ChildExit,
  childVerdict,
  closeExit,
  foldInfraVerdict,
  outcomeExitCode,
  reviewOutcome,
} from './merge-infra-verdict.mts'
import type { TrainKernelReview } from './merge-train-kernel-review.mts'
import { signalGroup } from './process-group-reaper.mts'

/** The range CLI that runs one review; it always runs the trusted checker beside itself (BH16-01). */
export const TRAIN_KERNEL_REVIEW_CLI = join(
  dirname(fileURLToPath(import.meta.url)),
  'merge-train-kernel-review.mts',
)

/** `exec` keeps the group leader's pid for the command; the watcher reads EOF on fd 3 when the owner is gone. */
const WATCH_OWNER = '{ read -r _; kill -KILL 0; } <&3 >/dev/null 2>&1 &\nexec "$@" 3<&-'

export interface TrainChildEnd {
  readonly exit: ChildExit
  readonly stdout: string
  /** The last output lines, for a fault's note. */
  readonly tail: string
}

/** Run `node <args>` in its own process group; settles on the child's own exit (never on a descendant's open pipe). */
export function runTrainChild(o: {
  readonly args: readonly string[]
  readonly env: NodeJS.ProcessEnv
  readonly say: (line: string) => void
}): Promise<TrainChildEnd> {
  const child = spawn(
    'bash',
    ['-c', WATCH_OWNER, 'merge-train-child', process.execPath, ...o.args],
    {
      env: ensureKovoTmpEnv(o.env),
      detached: true,
      stdio: ['ignore', 'pipe', 'pipe', 'pipe'],
    },
  ) as ChildProcessByStdio<null, Readable, Readable> // node types a four-entry stdio as nullable streams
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
  return new Promise(res => {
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
      signalGroup(child.pid, 'SIGKILL')
      // Everything the exited child wrote is already in the pipes: one full loop turn (its poll phase) reads it.
      // `close` would also wait for a daemonized descendant that inherited them.
      setImmediate(() => setImmediate(() => settle(closeExit(code, signal, ''))))
    })
  })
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

/**
 * The R3-05 review of `<base>..HEAD` in `worktree`, run by `cli` in a child. A child that dies, prints no verdict or
 * disagrees with its exit code is an `infra_fault`, never a pass.
 */
export async function reviewRangeInChild(o: {
  readonly worktree: string
  readonly base: string
  readonly cli: string
}): Promise<TrainKernelReview> {
  const args = [o.cli, '--root', o.worktree, '--base', o.base, '--json']
  const end = await runTrainChild({ args, env: process.env, say: stderrLine })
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
