/**
 * How `kovo-pool-sync.mjs` starts its processes. Every ssh and scp call shares one connection per node and carries the
 * keepalive options: only the call that opens the connection can set them, and any call may be that one. Every step has a
 * time limit, so a worker that hangs costs its own result and not the sync of the others.
 */
import { spawn, type ChildProcessByStdio } from 'node:child_process'
import type { Readable, Writable } from 'node:stream'
import { SSH_KEEPALIVE_OPTS } from './pool-remote-ship.mts'
import { PoolSyncError } from './pool-sync-creds.mts'

const CONTROL_PERSIST_MS = 60_000

export interface RunOptions {
  readonly env?: NodeJS.ProcessEnv
  /** Written to the child's stdin. */
  readonly input?: string
  /** Wall clock in milliseconds; without one the call may take as long as it needs. */
  readonly timeout?: number
}
export interface RunResult {
  readonly code: number | null
  readonly stdout: string
  readonly stderr: string
  readonly stdinError?: string
  /** The call was ended by its time limit. */
  readonly timedOut?: true
}
type Run = (cmd: string, args: readonly string[], o?: RunOptions) => Promise<RunResult>
interface StepOptions extends Omit<RunOptions, 'timeout'> {
  /** An image build or an install: it may rightly outlast the step limit and has none. */
  readonly long?: boolean
}
type RunStep = (cmd: string, args: readonly string[], o?: StepOptions) => Promise<RunResult>

const errText = (err: unknown): string => String((err as NodeJS.ErrnoException)?.code ?? err)

/** Child-process runner; never rejects. */
export function spawnRun(
  cmd: string,
  args: readonly string[],
  { env = process.env, input, timeout }: RunOptions = {},
): Promise<RunResult> {
  return new Promise(resolve => {
    let child: ChildProcessByStdio<Writable | null, Readable, Readable>
    try {
      child = spawn(cmd, args, {
        env,
        stdio: [input === undefined ? 'ignore' : 'pipe', 'pipe', 'pipe'],
      }) as typeof child
    } catch (err) {
      resolve({ code: null, stdout: '', stderr: errText(err) })
      return
    }
    let [stdout, stderr] = ['', '']
    let stdinError: string | null = null
    let exitCode: number | null | undefined
    let stdoutEnded = false
    let timer: NodeJS.Timeout | undefined
    const done = (r: RunResult) => {
      clearTimeout(timer)
      resolve(r)
    }
    // Settle on exit + stdout EOF, not 'close': a freshly daemonized ControlPersist master (older OpenSSH)
    // keeps the inherited stderr pipe open for its whole persist window.
    const settle = () => {
      if (exitCode === undefined || !stdoutEnded) return
      done({ code: exitCode, stdout, stderr, ...(stdinError ? { stdinError } : {}) })
    }
    if (timeout !== undefined)
      // Settles at once, as in sync-remote-main.mjs: a child of the killed one (scp's ssh) may still hold the pipes.
      timer = setTimeout(() => {
        child.kill('SIGKILL')
        for (const s of [child.stdin, child.stdout, child.stderr]) s?.destroy()
        const why = `${stderr}\nstep_timeout after ${timeout}ms`.slice(-4096)
        done({ code: null, stdout, stderr: why, timedOut: true })
      }, timeout)
    child.stdout.on('data', c => (stdout += c))
    child.stdout.on('end', () => {
      stdoutEnded = true
      settle()
    })
    child.stderr.on('data', c => (stderr = (stderr + c).slice(-4096)))
    child.on('error', err => done({ code: null, stdout, stderr: errText(err) }))
    child.on('exit', code => {
      exitCode = code
      settle()
    })
    if (child.stdin) {
      child.stdin.on('error', err => (stdinError = errText(err))) // EPIPE: the exit code carries the failure
      child.stdin.end(input)
    }
  })
}

/**
 * The two runners of one sync over `base`. `run` never rejects. `nodeRun` is for the work on one node: an ssh or scp call
 * that runs out of time rejects, which ends that node's sync there instead of waiting out the limit on every later step.
 */
export function syncRunners(
  base: Run,
  o: {
    readonly sshBin: string
    readonly scpBin: string
    readonly controlPath: string
    readonly stepTimeoutMs: number
  },
): { readonly run: RunStep; readonly nodeRun: RunStep } {
  const toNode = (cmd: string) => cmd === o.sshBin || cmd === o.scpBin
  const connection = [
    'ControlMaster=auto',
    `ControlPath=${o.controlPath}`,
    `ControlPersist=${CONTROL_PERSIST_MS / 1000}s`,
  ].flatMap(option => ['-o', option])
  const shared = [...connection, ...SSH_KEEPALIVE_OPTS]
  const run: RunStep = (cmd, args, { long = false, ...opts } = {}) =>
    base(cmd, toNode(cmd) ? [...shared, ...args] : args, {
      ...opts,
      ...(long ? {} : { timeout: o.stepTimeoutMs }),
    })
  const nodeRun: RunStep = async (cmd, args, opts) => {
    const r = await run(cmd, args, opts)
    if (r.timedOut && toNode(cmd)) throw new PoolSyncError('step_timeout')
    return r
  }
  return { run, nodeRun }
}
