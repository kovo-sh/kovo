/**
 * Bounded child runner of the host repro gate (kernel-review-repro-gate-cli.mts). It never waits for a grandchild: a
 * direct-child `exit` settles after PIPE_DRAIN_GRACE_MS even while an orphan still holds stdout / stderr.
 * Every run is memory-capped (child-mem-cap.mts); a run the cap killed says so in its output.
 */
import { spawn, type ChildProcess } from 'node:child_process'
import { basename } from 'node:path'
import { capInvocation } from './child-mem-cap.mts'
import { closeExit, exitStatus } from './merge-infra-verdict.mts'
import { signalGroupOrThrow } from './process-group-reaper.mts'

const OUTPUT_TAIL_BYTES = 64 * 1024
/** SIGTERM -> SIGKILL escalation grace. */
const PROCESS_KILL_GRACE_MS = 3_000
/** After the direct child exits, how long a grandchild may keep the output pipes open before the run settles. */
const PIPE_DRAIN_GRACE_MS = 500
/** `timeout(1)` convention for a child killed by its wall-clock bound. */
const TIMEOUT_EXIT_CODE = 124

export type RunEnded = 'close' | 'exit' | 'timeout' | 'spawn_error'
type RunProcessOptions = {
  readonly cwd?: string
  readonly env?: NodeJS.ProcessEnv
  readonly timeoutMs?: number
  readonly processGroup?: boolean
}
type RunProcessResult = {
  readonly code: number
  /** stdout and stderr joined as they arrived, plus this runner's own notes: text for messages, never an answer. */
  readonly output: string
  /** What the child wrote to stdout, and nothing else. */
  readonly stdout: string
  readonly timedOut: boolean
  readonly ended: RunEnded
}
type Unsettled = Omit<RunProcessResult, 'ended'> & { readonly ended?: RunEnded }
const errCode = (err: unknown): string | undefined =>
  typeof err === 'object' && err !== null && 'code' in err ? String(err.code) : undefined
const errText = (err: unknown): string => (err instanceof Error ? err.message : String(err))

/**
 * Spawn and keep the last OUTPUT_TAIL_BYTES of the joined output and of stdout alone. `timeoutMs` is a hard wall clock: SIGTERM, SIGKILL after
 * PROCESS_KILL_GRACE_MS. `processGroup` runs the child as a process-group leader, so every signal (and the final SIGKILL
 * sweep) reaches the whole group. `ended` is `close` | `exit` (orphan held the pipes) | `timeout` | `spawn_error`.
 */
export function runProcess(
  command: string,
  args: readonly string[],
  { cwd, env = process.env, timeoutMs = 0, processGroup = false }: RunProcessOptions = {},
): Promise<RunProcessResult> {
  return new Promise<RunProcessResult>(resolvePromise => {
    let tail = ''
    let stdout = ''
    const keep = (chunk: unknown): void => {
      tail = (tail + String(chunk)).slice(-OUTPUT_TAIL_BYTES)
    }
    const cap = capInvocation(
      { command, args, env },
      { role: 'repro', cwd: cwd ?? process.cwd(), hostEnv: process.env, capKills: 'scope' },
    )
    let child: ChildProcess
    try {
      child = spawn(cap.command, cap.args, {
        cwd,
        env: cap.env,
        stdio: ['ignore', 'pipe', 'pipe'],
        detached: processGroup,
      })
    } catch (err) {
      cap.finish({ exitCode: null, signal: null })
      resolvePromise({
        code: 127,
        output: `spawn failed: ${errText(err)}`,
        stdout,
        timedOut: false,
        ended: 'spawn_error',
      })
      return
    }
    cap.track()
    let timedOut = false
    let settled = false
    const timers = new Set<NodeJS.Timeout>()
    const later = (ms: number, fn: () => void): NodeJS.Timeout => {
      const t = setTimeout(fn, ms)
      timers.add(t)
      return t
    }
    const signal = (sig: NodeJS.Signals): void => {
      if (child.pid === undefined) return
      try {
        if (processGroup) signalGroupOrThrow(child.pid, sig)
        else child.kill(sig)
      } catch (err) {
        // A group that is gone and a child that is gone (`child.kill` answers false) do not throw.
        keep(`\n[kernel-review] ${sig} to ${child.pid} failed: ${errCode(err) ?? errText(err)}\n`)
      }
    }
    const result = (code: number): Unsettled => {
      if (timedOut) {
        return {
          code: TIMEOUT_EXIT_CODE,
          timedOut: true,
          ended: 'timeout',
          stdout,
          output:
            `${tail}\n[kernel-review] ${basename(String(command))} timed out after ${timeoutMs}ms` +
            ` (SIGTERM, SIGKILL after ${PROCESS_KILL_GRACE_MS}ms)`,
        }
      }
      return { code, output: tail, stdout, timedOut: false }
    }
    const settle = (res: Unsettled, ended: RunEnded): void => {
      if (settled) return
      settled = true
      for (const t of timers) clearTimeout(t)
      child.stdout?.destroy()
      child.stderr?.destroy()
      // Final sweep: any group member still alive is an orphan of a run that is over.
      if (processGroup) signal('SIGKILL')
      const memKill = cap.finish({ exitCode: child.exitCode, signal: child.signalCode })
      const output =
        memKill && res.code !== 0 ? `${res.output}\n[kernel-review] ${memKill}` : res.output
      resolvePromise({ ...res, output, ended })
    }
    const stop = (): void => {
      if (timedOut || settled) return
      timedOut = true
      signal('SIGTERM')
      later(PROCESS_KILL_GRACE_MS, () => {
        signal('SIGKILL')
        settle(result(TIMEOUT_EXIT_CODE), 'timeout')
      })
    }
    if (timeoutMs > 0) later(timeoutMs, stop)
    child.stdout?.on('data', chunk => {
      stdout = (stdout + String(chunk)).slice(-OUTPUT_TAIL_BYTES)
      keep(chunk)
    })
    child.stderr?.on('data', keep)
    child.on('error', err =>
      settle(
        { code: 127, output: `${tail}\nspawn failed: ${errText(err)}`, stdout, timedOut: false },
        'spawn_error',
      ),
    )
    child.on('exit', (code, sig) => {
      later(PIPE_DRAIN_GRACE_MS, () =>
        settle(result(exitStatus(closeExit(code, sig, ''))), timedOut ? 'timeout' : 'exit'),
      )
    })
    child.on('close', (code, sig) =>
      settle(result(exitStatus(closeExit(code, sig, ''))), timedOut ? 'timeout' : 'close'),
    )
  })
}
