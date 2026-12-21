/**
 * Child-process runner + orphan reaper for `scripts/kernel-review-loop.mjs`.
 *
 * Incident (2026-12-16): 12 kernel post-reviews were orphaned after 4h because a reviewer wrote its verdict file but
 * the dispatch never closed its pipes. A detached `gate-daemon-server.mts` (ppid 1) held them open, and the loop waited
 * on the `close` event. This module makes the runner independent of grandchildren:
 *   - a direct-child `exit` settles after PIPE_DRAIN_GRACE_MS even when an orphan still holds stdout/stderr;
 *   - `doneFile`: once the file appears and `isDone(text)` accepts it, the run gets `doneGraceMs` to exit on its own,
 *     then its process group gets SIGTERM, and SIGKILL after PROCESS_KILL_GRACE_MS (`ended: 'done_file'`);
 *   - `reapWorktreeOrphans` kills leftover processes whose cwd is inside a worktree the loop owns (a detached daemon
 *     starts its own session, so a process-group kill cannot reach it).
 */
import { spawn, type ChildProcess } from 'node:child_process'
import { appendFileSync, existsSync, readFileSync, readdirSync, readlinkSync } from 'node:fs'
import { basename, resolve, sep } from 'node:path'
import { closeExit, exitStatus } from './merge-infra-verdict.mts'

export const OUTPUT_TAIL_BYTES = 64 * 1024
/** SIGTERM -> SIGKILL escalation grace (dispatch-worker aborts its claude child on SIGTERM). */
export const PROCESS_KILL_GRACE_MS = 3_000
/** After the direct child exits, how long a grandchild may keep the output pipes open before the run settles. */
export const PIPE_DRAIN_GRACE_MS = 500
/** Poll interval for the `doneFile` (a stat + small read; the file lives in the loop log dir). */
export const DONE_FILE_POLL_MS = 250
/** `timeout(1)` convention for a child killed by its wall-clock bound. */
export const TIMEOUT_EXIT_CODE = 124

export type RunEnded = 'close' | 'exit' | 'timeout' | 'done_file' | 'spawn_error'
export type DoneFileWatch = {
  readonly path: string
  readonly graceMs: number
  readonly isDone: (text: string) => boolean
}
export type RunProcessOptions = {
  readonly cwd?: string
  readonly env?: NodeJS.ProcessEnv
  readonly logPath?: string
  readonly timeoutMs?: number
  readonly processGroup?: boolean
  readonly doneFile?: DoneFileWatch | null
}
export type RunProcessResult = {
  readonly code: number
  readonly output: string
  readonly timedOut: boolean
  readonly ended: RunEnded
}
type Unsettled = Omit<RunProcessResult, 'ended'> & { readonly ended?: RunEnded }
export type ReapResult =
  | { readonly kind: 'reaped'; readonly pids: number[]; readonly failed: ReapFailure[] }
  | { readonly kind: 'unsupported'; readonly detail: string }
type ReapFailure = { readonly pid: number; readonly sig: NodeJS.Signals; readonly code: string }

const errCode = (err: unknown): string | undefined =>
  typeof err === 'object' && err !== null && 'code' in err ? String(err.code) : undefined
const errText = (err: unknown): string => (err instanceof Error ? err.message : String(err))

/**
 * One utf8 read of `path`, or null when it is missing (ENOENT); other errors propagate. Kept local (not
 * `file-lock.mts`): this module is shipped verbatim to pool nodes with only `merge-infra-verdict.mts` beside it.
 */
function readFileTextOrNull(path: string): string | null {
  try {
    return readFileSync(path, 'utf8')
  } catch (err) {
    if (errCode(err) === 'ENOENT') return null
    throw err
  }
}

/**
 * Spawn, tee full output to `logPath`, keep the last OUTPUT_TAIL_BYTES in memory. `timeoutMs` is a hard wall clock:
 * SIGTERM, SIGKILL after PROCESS_KILL_GRACE_MS. `processGroup` runs the child as a process-group leader, so every
 * signal (and the final SIGKILL sweep) reaches the whole group. Resolves `{ code, output, timedOut, ended }`, where
 * `ended` is `close` | `exit` (orphan held the pipes) | `timeout` | `done_file` | `spawn_error`.
 */
export function runProcess(
  command: string,
  args: readonly string[],
  {
    cwd,
    env = process.env,
    logPath,
    timeoutMs = 0,
    processGroup = false,
    doneFile = null,
  }: RunProcessOptions = {},
): Promise<RunProcessResult> {
  return new Promise<RunProcessResult>(resolvePromise => {
    let tail = ''
    const keep = (chunk: unknown): void => {
      const s = String(chunk)
      if (logPath) appendFileSync(logPath, s)
      tail = (tail + s).slice(-OUTPUT_TAIL_BYTES)
    }
    let child: ChildProcess
    try {
      child = spawn(command, args, {
        cwd,
        env,
        stdio: ['ignore', 'pipe', 'pipe'],
        detached: processGroup,
      })
    } catch (err) {
      resolvePromise({
        code: 127,
        output: `spawn failed: ${errText(err)}`,
        timedOut: false,
        ended: 'spawn_error',
      })
      return
    }
    /** `ended` reason forced by the loop (timeout / done_file); null while the child runs on its own. */
    let forced: 'timeout' | 'done_file' | null = null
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
        if (processGroup) process.kill(-child.pid, sig)
        else child.kill(sig)
      } catch (err) {
        if (errCode(err) !== 'ESRCH')
          keep(
            `\n[kernel-redblue] ${sig} to ${child.pid} failed: ${errCode(err) ?? errText(err)}\n`,
          )
      }
    }
    const result = (code: number): Unsettled => {
      if (forced === 'timeout') {
        return {
          code: TIMEOUT_EXIT_CODE,
          timedOut: true,
          ended: 'timeout',
          output:
            `${tail}\n[kernel-redblue] ${basename(String(command))} timed out after ${timeoutMs}ms` +
            ` (SIGTERM, SIGKILL after ${PROCESS_KILL_GRACE_MS}ms)`,
        }
      }
      if (forced === 'done_file') {
        return {
          code: 0,
          timedOut: false,
          ended: 'done_file',
          output:
            `${tail}\n[kernel-redblue] ${doneFile?.path} complete; ${basename(String(command))} did not exit within` +
            ` ${doneFile?.graceMs}ms, process group stopped`,
        }
      }
      return { code, output: tail, timedOut: false }
    }
    const settle = (res: Unsettled, ended: RunEnded): void => {
      if (settled) return
      settled = true
      for (const t of timers) clearTimeout(t)
      if (poll) clearInterval(poll)
      child.stdout?.destroy()
      child.stderr?.destroy()
      // Final sweep: any group member still alive is an orphan of a run that is over.
      if (processGroup) signal('SIGKILL')
      resolvePromise({ ...res, ended })
    }
    const stop = (reason: 'timeout' | 'done_file'): void => {
      if (forced !== null || settled) return
      forced = reason
      signal('SIGTERM')
      later(PROCESS_KILL_GRACE_MS, () => {
        signal('SIGKILL')
        settle(result(TIMEOUT_EXIT_CODE), reason)
      })
    }
    if (timeoutMs > 0) later(timeoutMs, () => stop('timeout'))
    let graceStarted = false
    const watch = doneFile
    const poll: NodeJS.Timeout | null = watch
      ? setInterval(() => {
          if (graceStarted) return
          const text = readFileTextOrNull(watch.path) // absent / racing rename: next tick
          if (text === null || !watch.isDone(text)) return
          graceStarted = true
          if (poll) clearInterval(poll)
          later(watch.graceMs, () => stop('done_file'))
        }, DONE_FILE_POLL_MS)
      : null
    child.stdout?.on('data', keep)
    child.stderr?.on('data', keep)
    child.on('error', err =>
      settle(
        { code: 127, output: `${tail}\nspawn failed: ${errText(err)}`, timedOut: false },
        'spawn_error',
      ),
    )
    child.on('exit', (code, sig) => {
      later(PIPE_DRAIN_GRACE_MS, () =>
        settle(result(exitStatus(closeExit(code, sig, ''))), forced ?? 'exit'),
      )
    })
    child.on('close', (code, sig) =>
      settle(result(exitStatus(closeExit(code, sig, ''))), forced ?? 'close'),
    )
  })
}

const PROC = '/proc'
const sleep = (ms: number): Promise<void> => new Promise(r => setTimeout(r, ms))
/**
 * A child this process just enumerated or spawned on the current boot (worktree orphans): a bare `kill(0)` probe is
 * sound here, unlike record-owner PIDs read from disk (those use boot-safe `ownerAlive`, scripts/lib/boot-safe-lock.mts).
 */
const spawnedChildAlive = (pid: number): boolean => {
  try {
    process.kill(pid, 0)
    return true
  } catch (err) {
    return errCode(err) === 'EPERM'
  }
}
const parentPid = (pid: number): number => {
  // /proc/<pid>/stat: "pid (comm) state ppid ..."; comm may contain spaces/parens, so split after the last ')'.
  const stat = readFileSync(`${PROC}/${pid}/stat`, 'utf8')
  return Number(stat.slice(stat.lastIndexOf(')') + 2).split(' ')[1])
}

/**
 * Kill every process whose cwd is `worktree` or below it, except this process and its ancestors. Run it after a
 * dispatch ends, while the loop owns the worktree. SIGTERM first, then SIGKILL after PROCESS_KILL_GRACE_MS.
 * Returns `{ kind: 'reaped', pids, failed }`, or `{ kind: 'unsupported', detail }` when there is no procfs.
 */
export async function reapWorktreeOrphans(worktree: string): Promise<ReapResult> {
  if (!existsSync(`${PROC}/self/stat`))
    return { kind: 'unsupported', detail: `${PROC} not available` }
  const root = resolve(worktree)
  const spared = new Set<number>()
  for (let pid = process.pid; pid > 1 && !spared.has(pid);) {
    spared.add(pid)
    try {
      pid = parentPid(pid)
    } catch {
      break
    } // ancestor exited mid-walk: the chain above it is no longer ours
  }
  const targets: number[] = []
  for (const name of readdirSync(PROC)) {
    if (!/^\d+$/.test(name) || spared.has(Number(name))) continue
    let cwd: string
    try {
      cwd = readlinkSync(`${PROC}/${name}/cwd`)
    } catch {
      continue
    } // exited, or another user's process
    if (cwd === root || cwd.startsWith(root + sep)) targets.push(Number(name))
  }
  const failed: ReapFailure[] = []
  const send = (pid: number, sig: NodeJS.Signals): void => {
    try {
      process.kill(pid, sig)
    } catch (err) {
      if (errCode(err) !== 'ESRCH') failed.push({ pid, sig, code: errCode(err) ?? String(err) })
    }
  }
  for (const pid of targets) send(pid, 'SIGTERM')
  const deadline = Date.now() + PROCESS_KILL_GRACE_MS
  while (targets.some(spawnedChildAlive) && Date.now() < deadline) await sleep(50)
  for (const pid of targets.filter(spawnedChildAlive)) send(pid, 'SIGKILL')
  return { kind: 'reaped', pids: targets, failed }
}
