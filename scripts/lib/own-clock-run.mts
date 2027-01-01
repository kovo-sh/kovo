/**
 * own-clock-run.mts <limitMs> <command> [args...]: run a command under a limit that leaves out the time it waited for a
 * core (fast-test-stuck-watch.mts), for a caller that waits in `spawnSync` and so cannot watch it itself. The caller's
 * own `timeout` stays the outer wall stop.
 *
 * The command leads its own process group, which the watch reads, and has this process's stdin, stdout and stderr. A
 * signal sent here goes on to it, and so does the end of the caller, which may be killed outright. Nobody else knows that
 * group, so what the command leaves behind in it is ended too, before this process ends as the command ended: same exit
 * code, same signal. What the limit had to
 * say goes to fd 3 as one JSON line (`OwnClockReport`), so no output of the command can be taken for it. An exit
 * without that line is this process's own fault (the command did not start, say), never the command's exit code.
 */
import { spawn } from 'node:child_process'
import { writeSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { watchStuckFile } from './fast-test-stuck-watch.mts'
import { reapGroup } from './process-group-reaper.mts'

export interface OwnClockReport {
  /** What the command's own clock showed at its end. */
  readonly clockMs: number
  /** The limit that stopped it, or null: it ended by itself or by the caller's signal. */
  readonly stoppedBy: string | null
}

const SELF = fileURLToPath(import.meta.url)

/** The argv that runs `argv` under `limitMs`; give the spawn a fourth stdio pipe for the report. */
export const ownClockArgv = (limitMs: number, argv: readonly string[]): readonly string[] => [
  process.execPath,
  SELF,
  String(limitMs),
  ...argv,
]

/** The report on fd 3; null: the run was cut off before it could write one, or never started. */
export function readOwnClockReport(text: string | null | undefined): OwnClockReport | null {
  if (!text) return null
  const { clockMs, stoppedBy } = JSON.parse(text) as OwnClockReport
  return { clockMs, stoppedBy }
}

function main([limit, cmd, ...args]: readonly string[]): void {
  const limitMs = Number(limit)
  if (!(limitMs > 0) || !cmd)
    throw new TypeError('usage: own-clock-run.mts <limitMs> <command> [args...]')
  const child = spawn(cmd, args, { stdio: 'inherit', detached: true })
  let stoppedBy: string | null = null
  const unwatch =
    child.pid === undefined
      ? () => 0
      : watchStuckFile(child.pid, limitMs, stop => {
          stoppedBy = stop.text
          child.kill('SIGTERM')
        })
  const signals = ['SIGTERM', 'SIGINT', 'SIGHUP'] as const
  for (const signal of signals) process.on(signal, () => void child.kill(signal))
  const caller = process.ppid
  const orphaned = setInterval(() => {
    if (process.ppid === caller) return
    clearInterval(orphaned)
    child.kill('SIGTERM')
  }, 500)
  child.once('error', err => {
    throw err
  })
  child.once('exit', async (code, signal) => {
    const report: OwnClockReport = { clockMs: unwatch(), stoppedBy }
    await reapGroup(child.pid)
    writeSync(3, `${JSON.stringify(report)}\n`)
    if (signal === null) process.exit(code ?? 1)
    for (const s of signals) process.removeAllListeners(s)
    process.kill(process.pid, signal)
  })
}

if (import.meta.main) main(process.argv.slice(2))
