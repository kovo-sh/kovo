/**
 * Loaded with `--import` into the real scripts/find-red-culprit.mts: a test run that it would start as a process of its own
 * (scripts/lib/red-culprit-probe.mts) is the same script with the same argument, evaluated inside the command. Starting one
 * costs ~0.3 CPU-seconds, all of it loading modules that the command has loaded already, and a case needs up to 20.
 *
 * Only for runs on this host, which the command starts one after the other. What needs the process itself (a signal, a killed
 * run, the pool, where runs go side by side) is tested without this file.
 */
import childProcess, { type ChildProcess } from 'node:child_process'
import { EventEmitter } from 'node:events'
import { syncBuiltinESMExports } from 'node:module'
import { PassThrough } from 'node:stream'
import { fileURLToPath } from 'node:url'
import { runCliInProcess } from './run-cli-in-process.ts'

const PROBE = new URL('../../scripts/lib/red-culprit-probe.mts', import.meta.url)
const SCRIPT = fileURLToPath(PROBE)
const { spawn } = childProcess
let runs = 0
let isRunning = false

/** The part of a child process that the command reads. Without a pid there is no process group for it to end. */
function startInside(argv: readonly string[]): ChildProcess {
  if (isRunning) throw new Error('two runs at once: this case needs real processes')
  isRunning = true
  const stdout = new PassThrough()
  const child = Object.assign(new EventEmitter(), { pid: undefined, stdout })
  // A query of its own makes it a new module, so the script runs again.
  const main = async () => void (await import(`${PROBE.href}?run=${(runs += 1)}`))
  const end = (code: number, said: string, log: string) => {
    isRunning = false
    process.stderr.write(log)
    stdout.end(said)
    child.emit('close', code, null)
  }
  runCliInProcess(main, argv, { script: SCRIPT }).then(
    r => end(r.status, r.stdout, r.stderr),
    (err: Error) => end(1, '', `${err.stack}\n`), // as a process that throws
  )
  return child as unknown as ChildProcess
}

childProcess.spawn = ((file: string, [script = '', ...argv]: readonly string[], options: object) =>
  file === process.execPath && script === SCRIPT
    ? startInside(argv)
    : spawn(file, [script, ...argv], options)) as typeof spawn
syncBuiltinESMExports()
