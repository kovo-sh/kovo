/**
 * fleet-saturation-check's source seam: the two source CLIs it reads (`pool-scheduler.mjs status --json`,
 * `fleet-snapshot.mts --json`) run as `node` children by `spawnSources`, then `readSource` folds each exit and stdout
 * into a conclusive value or a loud failure. Tests pass their own `runSource` to run the check in-process.
 */
import { execFile } from 'node:child_process'
import type { ExecFileException } from 'node:child_process'
import { fileURLToPath } from 'node:url'
import { childVerdict, closeExit, foldInfraVerdict } from './merge-infra-verdict.mts'
import type { ChildExit, InfraVerdict } from './merge-infra-verdict.mts'

// Source stdout ceiling: the fleet snapshot lists every merge-train entry (MBs), far past Node's 1 MiB default.
const SOURCE_STDOUT_MAX_BUFFER_BYTES = 64 << 20

/** An execFile completion as a ChildExit (`killed`: the timeout's SIGKILL fired). */
function execExit(error: ExecFileException | null, timeoutMs: number): ChildExit {
  if (error === null) return { kind: 'exited', code: 0 }
  if (error.killed) return { kind: 'timed_out', detail: `after ${timeoutMs} ms` }
  if (typeof error.code !== 'number' && !error.signal)
    return { kind: 'spawn_error', message: error.message.trim() }
  return closeExit(typeof error.code === 'number' ? error.code : null, error.signal ?? null, '')
}

/** The two source CLIs the check reads (scripts/ siblings). */
export type SourceScript = 'pool-scheduler.mjs' | 'fleet-snapshot.mts'
/** One finished source CLI run: how it ended and its full stdout. */
export type SourceRun = { exit: ChildExit; stdout: string }
export type TextSink = { write(chunk: string): unknown }
/** The check's process seams: the CLI passes `process` + `spawnSources`; tests answer the sources in-process. */
export type FleetCheckDeps = {
  env: NodeJS.ProcessEnv
  stdout: TextSink
  stderr: TextSink
  runSource(script: SourceScript, args: readonly string[], timeoutMs: number): Promise<SourceRun>
}

/** Run each source CLI as a `node` child under `env` (SIGKILL at `timeoutMs`); its stderr is relayed to `stderr`. */
export function spawnSources(
  env: NodeJS.ProcessEnv,
  stderr: TextSink,
): FleetCheckDeps['runSource'] {
  return (script, args, timeoutMs) =>
    new Promise(resolve => {
      const path = fileURLToPath(new URL(`../${script}`, import.meta.url))
      const limits = { timeout: timeoutMs, killSignal: 'SIGKILL' as const }
      const options = { ...limits, env, maxBuffer: SOURCE_STDOUT_MAX_BUFFER_BYTES }
      execFile(process.execPath, [path, ...args], options, (error, stdout, err) => {
        if (err) stderr.write(err)
        resolve({ exit: execExit(error, timeoutMs), stdout })
      })
    })
}

/**
 * One source CLI's stdout, decoded by `parse(exitCode, stdout)` (null: the exit names no result). A crash, timeout or
 * undecodable exit is an inconclusive read and fails the check loudly.
 */
export async function readSource<T>(
  runSource: FleetCheckDeps['runSource'],
  script: SourceScript,
  args: string[],
  timeoutMs: number,
  parse: (code: number, stdout: string) => T | null,
  explainFailure?: (stdout: string) => string,
): Promise<T> {
  const { exit, stdout } = await runSource(script, args, timeoutMs)
  let read: InfraVerdict<T>
  try {
    read = childVerdict(exit, script, code => parse(code, stdout))
  } catch (err) {
    throw new Error(`${script}: ${(err as Error).message}`)
  }
  return foldInfraVerdict(read, {
    conclusive: value => value,
    inconclusive: (fault, detail) => {
      const why =
        fault === 'timeout'
          ? `timed out after ${timeoutMs} ms`
          : fault === 'no_verdict' && stdout
            ? explainFailure?.(stdout)
            : undefined
      throw new Error(why ? `${script}: ${why}` : detail)
    },
  })
}
