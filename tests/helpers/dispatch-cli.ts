/**
 * In-process twins of `node scripts/kovo-dispatch.mjs <args>` / `node scripts/pool-scheduler.mjs <args>`: the
 * script's exported `main(argv, …)` (the exact function its entry guard runs) over in-memory stdout/stderr, so a
 * plan / usage / validation case costs no node boot + module graph load. Cases that exercise a signal, the
 * process exit itself, or a dispatched job child keep spawning the real script.
 *
 * `runKovoDispatchCli` threads `env` / `cwd` through the dispatcher's host seam, so concurrent cases never share
 * process globals. `pool-scheduler` reads `process.env` below `main`, so `runPoolSchedulerCli` applies `env`
 * through `withEnv` for the call: run it only from a case that no sibling case overlaps.
 */
import { join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { withEnv } from './with-env.ts'

const SCRIPTS = resolve(fileURLToPath(new URL('../../scripts', import.meta.url)))

type CliIo = { readonly stdout: MemoryStream; readonly stderr: MemoryStream }
type DispatchHost = CliIo & {
  readonly env: Readonly<Record<string, string | undefined>>
  readonly cwd: string
}
const { main: dispatchMain } = (await import(
  pathToFileURL(join(SCRIPTS, 'kovo-dispatch.mjs')).href
)) as {
  main: (argv: readonly string[], host: DispatchHost) => Promise<number>
}
const { main: poolSchedulerMain } = (await import(
  pathToFileURL(join(SCRIPTS, 'pool-scheduler.mjs')).href
)) as {
  main: (argv: readonly string[], io: CliIo) => Promise<number>
}

/** What a finished `spawnSync` of the script reports: exit code + the full stdout / stderr text. */
export interface CliResult {
  readonly code: number
  readonly stdout: string
  readonly stderr: string
}

/** A non-TTY write sink (what a piped child's stdout / stderr is), accumulating every chunk as utf8 text. */
class MemoryStream {
  text = ''
  readonly isTTY = false
  write(chunk: string | Uint8Array, ...rest: unknown[]): boolean {
    this.text += typeof chunk === 'string' ? chunk : Buffer.from(chunk).toString('utf8')
    const done = rest.find(r => typeof r === 'function') as (() => void) | undefined
    done?.()
    return true
  }
}

async function capture(run: (io: CliIo) => Promise<number>): Promise<CliResult> {
  const io = { stdout: new MemoryStream(), stderr: new MemoryStream() }
  const code = await run(io)
  return { code, stdout: io.stdout.text, stderr: io.stderr.text }
}

/** `kovo-dispatch.mjs <args>` run in `cwd` with exactly `env` (no ambient `process.env` merge). */
export function runKovoDispatchCli(
  args: readonly string[],
  host: { readonly cwd: string; readonly env: Readonly<Record<string, string | undefined>> },
): Promise<CliResult> {
  return capture(io => dispatchMain(args, { ...io, env: host.env, cwd: host.cwd }))
}

/** `pool-scheduler.mjs <args>` with `env` overriding `process.env` for the call (`undefined` deletes a key). */
export function runPoolSchedulerCli(
  args: readonly string[],
  env: Readonly<Record<string, string | undefined>>,
): Promise<CliResult> {
  return withEnv(env, () => capture(io => poolSchedulerMain(args, io)))
}
