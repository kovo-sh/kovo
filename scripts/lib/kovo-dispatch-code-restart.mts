/**
 * One dispatcher run, one version of the code. The dispatcher runs from the shared checkout, which moves with every
 * landing, and loads part of its modules lazily: a run that waited an hour used to mix modules of two versions.
 *
 * `holdDispatchCode` reads the code tree once, at the start of a real run:
 *  - every module loaded later comes from that copy, never from a newer file (`registerHooks`). So a wait after work
 *    has started (pool, a DAG node's queue, red main) needs no list of modules to load before it. Only an import with
 *    a query (`merge-train-fresh-wait.mts`, which asks for the newer file) reads the disk;
 *  - `restartIfChanged`, called at admission while no job, lease, worktree or ticket exists, compares the tree with
 *    that copy (merge-train-code-freshness.mts: the train's own fingerprint and verdict). On a change the process
 *    replaces its image (`execve`): same pid, arguments, environment, working directory and open standard streams, so
 *    signals, systemd and a caller waiting on the pid notice nothing.
 *
 * The next image learns from `HANDOFF_ENV` which waits are behind it, and the log it goes on with. It is bound to the
 * pid and removed from the environment at once, so no child ever sees it. The queue claim files name the pid, which is
 * still alive: the place stays taken in between.
 *
 * A landing often moves the checkout at the very moment it admits a parked run, so the restart waits until two reads
 * of the tree agree. If the image cannot be replaced, the run goes on with the copy it holds.
 */
import { once } from 'node:events'
import { readFileSync, readdirSync } from 'node:fs'
import { registerHooks } from 'node:module'
import { dirname, join, relative } from 'node:path'
import { setImmediate as nextTurn, setTimeout as delay } from 'node:timers/promises'
import { fileURLToPath, pathToFileURL } from 'node:url'
import type { CarriedOutput } from './kovo-dispatch-compact-output.mts'
import { codeFingerprint, createCodeFreshness } from './merge-train-code-freshness.mts'

const ROOT = dirname(dirname(dirname(fileURLToPath(import.meta.url))))
/** Every directory the dispatcher imports from. */
const CODE_DIRS = ['scripts', 'src'] as const
const CODE_EXT = /\.m?[jt]s$/
const HANDOFF_ENV = 'KOVO_DISPATCH_RESTARTED'
const SETTLE_MS = 250
const SIGNALS = ['SIGINT', 'SIGTERM', 'SIGHUP'] as const

/** The last wait that is behind this run: the dispatch-wide queue, or merge-train admission (which comes after it). */
export type PassedWait = 'queue' | 'admission'
export interface RestartHandoff {
  readonly passed: PassedWait
  readonly output: CarriedOutput | null
}
export interface HeldCode {
  /** Returns only when this image goes on: `aborted` when a signal arrived meanwhile. */
  restartIfChanged(handoff: RestartHandoff): Promise<'go' | 'aborted'>
}

/** What the previous image of this process handed over; null for a first start. */
export function takeRestartHandoff(env: NodeJS.ProcessEnv): RestartHandoff | null {
  const text = env[HANDOFF_ENV]
  if (text === undefined) return null
  delete env[HANDOFF_ENV]
  const { pid, ...handoff } = JSON.parse(text) as RestartHandoff & { readonly pid: number }
  return pid === process.pid ? handoff : null
}

/** The bytes of `path`; none when a checkout removed it since it was listed (the next read then differs). */
function readIfThere(path: string): Buffer | null {
  try {
    return readFileSync(path)
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return null
    throw err
  }
}

/** Absolute path -> bytes of all code under `CODE_DIRS`, in path order. */
function readCode(): Map<string, Buffer> {
  const paths = CODE_DIRS.flatMap(dir =>
    readdirSync(join(ROOT, dir), { recursive: true, withFileTypes: true })
      .filter(e => e.isFile() && CODE_EXT.test(e.name))
      .map(e => join(e.parentPath, e.name)),
  )
  const code = new Map<string, Buffer>()
  for (const path of paths.sort()) {
    const bytes = readIfThere(path)
    if (bytes !== null) code.set(path, bytes)
  }
  return code
}

const fingerprintOf = (code: ReadonlyMap<string, Buffer>): string =>
  codeFingerprint([...code].map(([path, bytes]) => [relative(ROOT, path), bytes] as const))

const formatOf = (url: string): string => (url.endsWith('ts') ? 'module-typescript' : 'module')

/** Serve every later import of a held file from `code`, also when the file is gone from the disk by then. */
function serveHeldCode(code: ReadonlyMap<string, Buffer>): void {
  const held = new Map([...code].map(([path, bytes]) => [pathToFileURL(path).href, bytes]))
  registerHooks({
    resolve(specifier, context, nextResolve) {
      const local = specifier.startsWith('.') || specifier.startsWith('file:')
      const url = local ? URL.parse(specifier, context.parentURL)?.href : undefined
      if (url === undefined || !held.has(url)) return nextResolve(specifier, context)
      return { url, format: formatOf(url), shortCircuit: true }
    },
    load(url, context, nextLoad) {
      const source = held.get(url)
      if (source === undefined) return nextLoad(url, context)
      return { format: formatOf(url), source, shortCircuit: true }
    },
  })
}

/** The tree's fingerprint once two reads in a row agree (a checkout that is being written never does). */
async function settledFingerprint(signal: AbortSignal): Promise<string> {
  let last = fingerprintOf(readCode())
  for (;;) {
    await delay(SETTLE_MS, undefined, { signal })
    const now = fingerprintOf(readCode())
    if (now === last) return now
    last = now
  }
}

/** Replace this process's image. Throws when the system refuses; the signal listeners are back in place then. */
function replaceImage(handoff: RestartHandoff): void {
  if (!process.execve) throw new Error('process.execve is not available on this platform')
  const args = [process.execPath, ...process.execArgv, ...process.argv.slice(1)]
  const env = { ...process.env, [HANDOFF_ENV]: JSON.stringify({ pid: process.pid, ...handoff }) }
  // Default disposition from here on: a signal in this gap ends the process instead of being lost with the old image.
  const listeners = SIGNALS.map(s => [s, process.listeners(s)] as const)
  for (const s of SIGNALS) process.removeAllListeners(s)
  try {
    process.execve(process.execPath, args, env)
  } finally {
    for (const [s, fns] of listeners) for (const fn of fns) process.on(s, fn)
  }
}

const log = (line: string): void => void process.stderr.write(`[kovo-dispatch] ${line}\n`)

/** Hold the code as it is now (call it once, at the start of a real run). */
export function holdDispatchCode(): HeldCode {
  const code = readCode()
  const loaded = fingerprintOf(code)
  serveHeldCode(code)
  let started = false
  const read = (): string => {
    if (started) return fingerprintOf(readCode())
    started = true
    return loaded
  }
  const freshness = createCodeFreshness(read, log, 'CODE_CHANGED')
  return {
    async restartIfChanged(handoff) {
      const stop = new AbortController()
      const onSignal = (): void => stop.abort()
      for (const s of SIGNALS) process.on(s, onSignal)
      try {
        if (freshness.check().stale && (await settledFingerprint(stop.signal)) !== loaded) {
          log(
            `CODE_RESTART pid=${process.pid} passed=${handoff.passed}: going on with the new code`,
          )
          for (const s of [process.stdout, process.stderr])
            if (s.writableNeedDrain) await once(s, 'drain')
          await nextTurn() // a signal caught while the tree was read reaches its listener first
          if (!stop.signal.aborted) replaceImage(handoff)
        }
      } catch (err) {
        if (!stop.signal.aborted)
          log(`CODE_RESTART_FAILED ${(err as Error).message}; going on with the code of the start`)
      } finally {
        for (const s of SIGNALS) process.off(s, onSignal)
      }
      return stop.signal.aborted ? 'aborted' : 'go'
    },
  }
}
