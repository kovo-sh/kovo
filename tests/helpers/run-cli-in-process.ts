/**
 * In-process twin of `spawnSync(process.execPath, [script, ...argv], { encoding: 'utf8' })` for repo CLIs that export
 * `main(argv) => number | void | Promise<number | void>`: skips the per-spawn Node + ESM + type-strip startup.
 *
 * Hermetic by construction:
 * - stdout/stderr: `process.stdout.write` / `process.stderr.write` are routed through an `AsyncLocalStorage` scope, so
 *   only writes issued by the CLI run are captured; anything else (the test runner's own reporter stream) passes through.
 * - exit: `process.exit(code)` inside the run throws a private sentinel mapped to `status`; outside it is untouched.
 *   Status precedence mirrors the real entrypoints: `process.exit(code)` > a numeric `main` return > `process.exitCode`.
 * - env / cwd / stdin / exitCode: scoped for the run and restored in `finally` (the whole env snapshot is restored, so
 *   a CLI that mutates `process.env` cannot leak either). `env` is an overlay on the current env (`undefined` deletes a
 *   key). With `script`, `process.argv` / `process.execArgv` are those of a started `node <script> ...argv`: a test runner
 *   sets its own (the gate's warm worker: the relative test path, `--test`), and entry guards and the lease ledger read them.
 *   `stdin` is served as `process.stdin` (empty and already ended when omitted, like a `spawnSync` pipe).
 * - runs are serialized: process-global state is swapped, so two overlapping runs would observe each other.
 * A non-exit throw is re-raised (a real process would crash with a stack trace; never guess a status for it).
 */
import { AsyncLocalStorage } from 'node:async_hooks'
import { Readable } from 'node:stream'

/** `argv` is a fresh mutable copy per run, so mains typed `string[]` or `readonly string[]` both fit. */
export type CliMain = (argv: string[]) => number | void | Promise<number | void>

export interface CliRunOptions {
  readonly cwd?: string
  readonly env?: Readonly<Record<string, string | undefined>>
  readonly stdin?: string
  /** Absolute path of the program this run stands for. */
  readonly script?: string
}

export interface CliRunResult {
  readonly status: number
  readonly stdout: string
  readonly stderr: string
}

/** The process's own env while a run has its env in place of it. */
let outerEnv: NodeJS.ProcessEnv | null = null
/** This process's own env, also for a caller beside a run: `process.env` is that run's until it ends. */
export const ownEnv = (): NodeJS.ProcessEnv => ({ ...(outerEnv ?? process.env) })

/** The `env` overlay that leaves a run with exactly `env`: every other key of this process is deleted for the run. */
export const exactEnv = (env: NodeJS.ProcessEnv): Record<string, string | undefined> => ({
  ...Object.fromEntries(Object.keys(ownEnv()).map(k => [k, undefined])),
  ...env,
})

interface Capture {
  stdout: string
  stderr: string
}

class CliExit {
  readonly code: number
  constructor(code: number) {
    this.code = code
  }
}

const scope = new AsyncLocalStorage<Capture>()
let queue: Promise<unknown> = Promise.resolve()

type Restore = () => void

/** Shadows `obj[key]` with an own data property; the restorer puts back the exact original descriptor (or none). */
function shadow<T extends object>(obj: T, key: PropertyKey, value: unknown): Restore {
  const original = Object.getOwnPropertyDescriptor(obj, key)
  Object.defineProperty(obj, key, {
    value,
    configurable: true,
    writable: true,
    enumerable: original?.enumerable ?? false,
  })
  return () => {
    if (original === undefined) Reflect.deleteProperty(obj, key)
    else Object.defineProperty(obj, key, original)
  }
}

function chunkText(chunk: unknown, encoding: unknown): string {
  if (typeof chunk === 'string')
    return typeof encoding === 'string' && encoding !== 'utf8' && encoding !== 'utf-8'
      ? Buffer.from(chunk, encoding as BufferEncoding).toString('utf8')
      : chunk
  if (chunk instanceof Uint8Array)
    return Buffer.from(chunk.buffer, chunk.byteOffset, chunk.byteLength).toString('utf8')
  throw new TypeError(`runCliInProcess: unsupported stream chunk ${typeof chunk}`)
}

function captureWrites(stream: NodeJS.WriteStream, key: 'stdout' | 'stderr'): Restore {
  const passthrough = stream.write
  function write(this: NodeJS.WriteStream, ...args: unknown[]): boolean {
    const capture = scope.getStore()
    if (capture === undefined) return Reflect.apply(passthrough, this, args) as boolean
    const [chunk, encoding, cb] = args
    capture[key] += chunkText(chunk, encoding)
    const done = typeof encoding === 'function' ? encoding : cb
    if (typeof done === 'function') process.nextTick(done as () => void)
    return true
  }
  return shadow(stream, 'write', write)
}

function exitStatus(code: unknown): number {
  if (code === undefined || code === null) return 0
  const n = Number(code)
  if (!Number.isInteger(n))
    throw new TypeError(`runCliInProcess: non-integer exit code ${String(code)}`)
  return n
}

function scopeEnv(overlay: Readonly<Record<string, string | undefined>>): Restore {
  const snapshot = { ...process.env }
  outerEnv = snapshot
  for (const [k, v] of Object.entries(overlay)) {
    if (v === undefined) delete process.env[k]
    else process.env[k] = v
  }
  return () => {
    for (const k of Object.keys(process.env)) if (!(k in snapshot)) delete process.env[k]
    for (const [k, v] of Object.entries(snapshot)) if (process.env[k] !== v) process.env[k] = v
    outerEnv = null
  }
}

async function runScoped(
  main: CliMain,
  argv: readonly string[],
  opts: CliRunOptions,
): Promise<CliRunResult> {
  const capture: Capture = { stdout: '', stderr: '' }
  const restores: Restore[] = []
  const cwd = process.cwd()
  const exitCode = process.exitCode
  try {
    restores.push(scopeEnv(opts.env ?? {}))
    restores.push(captureWrites(process.stdout, 'stdout'), captureWrites(process.stderr, 'stderr'))
    const realExit = process.exit
    restores.push(
      shadow(process, 'exit', (code?: unknown): never => {
        if (scope.getStore() === capture) throw new CliExit(exitStatus(code ?? process.exitCode))
        return Reflect.apply(realExit, process, [code]) as never
      }),
    )
    const input =
      opts.stdin === undefined || opts.stdin === '' ? [] : [Buffer.from(opts.stdin, 'utf8')]
    restores.push(shadow(process, 'stdin', Readable.from(input)))
    if (opts.script !== undefined)
      restores.push(
        shadow(process, 'argv', [process.execPath, opts.script, ...argv]),
        shadow(process, 'execArgv', []),
      )
    process.exitCode = undefined
    if (opts.cwd !== undefined) process.chdir(opts.cwd)
    let status: number
    try {
      const returned = await scope.run(capture, () => main([...argv]))
      status = typeof returned === 'number' ? exitStatus(returned) : exitStatus(process.exitCode)
    } catch (err) {
      if (!(err instanceof CliExit)) throw err
      status = err.code
    }
    return { status, stdout: capture.stdout, stderr: capture.stderr }
  } finally {
    for (const restore of restores.reverse()) restore()
    if (process.cwd() !== cwd) process.chdir(cwd)
    process.exitCode = exitCode
  }
}

/** Runs one CLI `main` in this process with the `spawnSync` result shape (`status`, utf8 `stdout`, `stderr`). */
export function runCliInProcess(
  main: CliMain,
  argv: readonly string[],
  opts: CliRunOptions = {},
): Promise<CliRunResult> {
  const run = queue.then(() => runScoped(main, argv, opts))
  queue = run.catch(() => undefined)
  return run
}
