/**
 * In-process twin of `spawnSync(process.execPath, [script, ...argv], { encoding: 'utf8' })` for repo CLIs that export
 * `main(argv) => number | void | Promise<number | void>`: skips the per-spawn Node + ESM + type-strip startup.
 *
 * Hermetic by construction: what a run sees of its process belongs to its async context, and the process is as it was once
 * no run is left.
 * - stdout/stderr: only writes issued by the CLI run are captured; anything else (the test runner's own reporter stream)
 *   passes through.
 * - exit: `process.exit(code)` inside the run throws a private sentinel mapped to `status`; outside it is untouched.
 *   Status precedence mirrors the real entrypoints: `process.exit(code)` > a numeric `main` return > `process.exitCode`.
 * - argv: with `script`, `process.argv` / `process.execArgv` are those of a started `node <script> ...argv`: a test runner
 *   sets its own (the gate's warm worker: the relative test path, `--test`), and entry guards and the lease ledger read them.
 * A non-exit throw is re-raised (a real process would crash with a stack trace; never guess a status for it).
 *
 * `runCliInProcess` takes turns: env, cwd, stdin and exitCode are the process's own, set for the run and restored after it
 * (the whole env snapshot, so a CLI that mutates `process.env` cannot leak either). `env` is an overlay on the current env
 * (`undefined` deletes a key). `stdin` is served as `process.stdin` (empty and already ended when omitted, like a
 * `spawnSync` pipe).
 *
 * `runCliBeside` lets runs overlap: each has an environment (also `os.homedir()` and the default of what it starts) and a
 * folder of its own, and node scripts it starts can run in here too. Modules are shared, and there is no stdin or exitCode
 * of its own: a script that keeps state of one run in a module, reads its environment while it loads, blocks its process
 * for long or opens a file by a relative path needs a turn or a process.
 */
import { AsyncLocalStorage } from 'node:async_hooks'
import childProcess, {
  type ChildProcess,
  type SpawnOptions,
  type SpawnSyncOptions,
} from 'node:child_process'
import { EventEmitter } from 'node:events'
import { syncBuiltinESMExports } from 'node:module'
import os from 'node:os'
import { PassThrough, Readable } from 'node:stream'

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

/** The `env` overlay that leaves a run with exactly `env`: every other key of this process is deleted for the run. */
export const exactEnv = (env: NodeJS.ProcessEnv): Record<string, string | undefined> => ({
  ...Object.fromEntries(Object.keys(process.env).map(k => [k, undefined])),
  ...env,
})

type Write = (text: string) => void
interface Output {
  readonly stdout: Write
  readonly stderr: Write
}
/** A node script that runs in here when a run starts it: its `main`, or what gives its caller a child process. */
type Here =
  | { readonly main: (argv: string[]) => number | Promise<number> }
  | { readonly start: (argv: readonly string[], options: SpawnOptions) => ChildProcess }
export type StartsHere = (script: string, argv: readonly string[]) => Here | null
/** What a run that overlaps others has of its own. */
interface Beside {
  readonly env: NodeJS.ProcessEnv
  readonly cwd: string
  readonly startsHere: StartsHere
}
/** What a run sees of its process; absent: the process's own. */
interface Place extends Output {
  readonly argv?: string[]
  readonly stdin?: Readable
  readonly beside?: Beside
}

class CliExit {
  readonly code: number
  constructor(code: number) {
    this.code = code
  }
}

const scope = new AsyncLocalStorage<Place>()
let queue: Promise<unknown> = Promise.resolve()

type Restore = () => void

/** Replaces `obj[key]`; the restorer puts back the exact original descriptor (or none). */
function replace<T extends object>(obj: T, key: keyof T, by: PropertyDescriptor): Restore {
  const original = Object.getOwnPropertyDescriptor(obj, key)
  Object.defineProperty(obj, key, { configurable: true, enumerable: original?.enumerable, ...by })
  return () => {
    if (original === undefined) Reflect.deleteProperty(obj, key)
    else Object.defineProperty(obj, key, original)
  }
}
/** `process[key]` is `of(place)` in a run that has one, and the process's own everywhere else. */
function perRun(key: 'env' | 'argv' | 'execArgv' | 'stdin', of: (at: Place) => unknown): Restore {
  const own = Object.getOwnPropertyDescriptor(process, key)
  const get = () => {
    const at = scope.getStore()
    return (at && of(at)) ?? (own?.get ? Reflect.apply(own.get, process, []) : own?.value)
  }
  return replace(process, key, { get })
}
/** `obj[key]` with its calls through `apply`. */
const wrap = <T extends object>(obj: T, key: keyof T, apply: ProxyHandler<never>['apply']) =>
  replace(obj, key, { value: new Proxy(obj[key] as never, { apply }), writable: true })

function chunkText(chunk: unknown, encoding: unknown): string {
  if (typeof chunk === 'string')
    return typeof encoding === 'string' && encoding !== 'utf8' && encoding !== 'utf-8'
      ? Buffer.from(chunk, encoding as BufferEncoding).toString('utf8')
      : chunk
  if (chunk instanceof Uint8Array)
    return Buffer.from(chunk.buffer, chunk.byteOffset, chunk.byteLength).toString('utf8')
  throw new TypeError(`runCliInProcess: unsupported stream chunk ${typeof chunk}`)
}

const captureWrites = (key: keyof Output): Restore =>
  wrap(process[key], 'write', (passthrough, stream, args: unknown[]) => {
    const at = scope.getStore()
    if (at === undefined) return Reflect.apply(passthrough, stream, args)
    const [chunk, encoding, cb] = args
    at[key](chunkText(chunk, encoding))
    const done = typeof encoding === 'function' ? encoding : cb
    if (typeof done === 'function') process.nextTick(done as () => void)
    return true
  })

function exitStatus(code: unknown): number {
  if (code === undefined || code === null) return 0
  const n = Number(code)
  if (!Number.isInteger(n))
    throw new TypeError(`runCliInProcess: non-integer exit code ${String(code)}`)
  return n
}

function scopeEnv(overlay: Readonly<Record<string, string | undefined>>): Restore {
  const snapshot = { ...process.env }
  for (const [k, v] of Object.entries(overlay)) {
    if (v === undefined) delete process.env[k]
    else process.env[k] = v
  }
  return () => {
    for (const k of Object.keys(process.env)) if (!(k in snapshot)) delete process.env[k]
    for (const [k, v] of Object.entries(snapshot)) if (process.env[k] !== v) process.env[k] = v
  }
}

/** `(file, args?, options?, ...)` of a child_process call: what a run beside others starts is in that run's folder. */
function inItsFolder(call: unknown[]): unknown[] {
  const cwd = scope.getStore()?.beside?.cwd
  if (cwd === undefined) return call
  const i = Array.isArray(call[1]) ? 2 : 1
  const given = typeof call[i] === 'object' && call[i] !== null
  const options = { ...(given ? (call[i] as SpawnOptions) : {}) }
  options.cwd ??= cwd
  return [...call.slice(0, i), options, ...call.slice(given || call[i] === undefined ? i + 1 : i)]
}
type Call<O> = [file: string, argv: readonly string[], options: O]
const entryOf = (file: string, [script = '', ...argv]: readonly string[]) =>
  file === process.execPath ? scope.getStore()?.beside?.startsHere(script, argv) : null

/** Where a script runs that the current run starts with `options`. */
const childPlace = (
  [script = '', ...argv]: readonly string[],
  { env, cwd }: SpawnOptions | SpawnSyncOptions,
  output: Output,
): Place => ({
  ...output,
  argv: [process.execPath, script, ...argv],
  beside: {
    env: { ...(env ?? process.env) },
    cwd: String(cwd),
    startsHere: scope.getStore()!.beside!.startsHere,
  },
})

/** The child process a caller of `spawn` gets for a run in here: output on pipes, no stdin, and nothing to stop. */
function startHere(main: CliMain, argv: readonly string[], options: SpawnOptions): ChildProcess {
  if (String(options.stdio) !== 'ignore,pipe,pipe')
    throw new Error(`${argv[0]}: a script that runs in here has output on pipes and no stdin`)
  const [stdout, stderr] = [new PassThrough(), new PassThrough()]
  const ended = { exitCode: null as number | null, signalCode: null, pid: undefined }
  const child = Object.assign(new EventEmitter(), { stdout, stderr, ...ended })
  const output = { stdout: (c: string) => stdout.write(c), stderr: (c: string) => stderr.write(c) }
  const at = childPlace(argv, options, output)
  // It begins once its caller has returned. A rejection is a fault no caller of the entry handles: it fails the test file.
  setImmediate(async () => {
    child.exitCode = await runIn(at, main, argv.slice(1))
    child.emit('exit', child.exitCode, null)
    child.emit('close', child.exitCode, null)
  })
  return child as unknown as ChildProcess
}

const captured = () => {
  const said = { stdout: '', stderr: '' }
  const stdout: Write = text => void (said.stdout += text)
  const stderr: Write = text => void (said.stderr += text)
  return { said, output: { stdout, stderr } }
}

function install(): Restore[] {
  return [
    noneLeft(),
    captureWrites('stdout'),
    captureWrites('stderr'),
    perRun('env', at => at.beside?.env),
    perRun('argv', at => at.argv),
    perRun('execArgv', at => at.argv && []),
    perRun('stdin', at => at.stdin),
    wrap(process, 'exit', (realExit, _, [code]: unknown[]) => {
      if (scope.getStore()) throw new CliExit(exitStatus(code ?? process.exitCode))
      return Reflect.apply(realExit, process, [code])
    }),
    wrap(process, 'cwd', cwd => scope.getStore()?.beside?.cwd ?? Reflect.apply(cwd, process, [])),
    wrap(os, 'homedir', own => scope.getStore()?.beside?.env.HOME ?? Reflect.apply(own, os, [])),
    wrap(os, 'tmpdir', own => scope.getStore()?.beside?.env.TMPDIR ?? Reflect.apply(own, os, [])),
    ...(['execFile', 'execFileSync'] as const).map(name =>
      wrap(childProcess, name, (start, self, call: unknown[]) =>
        Reflect.apply(start, self, inItsFolder(call)),
      ),
    ),
    wrap(childProcess, 'spawn', (spawn, self, call: unknown[]) => {
      const started = inItsFolder(call) as Call<SpawnOptions>
      const [file, argv, options] = started
      const entry = entryOf(file, argv)
      if (!entry) return Reflect.apply(spawn, self, started)
      return 'start' in entry
        ? entry.start(argv.slice(1), options)
        : startHere(entry.main, argv, options)
    }),
    wrap(childProcess, 'spawnSync', (spawnSync, self, call: unknown[]) => {
      const started = inItsFolder(call) as Call<SpawnSyncOptions>
      const [file, argv, options] = started
      const entry = entryOf(file, argv)
      if (!entry || !('main' in entry)) return Reflect.apply(spawnSync, self, started)
      if (options.encoding !== 'utf8') throw new Error(`${argv[0]}: its output is text only`)
      const { said, output } = captured()
      const at = childPlace(argv, options, output)
      const status = scope.run(at, () => entry.main(argv.slice(1)))
      if (typeof status !== 'number')
        throw new Error(`${argv[0]} is asynchronous: start it as a process`)
      return { ...said, status, pid: 0, signal: null, output: [null, said.stdout, said.stderr] }
    }),
  ]
}

const handlers = () =>
  (['SIGTERM', 'SIGINT', 'SIGHUP'] as const).flatMap(s =>
    process.listeners(s).map(f => [s, f] as const),
  )
/** Nothing in here ends with a run, so a signal handler it leaves would keep the test process from ending. */
function noneLeft(): Restore {
  const before = new Set<unknown>(handlers().map(([, f]) => f))
  return () => {
    const left = handlers().filter(([, f]) => !before.has(f))
    if (left.length > 0)
      throw new Error(`a run left handlers: ${left.map(l => l.join(' ')).join('\n')}`)
  }
}

let active = 0
let installed: Restore[] = []
/** `main` in its place: its exit code. */
async function runIn(at: Place, main: CliMain, argv: readonly string[]): Promise<number> {
  if (active++ === 0) {
    installed = install()
    syncBuiltinESMExports()
  }
  try {
    const returned = await scope.run(at, () => main([...argv]))
    return exitStatus(typeof returned === 'number' ? returned : process.exitCode)
  } catch (err) {
    if (!(err instanceof CliExit)) throw err
    return err.code
  } finally {
    if (--active === 0) {
      const [check, ...patches] = installed
      for (const restore of patches.reverse()) restore()
      syncBuiltinESMExports()
      check!()
    }
  }
}

async function runInTurn(
  main: CliMain,
  argv: readonly string[],
  opts: CliRunOptions,
): Promise<CliRunResult> {
  const { said, output } = captured()
  const cwd = process.cwd()
  const exitCode = process.exitCode
  const restoreEnv = scopeEnv(opts.env ?? {})
  try {
    process.exitCode = undefined
    if (opts.cwd !== undefined) process.chdir(opts.cwd)
    const stdin = Readable.from(opts.stdin ? [Buffer.from(opts.stdin, 'utf8')] : [])
    const program = opts.script && { argv: [process.execPath, opts.script, ...argv] }
    const status = await runIn({ ...output, stdin, ...program }, main, argv)
    return { status, ...said }
  } finally {
    restoreEnv()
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
  const run = queue.then(() => runInTurn(main, argv, opts))
  queue = run.catch(() => undefined)
  return run
}

/**
 * The same beside other runs, with exactly `env`. A stream that `o` sends elsewhere is not in the result. `startsHere` names
 * the node scripts it starts that run in here as well; the others are processes.
 */
export async function runCliBeside(
  main: (argv: string[]) => number | Promise<number>,
  argv: readonly string[],
  o: Partial<Output> & Pick<Beside, 'env' | 'cwd'> & { script: string; startsHere?: StartsHere },
): Promise<CliRunResult> {
  const { script, env, cwd, startsHere = () => null, ...sinks } = o
  const { said, output } = captured()
  const beside = { env: { ...env }, cwd, startsHere }
  const at = { ...output, ...sinks, argv: [process.execPath, script, ...argv], beside }
  const status = await runIn(at, main, argv)
  return { status, ...said }
}
