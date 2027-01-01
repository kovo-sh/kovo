/**
 * Runs scripts a test would start as node programs inside the test process, several at a time. Starting node and loading a
 * few hundred modules is most of what such a program costs.
 *
 * Each run keeps what a process of its own would have had: environment (`process.env`, `os.homedir()` and the default of
 * what it starts itself), working directory and output. They belong to the async context of the run, so runs that overlap
 * do not see each other's, and the test outside sees its own. Modules are shared: a script that keeps state of one run in a
 * module, or reads its environment while it loads, needs a real process.
 *
 * The first run replaces globals of the process for good, so a test file that has runs in here starts with an `@isolated`
 * line: the gate's runner otherwise has other files in the same process.
 *
 * A script also needs a real process if it gets a signal, ends its process, blocks it for long or opens a file by a relative
 * path. A run here has no pid: whoever asks for it, to stop the run, gets an error.
 */
import { AsyncLocalStorage } from 'node:async_hooks'
import childProcess, {
  type ChildProcess,
  type SpawnOptions,
  type SpawnSyncOptions,
} from 'node:child_process'
import { EventEmitter } from 'node:events'
import { writeSync } from 'node:fs'
import { syncBuiltinESMExports } from 'node:module'
import os from 'node:os'
import { PassThrough } from 'node:stream'

type Write = (chunk: string | Uint8Array) => void
interface Output {
  readonly stdout: Write
  readonly stderr: Write
}
/** A script's own entry: its exit code. */
interface HereMain {
  readonly main: (argv: string[]) => number | Promise<number>
}
/** Or what gives its caller a child process without starting one. */
interface HereStart {
  readonly start: (argv: readonly string[], options: SpawnOptions) => ChildProcess
}
export type StartsHere = (script: string, argv: readonly string[]) => HereMain | HereStart | null
interface Place extends Output {
  readonly env: NodeJS.ProcessEnv
  readonly cwd: string
  readonly startsHere: StartsHere
}

const here = new AsyncLocalStorage<Place>()

/** `(file, args?, options?, ...)` of a child_process call made in a run: its children start in the run's directory. */
function inItsFolder(call: unknown[]): unknown[] {
  const at = here.getStore()
  if (!at) return call
  const i = Array.isArray(call[1]) ? 2 : 1
  const given = typeof call[i] === 'object' && call[i] !== null
  const options = { ...(given ? (call[i] as object) : {}) } as SpawnOptions
  options.cwd ??= at.cwd
  return [...call.slice(0, i), options, ...call.slice(given || call[i] === undefined ? i + 1 : i)]
}
type Call<O> = [file: string, argv: readonly string[], options: O]
const entryOf = (file: string, [script = '', ...argv]: readonly string[]) =>
  file === process.execPath ? (here.getStore()?.startsHere(script, argv) ?? null) : null

/** From the first run on; outside a run everything answers as before. */
let installed = false
function install(): void {
  if (installed) return
  installed = true
  const { env, argv, execArgv, cwd } = process
  // A module that loads during a run asks whether it is the entry: none is, and no flag of the test runner is there.
  const ofProcess = { env, argv, execArgv }
  const ofRun = (at: Place) => ({ env: at.env, argv: [process.execPath], execArgv: [] })
  for (const name of ['env', 'argv', 'execArgv'] as const)
    Object.defineProperty(process, name, {
      configurable: true,
      enumerable: true,
      get: () => {
        const at = here.getStore()
        return (at ? ofRun(at) : ofProcess)[name]
      },
    })
  process.cwd = () => here.getStore()?.cwd ?? cwd()
  const { homedir } = os
  os.homedir = () => here.getStore()?.env.HOME ?? homedir()
  for (const name of ['stdout', 'stderr'] as const) {
    const stream = process[name]
    const write = stream.write
    stream.write = function (this: NodeJS.WriteStream, ...args: Parameters<typeof write>) {
      const at = here.getStore()
      if (!at) return write.apply(this, args)
      at[name](args[0])
      return true
    } as typeof write
  }
  for (const name of ['execFile', 'execFileSync'] as const)
    Object.assign(childProcess, {
      [name]: new Proxy(childProcess[name], {
        apply: (target, self, call: unknown[]) => Reflect.apply(target, self, inItsFolder(call)),
      }),
    })
  childProcess.spawn = new Proxy(childProcess.spawn, {
    apply(target, self, call: unknown[]) {
      const started = inItsFolder(call) as Call<SpawnOptions>
      const [file, argv, options] = started
      const entry = entryOf(file, argv)
      if (!entry) return Reflect.apply(target, self, started)
      return 'start' in entry
        ? entry.start(argv.slice(1), options)
        : startHere(entry, argv, options)
    },
  })
  childProcess.spawnSync = new Proxy(childProcess.spawnSync, {
    apply(target, self, call: unknown[]) {
      const started = inItsFolder(call) as Call<SpawnSyncOptions>
      const [file, argv, options] = started
      const entry = entryOf(file, argv)
      if (!entry || !('main' in entry)) return Reflect.apply(target, self, started)
      if (options.encoding !== 'utf8') throw new Error(`${argv[0]}: its output is text only`)
      const said = { stdout: '', stderr: '' }
      const status = here.run(placeOf(options, collect(said)), () => entry.main(argv.slice(1)))
      if (typeof status !== 'number')
        throw new Error(`${argv[0]} is asynchronous: start it as a process`)
      return { ...said, status, pid: 0, signal: null, output: [null, said.stdout, said.stderr] }
    },
  })
  syncBuiltinESMExports()
}

/** Where a script runs that the current run starts with `options`. */
const placeOf = (options: SpawnOptions | SpawnSyncOptions, output: Output): Place => ({
  ...output,
  env: { ...(options.env ?? process.env) },
  cwd: String(options.cwd),
  startsHere: here.getStore()?.startsHere ?? (() => null),
})
const text = (chunk: string | Uint8Array) =>
  typeof chunk === 'string' ? chunk : Buffer.from(chunk).toString('utf8')
const collect = (said: { stdout: string; stderr: string }): Output => ({
  stdout: chunk => void (said.stdout += text(chunk)),
  stderr: chunk => void (said.stderr += text(chunk)),
})

/** The child process a caller of `spawn` gets for a run in here. It begins once that caller has returned. */
function startHere(
  { main }: HereMain,
  argv: readonly string[],
  options: SpawnOptions,
): ChildProcess {
  const stdio = Array.isArray(options.stdio) ? options.stdio : []
  if (stdio[0] !== 'ignore') throw new Error(`${argv[0]}: a script that runs in here has no stdin`)
  const sinks = stdio.slice(1, 3).map(to => {
    if (typeof to === 'number') {
      const write: Write = c => void (typeof c === 'string' ? writeSync(to, c) : writeSync(to, c))
      return { pipe: null, write }
    }
    if (to !== 'pipe') throw new Error(`${argv[0]}: output to ${String(to)}`)
    const pipe = new PassThrough()
    const write: Write = c => void pipe.write(c)
    return { pipe, write }
  })
  const [out, err] = sinks as [(typeof sinks)[0], (typeof sinks)[0]]
  const child = Object.assign(new EventEmitter(), {
    ...{ stdout: out.pipe, stderr: err.pipe, signalCode: null },
    exitCode: null as number | null,
  })
  // With its output in a file its caller asks for the pid only to stop it.
  const stop = () => {
    throw new Error(`no process to stop: start it as one (${argv.slice(1, 6).join(' ')})`)
  }
  Object.defineProperty(child, 'pid', out.pipe ? { value: undefined } : { get: stop })
  const at = placeOf(options, { stdout: out.write, stderr: err.write })
  // A rejection is a fault that no caller of the script's entry handles: it fails the test file.
  setImmediate(async () => {
    const code = await here.run(at, () => main(argv.slice(1)))
    child.exitCode = code
    child.emit('exit', code, null)
    child.emit('close', code, null)
  })
  return child as unknown as ChildProcess
}

/**
 * Run `run` as a program of its own would run, with exactly `env`; what it says is returned with its result (but for a
 * stream that `o` sends elsewhere). `startsHere` names the entry of each node script it starts that runs in here as well; the
 * others are processes.
 */
export async function inTestProcess<T>(
  o: Pick<Place, 'env' | 'cwd' | 'startsHere'> & Partial<Output>,
  run: () => Promise<T>,
): Promise<{ readonly result: T; readonly stdout: string; readonly stderr: string }> {
  install()
  const said = { stdout: '', stderr: '' }
  const result = await here.run({ ...collect(said), ...o, env: { ...o.env } }, run)
  return { result, ...said }
}
