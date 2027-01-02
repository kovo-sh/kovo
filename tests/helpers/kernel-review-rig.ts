/**
 * Runs the two kernel-review scripts a suite would start as child processes inside the test process instead: the real
 * `main` of `scripts/check-kernel-review.ts` and the real `train-parity` command of the review chain, with the arguments,
 * working directory and environment the child would have had. Starting node and loading TypeScript is most of such a
 * child's CPU, and one review starts five of them.
 *
 * Both scripts are synchronous. Two runs share loaded code and one memo, the parsed kernel manifest, keyed by its path, size
 * and modification time (scripts/kernel-manifest-membership.ts): a case needs a repo directory of its own, and one that
 * rewrites its manifest needs the real processes. Every other command (git, the formatter, the repro gate, a fuzzer) is
 * still started as a process.
 */
import assert from 'node:assert/strict'
import { AsyncLocalStorage } from 'node:async_hooks'
import childProcess, { type SpawnSyncOptions } from 'node:child_process'
import { syncBuiltinESMExports } from 'node:module'
import { join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { main as checkKernelReview } from '../../scripts/check-kernel-review.ts'

const REPO_ROOT = resolve(fileURLToPath(new URL('../..', import.meta.url)))
const CHAIN = join(REPO_ROOT, 'scripts/lib/kovo-dispatch-kernel-review.mjs')
const { trainParityMain } = (await import(pathToFileURL(CHAIN).href)) as {
  trainParityMain: (argv: readonly string[]) => number
}

/** Script path -> its command line entry. */
const SCRIPTS: ReadonlyMap<string, (argv: string[]) => number> = new Map<
  string,
  (argv: string[]) => number
>([
  [join(REPO_ROOT, 'scripts/check-kernel-review.ts'), checkKernelReview],
  [CHAIN, trainParityMain],
])

/** What a child process would have been started with. */
interface ChildStart {
  readonly script: string
  readonly argv: readonly string[]
  readonly cwd: string
  readonly env: NodeJS.ProcessEnv
}
interface Said {
  stdout: string
  stderr: string
}

/** Changes the process's own environment in place: `os.homedir()` and native code read that one, not a replaced object. */
function setEnv(env: NodeJS.ProcessEnv): void {
  for (const key of Object.keys(process.env)) if (env[key] === undefined) delete process.env[key]
  for (const [key, value] of Object.entries(env)) if (value !== undefined) process.env[key] = value
}

const saying = new AsyncLocalStorage<Said>()

/**
 * This process as a child started with `child` would be; returns how to undo it. Only what the script writes is captured:
 * the test runner reports through the same stdout and may do so while an asynchronous script waits.
 */
function become(child: ChildStart): () => void {
  const { argv, exit, exitCode, stdout, stderr } = process
  const [env, cwd] = [{ ...process.env }, process.cwd()]
  const write = { stdout: stdout.write, stderr: stderr.write }
  const capture = (to: 'stdout' | 'stderr') =>
    function (this: NodeJS.WriteStream, ...args: Parameters<NodeJS.WriteStream['write']>) {
      const said = saying.getStore()
      if (!said) return write[to].apply(this, args)
      const [text] = args
      said[to] += typeof text === 'string' ? text : Buffer.from(text).toString('utf8')
      return true
    } as NodeJS.WriteStream['write']
  const undo = () => {
    stdout.write = write.stdout
    stderr.write = write.stderr
    Object.assign(process, { argv, exit, exitCode })
    process.chdir(cwd)
    setEnv(env)
  }
  try {
    process.chdir(child.cwd)
    setEnv(child.env)
    process.argv = [process.execPath, child.script, ...child.argv]
    process.exitCode = undefined
    process.exit = code => {
      throw new Error(`${child.script} called process.exit(${code}): run it as a real process`)
    }
    stdout.write = capture('stdout')
    stderr.write = capture('stderr')
    return undo
  } catch (error) {
    undo()
    throw error
  }
}

export type Ended = { readonly status: number } & Readonly<Said>
/** As node ends a child whose entry throws. */
const thrown = (said: Said, error: unknown): Ended => ({
  status: 1,
  stdout: said.stdout,
  stderr: `${said.stderr}${(error as Error).stack ?? error}\n`,
})

function runAsChild(child: ChildStart, run: () => number): Ended {
  const said: Said = { stdout: '', stderr: '' }
  const undo = become(child)
  try {
    return { status: saying.run(said, run), ...said }
  } catch (error) {
    return thrown(said, error)
  } finally {
    undo()
  }
}

/** `runAsChild` for an asynchronous script; nothing else of the test may run meanwhile. */
export async function runAsyncAsChild(
  child: ChildStart,
  run: () => Promise<number>,
): Promise<Ended> {
  const said: Said = { stdout: '', stderr: '' }
  const undo = become(child)
  try {
    return { status: await saying.run(said, run), ...said }
  } catch (error) {
    return thrown(said, error)
  } finally {
    undo()
  }
}

/** Output without its running time, the one part that differs between two runs of the same check. */
const timeless = (text: string) => text.replace(/"durationMs": \d+|\d+ms\b/g, '<ms>')

type ReviewScriptEnd =
  | 'scripts/check-kernel-review.ts exit 0'
  | 'scripts/lib/kovo-dispatch-kernel-review.mjs exit 0'

/**
 * From here on `spawnSync` in this process runs the two scripts here, whoever calls it (the suite, the chain, the merge
 * train's own `trainKernelReview`). The first run that ends as one of `alsoAsProcess` is repeated as the real child
 * process, which must end and answer the same; `unproven()` lists the ends no run has reached yet.
 */
export function runReviewScriptsInProcess(alsoAsProcess: readonly ReviewScriptEnd[] = []): {
  unproven(): readonly string[]
} {
  // The formatter otherwise starts a thread per core of the host for one small file.
  process.env.RAYON_NUM_THREADS = '1'
  const unproven = new Set<string>(alsoAsProcess)
  const real = childProcess.spawnSync
  const spawnSync = (
    command: string,
    args: readonly string[] = [],
    options: SpawnSyncOptions = {},
  ) => {
    const [script = '', ...argv] = args
    const main = command === process.execPath ? SCRIPTS.get(script) : undefined
    if (!main) return real(command, args, options)
    const { cwd = process.cwd(), env = process.env, encoding } = options
    assert.ok(encoding === 'utf8' && typeof cwd === 'string', `${script}: text and a path only`)
    const start = { script, argv, cwd, env }
    const ended = runAsChild(start, () => main(argv))
    const end = `${script.slice(REPO_ROOT.length + 1)} exit ${ended.status}`
    if (unproven.delete(end)) {
      const child = real(command, args, { ...options, encoding: 'utf8' })
      assert.equal(child.status, ended.status, `${end}: the real process\n${child.stderr}`)
      assert.equal(timeless(child.stdout), timeless(ended.stdout), end)
      assert.equal(timeless(child.stderr), timeless(ended.stderr), end)
    }
    return { ...ended, pid: 0, signal: null, output: [null, ended.stdout, ended.stderr] }
  }
  childProcess.spawnSync = spawnSync as typeof childProcess.spawnSync
  syncBuiltinESMExports()
  return { unproven: () => [...unproven] }
}
