/**
 * Worker threads that run one named export of a real test module (the lateral same-CWE sweep helper, the kernel
 * parity pin's own harness), so a CPU-bound pure-kernel replay fans out across a few threads while each chunk keeps
 * its own test and per-test budget. Every worker loads the module (and so the kernel graph) once and serves chunks
 * until the pool closes; a worker that errors, exits or is aborted fails its chunk loudly (never a silent pass).
 */
import { flushCompileCache } from 'node:module'
import { availableParallelism } from 'node:os'
import { Worker } from 'node:worker_threads'

/** Worker fan-out: at most 4 threads, fewer when the host or the outer runner's `--test-concurrency` is smaller. */
export function workerFanout(): number {
  const flag = '--test-concurrency'
  const index = process.execArgv.findLastIndex(arg => arg === flag || arg.startsWith(`${flag}=`))
  const arg = process.execArgv[index]
  const limit = arg === flag ? process.execArgv[index + 1] : arg?.slice(flag.length + 1)
  return Math.min(availableParallelism(), 4, Number(limit) || Infinity)
}

/**
 * Workers running `moduleUrl`'s `exportName(request)` (awaited; no test-runner preloads, `execArgv: []`). Each worker
 * starts from its own copy of `env` (default: `process.env` when the worker spawns).
 */
export class ModuleWorkerPool<Req, Res> {
  readonly #idle: Worker[] = []
  readonly #live = new Set<Worker>()
  readonly #moduleUrl: string
  readonly #exportName: string
  readonly #env: NodeJS.ProcessEnv | undefined

  constructor(moduleUrl: string, exportName: string, env?: NodeJS.ProcessEnv) {
    this.#moduleUrl = moduleUrl
    this.#exportName = exportName
    this.#env = env
  }

  /** `exportName(request)` on an idle (or new) worker; aborting `signal` terminates that worker. */
  run(request: Req, signal: AbortSignal): Promise<Res> {
    const worker = this.#idle.pop() ?? this.#spawn()
    return new Promise((resolveRun, reject) => {
      const settle = (): void => {
        signal.removeEventListener('abort', onAbort)
        worker.off('message', onMessage).off('error', onError).off('exit', onExit)
      }
      const onMessage = (response: Res): void => {
        settle()
        this.#idle.push(worker)
        resolveRun(response)
      }
      const onError = (error: unknown): void => {
        settle()
        this.#discard(worker)
        reject(error)
      }
      const onExit = (code: number): void => {
        settle()
        this.#live.delete(worker)
        reject(
          new Error(
            `${this.#exportName} worker exited with code ${code} before completing its chunk`,
          ),
        )
      }
      const onAbort = (): void => {
        settle()
        this.#discard(worker)
        reject(signal.reason)
      }
      signal.addEventListener('abort', onAbort, { once: true })
      worker.on('message', onMessage).on('error', onError).on('exit', onExit)
      worker.postMessage(request)
    })
  }

  close(): Promise<unknown> {
    const workers = [...this.#live]
    this.#live.clear()
    this.#idle.length = 0
    return Promise.all(workers.map(worker => worker.terminate()))
  }

  #spawn(): Worker {
    // The caller usually loaded `moduleUrl`'s graph itself; Node persists its compiled modules only at exit, so write
    // them out before the first worker (a `terminate()`d worker never persists its own: each would compile them cold).
    if (this.#live.size === 0) flushCompileCache()
    const boot = `const { parentPort, workerData } = require('node:worker_threads')
const mod = import(workerData.module)
parentPort.on('message', async req => parentPort.postMessage(await (await mod)[workerData.exportName](req)))`
    const worker = new Worker(boot, {
      eval: true,
      execArgv: [],
      env: this.#env ?? process.env,
      workerData: { module: this.#moduleUrl, exportName: this.#exportName },
    })
    this.#live.add(worker)
    return worker
  }

  #discard(worker: Worker): void {
    this.#live.delete(worker)
    void worker.terminate()
  }
}
