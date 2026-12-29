/**
 * The wait for a worker container that the engine creates. A busy computer can need minutes for one, so no clock ends it:
 * it ends when the engine is done, when the engine no longer answers, or, for the caller alone, when the caller stops.
 */
import { raceWithAbort } from './worker-backend-docker.ts'
import type { DockerRunner } from './worker-backend-types.ts'
import { WorkerSandboxStartupError } from './worker-sandbox-startup-error.ts'

/** How long a create usually takes at most. No limit: from then on Kovo says that it waits, and asks the engine this often. */
const USUAL_CREATE_MS = 15_000

/**
 * How long a live engine may take to say its version, also on a busy machine. The CLI tells an engine at work from a dead
 * one by the same fact (`ENGINE_ANSWER_TIMEOUT_MS`, `packages/cli/src/lab-boot-diagnostics.mjs`; a test keeps them equal).
 */
const ENGINE_ANSWER_TIMEOUT_MS = 30_000

export const SLOW_WORKER_START =
  'The container engine takes longer than usual to create a scan worker. Kovo waits for as long as the engine answers.'

/** Resolves after `ms`, or as soon as `ended` aborts. */
const pause = (ms: number, ended: AbortSignal): Promise<void> =>
  new Promise(resolve => {
    const done = () => {
      clearTimeout(timer)
      ended.removeEventListener('abort', done)
      resolve()
    }
    const timer = setTimeout(done, ms)
    ended.addEventListener('abort', done, { once: true })
  })

/** Run one create to its end. Rejects with the engine's own failure, or typed once the engine answers no `version`. */
async function createWhileEngineAnswers(
  docker: DockerRunner,
  argv: string[],
  onSlow: () => void,
): Promise<void> {
  const silent = new AbortController()
  const ended = new AbortController()
  const creating = docker(argv, silent.signal).finally(() => ended.abort())
  const watch = async (): Promise<void> => {
    for (let round = 0; ; round += 1) {
      await pause(USUAL_CREATE_MS, ended.signal)
      if (ended.signal.aborted) return
      if (round === 0) onSlow()
      const asking = AbortSignal.any([ended.signal, AbortSignal.timeout(ENGINE_ANSWER_TIMEOUT_MS)])
      const answers = await docker(['version'], asking).then(
        () => true,
        // no answer and a failed one say the same here; a create that ended meanwhile speaks for itself
        () => false,
      )
      if (ended.signal.aborted) return
      if (answers) continue
      const error = new WorkerSandboxStartupError(
        'CONTAINER_ENGINE_UNAVAILABLE',
        'the worker container engine answers no `version` while it creates a scan worker',
      )
      silent.abort(error)
      throw error
    }
  }
  await Promise.race([creating, watch().then(() => creating)])
}

/** The create of one worker container, and the removal that waits for it. */
export class WorkerCreate {
  private creating: Promise<void> | null = null

  /** Rejects at once when `signal` aborts; the engine still finishes its create, which {@link remove} waits for. */
  async run(
    docker: DockerRunner,
    argv: string[],
    signal: AbortSignal,
    onSlow: () => void,
  ): Promise<void> {
    signal.throwIfAborted()
    const creating = createWhileEngineAnswers(docker, argv, () => {
      if (!signal.aborted) onSlow()
    }).finally(() => {
      this.creating = null
    })
    this.creating = creating
    await raceWithAbort(creating, signal)
  }

  /**
   * Run `teardown` once the engine is done with the create: before that there is no container to remove, and one that
   * appears later would stay. A caller that stopped is not held up: the teardown then follows on its own.
   */
  async remove(teardown: () => Promise<void>): Promise<void> {
    if (this.creating === null) return await teardown()
    this.creating
      .then(teardown, teardown)
      .catch((error: unknown) =>
        console.warn('[worker-docker] teardown of an abandoned worker failed:', error),
      )
  }
}
