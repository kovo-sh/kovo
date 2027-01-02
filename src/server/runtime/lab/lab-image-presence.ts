/**
 * Images a lab needs on the engine before it runs them (`layer: runtime`). Every lab `docker run` is `--pull=never`, so an
 * absent image is pulled here, once and ahead of the run, or what needs it fails with the reason the pull gave.
 */
import { workerPullTimeoutMs } from '../sandbox/worker-backend-docker.ts'
import { assertSafeLabImageReference } from './lab-proxy-spec.ts'
import type { DockerRunner } from './lab-proxy-spec.ts'

const messageOf = (err: unknown): string => (err instanceof Error ? err.message : String(err))

/** `format` of the local image `ref`; one absent locally is pulled and then inspected. */
export async function inspectOrPullImage(
  docker: DockerRunner,
  input: {
    /** What the image is for, as the error names it. */
    readonly what: string
    readonly ref: string
    readonly format: string
    /** Engine options before the verb (`--config <dir>` for a pull without credentials). */
    readonly engineOptions: readonly string[]
  },
  signal: AbortSignal | undefined,
  pullSignal: AbortSignal | undefined = signal,
): Promise<string> {
  const { what, ref, format, engineOptions } = input
  const inspect = [...engineOptions, 'image', 'inspect', '--format', format, ref]
  try {
    return await docker(inspect, signal, 'lab')
  } catch (localMiss) {
    if (signal?.aborted) throw localMiss
    try {
      await docker([...engineOptions, 'pull', '--quiet', ref], pullSignal, 'lab')
    } catch (pullErr) {
      if (signal?.aborted) throw pullErr
      throw new Error(
        `${what} "${ref}" is not present locally (${messageOf(localMiss)}) and its pull failed: ${messageOf(pullErr)}`,
        { cause: pullErr },
      )
    }
    return docker(inspect, signal, 'lab')
  }
}

/**
 * Makes sure the lab's helper image (its proxy, its volume copies) is on the engine. The pull uses the operator's own
 * registry login, since `KOVO_LAB_PROXY_IMAGE` may name a private image, and has the worker image pull's time limit.
 */
export async function ensureLabHelperImage(
  docker: DockerRunner,
  image: string,
  env: NodeJS.ProcessEnv,
  signal: AbortSignal | undefined,
): Promise<void> {
  const ref = assertSafeLabImageReference(image, 'lab helper')
  const limit = AbortSignal.timeout(workerPullTimeoutMs(undefined, env))
  const pullSignal = signal === undefined ? limit : AbortSignal.any([signal, limit])
  const input = { what: 'Lab helper image', ref, format: '{{.Id}}', engineOptions: [] }
  await inspectOrPullImage(docker, input, signal, pullSignal)
}
