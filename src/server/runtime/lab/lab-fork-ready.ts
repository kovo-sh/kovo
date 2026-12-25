/**
 * Liveness-raced container readiness (`layer: runtime`): the ONE poller behind a lab sidecar's port wait
 * (`lab-proxy-relay.ts` `waitForContainerPort`) and a cloned fork server's readiness (`lab-fork-cloned-server.ts`).
 * Every failed probe is followed by one read of the container's engine `State`: a container that stopped (or is gone)
 * can never become ready, so the wait rejects on that tick with its state and sanitized log tail instead of polling a
 * dead container until the deadline. An unreadable state attests nothing: the wait goes on, and reports it at the end.
 */
import { channel } from 'node:diagnostics_channel'
import { setTimeout as delay } from 'node:timers/promises'
import { z } from 'zod'
import { LAB_EXIT_INSPECT_TIMEOUT_MS } from '../../core/budgets/run-safety-budgets-lab.ts'
import { withLabContainerExitDiagnostics } from './lab-container-exit-diagnostics.ts'
import type { DockerRunner } from './lab-proxy-spec.ts'

const readyAttested = channel('lab.fork.ready_attested')

const READY_POLL_INTERVAL_MS = 150

const containerStatusSchema = z.object({ Status: z.string(), ExitCode: z.number() })

/** `stopped` only on the engine's own answer; `unreadable` (daemon error, unknown shape) settles nothing. */
type ContainerLiveness =
  | { readonly kind: 'live' }
  | { readonly kind: 'stopped'; readonly detail: string }
  | { readonly kind: 'unreadable'; readonly error: unknown }

async function containerLiveness(
  docker: DockerRunner,
  containerName: string,
  signal: AbortSignal,
): Promise<ContainerLiveness> {
  try {
    const raw = await docker(
      ['inspect', '--type', 'container', '--format', '{{json .State}}', containerName],
      signal,
    )
    const state = containerStatusSchema.parse(JSON.parse(raw.trim()) as unknown)
    switch (state.Status) {
      // Docker / Podman terminal states; `created`, `restarting` and `paused` can still reach `running`.
      case 'exited':
      case 'dead':
      case 'stopped':
      case 'removing':
        return { kind: 'stopped', detail: `status=${state.Status} exitCode=${state.ExitCode}` }
      default:
        return { kind: 'live' }
    }
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error)
    return /no such (container|object)/i.test(message)
      ? { kind: 'stopped', detail: 'the engine no longer holds it' }
      : { kind: 'unreadable', error }
  }
}

/** A container that stopped always rejects; whether an expired deadline is fatal is the caller's decision. */
export type ReadyOutcome =
  | { readonly kind: 'ready' }
  | { readonly kind: 'timed_out'; readonly lastError: unknown }

/**
 * Poll `probeArgv` (an admitted `exec`) until it succeeds, `timeoutMs` passes, `signal` aborts (rejects with its
 * reason) or the container stops (rejects with `withLabContainerExitDiagnostics`). At least one probe always runs.
 */
export async function readyOrExit(
  docker: DockerRunner,
  input: {
    readonly containerName: string
    readonly probeArgv: (signal: AbortSignal) => Promise<readonly string[]>
    readonly timeoutMs: number
    /** Bound of one probe, so a wedged `exec` never hides the container's exit until the deadline. */
    readonly attemptTimeoutMs: number
    readonly signal: AbortSignal
  },
): Promise<ReadyOutcome> {
  const { containerName, signal } = input
  const deadline = Date.now() + input.timeoutMs
  const bounded = (ms: number) => AbortSignal.any([signal, AbortSignal.timeout(ms)])
  for (;;) {
    signal.throwIfAborted()
    let lastError: unknown
    try {
      const attempt = bounded(input.attemptTimeoutMs)
      await docker([...(await input.probeArgv(attempt))], attempt)
      readyAttested.publish({ containerName })
      return { kind: 'ready' }
    } catch (probeError) {
      signal.throwIfAborted()
      lastError = probeError
    }
    const liveness = await containerLiveness(
      docker,
      containerName,
      bounded(LAB_EXIT_INSPECT_TIMEOUT_MS),
    )
    signal.throwIfAborted()
    if (liveness.kind === 'stopped')
      throw await withLabContainerExitDiagnostics(
        docker,
        containerName,
        new Error(`container ${containerName} stopped before it was ready (${liveness.detail})`, {
          cause: lastError,
        }),
      )
    if (liveness.kind === 'unreadable')
      lastError = new AggregateError(
        [lastError, liveness.error],
        `${containerName}: readiness probe failed and its state is unreadable`,
      )
    if (Date.now() >= deadline) return { kind: 'timed_out', lastError }
    await delay(READY_POLL_INTERVAL_MS, undefined, { signal })
  }
}
