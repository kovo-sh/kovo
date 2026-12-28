/**
 * A worker sandbox that cannot start at all: a host-attested, deterministic refusal (the engine has no safe worker
 * identity mapping, the Podman engine has no `podman` CLI, the daemon cannot mount the scratch mode,
 * the requested source root is missing) or a failed
 * create the host re-probed structurally (`image inspect` / `version` exit status, `info` fields, never engine prose). Unlike one
 * transient sandbox failure, every later shell call would fail identically, so the swarm settles the run `failed`
 * as `sandbox_unavailable` instead of burning its wall-clock budget on a dead shell.
 */
import type { DockerRunner } from './worker-backend-types.ts'
import { brandAcrossModuleCopies } from '../../core/js/module-copy-brand.ts'
import { parseProbeDoc } from './container-runtime-profile.ts'

/** Every startup refusal code (also the `workerSandboxUnavailable` class of `scripts/lib/infra-error-counters.mts`). */
export const WORKER_SANDBOX_STARTUP_CODES = [
  'ROOTLESS_DOCKER_MOUNT_IDENTITY',
  'PODMAN_CLI_UNAVAILABLE',
  'VOLUME_SUBPATH_UNSUPPORTED',
  'REPOS_MOUNT_MISSING',
  'WORKER_IMAGE_MISSING',
  'CONTAINER_ENGINE_UNAVAILABLE',
  'CONTAINER_LIMITS_UNSUPPORTED',
] as const
export type WorkerSandboxStartupCode = (typeof WORKER_SANDBOX_STARTUP_CODES)[number]

export class WorkerSandboxStartupError extends Error {
  static {
    brandAcrossModuleCopies(this, 'WorkerSandboxStartupError')
  }

  readonly code: WorkerSandboxStartupCode
  constructor(code: WorkerSandboxStartupCode, detail: string, options?: ErrorOptions) {
    super(`${code}: ${detail}`, options)
    this.name = 'WorkerSandboxStartupError'
    this.code = code
  }
}

/** The first `E` inside `err` (itself, an `AggregateError` member, or a `cause` link, depth-first), else null. */
export function typedErrorLinkOf<E>(
  err: unknown,
  isE: (e: unknown) => e is E,
  seen: Set<unknown> = new Set(),
): E | null {
  if (isE(err)) return err
  if (typeof err !== 'object' || err === null || seen.has(err)) return null
  seen.add(err)
  const links: unknown[] = err instanceof AggregateError ? [...err.errors] : []
  if ('cause' in err) links.push(err.cause)
  for (const link of links) {
    const found = typedErrorLinkOf(link, isE, seen)
    if (found !== null) return found
  }
  return null
}

/** The startup refusal inside `err` (itself, an `AggregateError` member, or a `cause` link), else null. */
export function workerSandboxStartupFailureOf(err: unknown): WorkerSandboxStartupError | null {
  return typedErrorLinkOf(
    err,
    (e): e is WorkerSandboxStartupError => e instanceof WorkerSandboxStartupError,
  )
}

/** The deadline of one re-probe (`image inspect`, `version`, `info`) of {@link classifyWorkerCreateFailure} on the live create path. */
export const WORKER_CREATE_PROBE_TIMEOUT_MS = 5_000

/** The limits every scan worker is created with (`workerContainerCreateArgs`), by the `docker info` field that reports each. */
const WORKER_LIMIT_FIELDS = [
  ['CpuCfsQuota', 'CPU (--cpus)'],
  ['MemoryLimit', 'memory (--memory)'],
  ['PidsLimit', 'number of processes (--pids-limit)'],
] as const

/**
 * The startup refusal of an engine that itself reports (`docker info`) that it cannot apply a limit scan workers run
 * with, else null. Docker refuses `--cpus` on such an engine, but only discards `--memory` and `--pids-limit`, and a
 * rootless engine without cgroups discards all three: a container that starts proves nothing about its limits. An engine
 * that does not answer, or does not report the field, refuses nothing.
 */
export async function workerLimitsRefusal(
  docker: DockerRunner,
  signal: AbortSignal,
  probeTimeoutMs: number,
  options?: ErrorOptions,
): Promise<WorkerSandboxStartupError | null> {
  const probeSignal = AbortSignal.any([signal, AbortSignal.timeout(probeTimeoutMs)])
  const info = await docker(['info', '--format', '{{json .}}'], probeSignal).then(
    parseProbeDoc,
    // no answer is no refusal: the create itself reports what is wrong with the engine
    () => null,
  )
  if (info?.kind !== 'answered') return null
  const { doc } = info
  const off = WORKER_LIMIT_FIELDS.filter(([field]) => doc[field] === false).map(([, name]) => name)
  if (off.length === 0) return null
  return new WorkerSandboxStartupError(
    'CONTAINER_LIMITS_UNSUPPORTED',
    `the container engine reports that it cannot limit: ${off.join(', ')}. Every scan worker needs these limits`,
    options,
  )
}

/** One structural re-probe: the engine answered with an exit status, or it never answered (deadline / caller abort). */
type CreateProbeOutcome = 'exit_ok' | 'exit_failed' | 'unanswered'

/**
 * Re-probe a failed cold worker create by exit status: when the worker image does not `image inspect`, the engine is
 * unreachable (`version` fails) or the image is missing (create runs `--pull never`). With the image present, the engine is
 * asked whether it supports the worker's limits ({@link workerLimitsRefusal}). Anything else (the engine supports them,
 * the caller aborted, an already-typed refusal) returns `error` unchanged as a per-command failure. A probe
 * the engine never answers (its `probeTimeoutMs` deadline or the caller's abort fired) proves nothing: a slow daemon
 * after a timed-out create is transient, so `error` stays an untyped per-command failure, never a startup refusal.
 */
export async function classifyWorkerCreateFailure(
  error: unknown,
  image: string,
  docker: DockerRunner,
  signal: AbortSignal,
  probeTimeoutMs: number,
): Promise<unknown> {
  if (workerSandboxStartupFailureOf(error) !== null || signal.aborted) return error
  const probe = (argv: string[]): Promise<CreateProbeOutcome> => {
    const probeSignal = AbortSignal.any([signal, AbortSignal.timeout(probeTimeoutMs)])
    return docker(argv, probeSignal).then(
      (): CreateProbeOutcome => 'exit_ok',
      // the exit status IS the probe (the create error stays the `cause`); an aborted probe has no exit status
      (): CreateProbeOutcome => (probeSignal.aborted ? 'unanswered' : 'exit_failed'),
    )
  }
  switch (await probe(['image', 'inspect', image])) {
    case 'unanswered':
      return error
    case 'exit_ok':
      return (await workerLimitsRefusal(docker, signal, probeTimeoutMs, { cause: error })) ?? error
    case 'exit_failed':
      break
  }
  const create = error instanceof Error ? error.message : String(error)
  switch (await probe(['version'])) {
    case 'unanswered':
      return error
    case 'exit_failed':
      return new WorkerSandboxStartupError(
        'CONTAINER_ENGINE_UNAVAILABLE',
        `the worker container engine answers no \`version\` (create: ${create})`,
        { cause: error },
      )
    case 'exit_ok':
      return new WorkerSandboxStartupError(
        'WORKER_IMAGE_MISSING',
        `worker image ${image} is not on the engine and creates run --pull never; build or pull it ` +
          `(create: ${create})`,
        { cause: error },
      )
  }
}
