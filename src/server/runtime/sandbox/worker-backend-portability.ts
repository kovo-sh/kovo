/**
 * Docker host portability for the worker backend (sibling of `worker-backend-docker.ts`): the active Docker CLI
 * context endpoint (Docker Desktop Linux, Colima, Rancher Desktop, rootless) when `DOCKER_HOST` is unset, the
 * daemon CPU count that caps worker `--cpus`, the restricted Docker CLI env, the engine runtime profile (rootless
 * Podman `keep-id` on the `podman` CLI, SELinux `:Z` bind relabel, rootless Docker fail-closed) derived from the
 * same cached `docker info` + `docker version` pair, and confirmed removal of containers whose create was aborted
 * mid-flight. Config-free: the facade passes the env in.
 */
import { spawnSync } from 'node:child_process'
import { accessSync, constants as fsConstants, statSync } from 'node:fs'
import { availableParallelism, release } from 'node:os'
import { delimiter, isAbsolute, join } from 'node:path'
import {
  classifyContainerRuntime,
  workerPortabilityPlan,
  type WorkerPortabilityPlan,
} from './container-runtime-profile.ts'
import { dockerHost, isContainerUid10001 } from './worker-backend-docker.ts'
import type { DockerRunner } from './worker-backend-types.ts'
import { WorkerSandboxStartupError } from './worker-sandbox-startup-error.ts'

/** Synchronous Docker CLI probe (`spawnSync` in production; stubbed in unit tests). */
export type DockerSyncProbe = (args: string[]) => { status: number | null; stdout: string }

function parseDockerJsonObject(raw: string): Record<string, unknown> | null {
  const text = raw.trim()
  if (!text) return null
  let parsed: unknown
  try {
    parsed = JSON.parse(text)
  } catch {
    // Some CLIs print one JSON document per line: the first line is the active/only entry.
    try {
      parsed = JSON.parse(text.split('\n')[0] ?? '')
    } catch {
      return null
    }
  }
  const first: unknown = Array.isArray(parsed) ? (parsed as unknown[])[0] : parsed
  return first && typeof first === 'object' ? (first as Record<string, unknown>) : null
}

/** `NCPU` from `docker info --format '{{json .}}'` output; null when absent or not a positive integer. */
export function parseDaemonCpuCount(raw: string): number | null {
  const ncpu = parseDockerJsonObject(raw)?.NCPU
  return typeof ncpu === 'number' && Number.isInteger(ncpu) && ncpu > 0 ? ncpu : null
}

/** Daemon CPU count (a 1-vCPU VPS or Docker Desktop VM may expose fewer CPUs than the host); host fallback. */
export function probeDaemonCpuCount(probe: DockerSyncProbe, hostCpus: number): number {
  const result = probe(['info', '--format', '{{json .}}'])
  const daemon = result.status === 0 ? parseDaemonCpuCount(result.stdout) : null
  return daemon ?? Math.max(1, Math.floor(hostCpus))
}

/** Cap a requested worker `--cpus` quota so the daemon never rejects the create (`range of CPUs is from ...`). */
export function capWorkerCpus(requested: number, daemonCpus: number): number {
  return Number(Math.min(requested, Math.max(1, daemonCpus)).toFixed(2))
}

/** `Endpoints.docker.Host` from `docker context inspect --format '{{json .}}'`; null when absent. */
export function parseDockerContextHost(raw: string): string | null {
  const endpoints = parseDockerJsonObject(raw)?.Endpoints
  if (!endpoints || typeof endpoints !== 'object') return null
  const dockerEndpoint = (endpoints as Record<string, unknown>).docker
  if (!dockerEndpoint || typeof dockerEndpoint !== 'object') return null
  const host = (dockerEndpoint as Record<string, unknown>).Host
  return typeof host === 'string' && host.trim() ? host.trim() : null
}

/**
 * Active Docker CLI context endpoint when `DOCKER_HOST` is unset; null when the CLI is unavailable so the default
 * socket applies. The result is NOT trusted: `dockerHost(env, contextHost)` re-validates it against the
 * local-socket / allow-listed TCP policy, so an untrusted `tcp://` or `ssh://` context fails closed.
 */
export function resolveActiveDockerContextHost(probe: DockerSyncProbe): string | null {
  const result = probe(['context', 'inspect', '--format', '{{json .}}'])
  return result.status === 0 ? parseDockerContextHost(result.stdout) : null
}

/** Env the Docker CLI needs to find its config/contexts (`HOME`, `DOCKER_CONFIG`); unset keys are omitted. */
export function dockerCliConfigEnv(env: NodeJS.ProcessEnv): NodeJS.ProcessEnv {
  return {
    ...(env.HOME ? { HOME: env.HOME } : {}),
    ...(env.DOCKER_CONFIG ? { DOCKER_CONFIG: env.DOCKER_CONFIG } : {}),
  }
}

function spawnDockerProbe(env: NodeJS.ProcessEnv): DockerSyncProbe {
  return args => {
    const r = spawnSync('docker', args, {
      env,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'ignore'],
      timeout: 5_000,
    })
    return {
      status: r.error ? null : r.status,
      stdout: typeof r.stdout === 'string' ? r.stdout : '',
    }
  }
}

// Single-entry cache keyed by the CLI config identity (HOME / DOCKER_CONFIG / DOCKER_CONTEXT).
let activeContext: { key: string; host: string | null } | undefined
function cachedActiveDockerContextHost(env: NodeJS.ProcessEnv): string | null {
  const key = `${env.HOME ?? ''}\0${env.DOCKER_CONFIG ?? ''}\0${env.DOCKER_CONTEXT ?? ''}`
  if (activeContext?.key !== key) {
    const probeEnv = {
      PATH: env.PATH,
      XDG_RUNTIME_DIR: env.XDG_RUNTIME_DIR,
      ...dockerCliConfigEnv(env),
      ...(env.DOCKER_CONTEXT ? { DOCKER_CONTEXT: env.DOCKER_CONTEXT } : {}),
    }
    activeContext = { key, host: resolveActiveDockerContextHost(spawnDockerProbe(probeEnv)) }
  }
  return activeContext.host
}

/** Validated endpoint: `DOCKER_HOST`, else the active Docker CLI context (resolved once), else the default socket. */
export function resolveWorkerDockerHost(env: NodeJS.ProcessEnv): string {
  return dockerHost(env, env.DOCKER_HOST?.trim() ? null : cachedActiveDockerContextHost(env))
}

/** Restricted Docker CLI env: `PATH`, the validated `dockerHost`, `XDG_RUNTIME_DIR`, and `HOME`/`DOCKER_CONFIG`. */
export function workerDockerCliEnv(
  env: NodeJS.ProcessEnv,
  validatedHost: string,
): NodeJS.ProcessEnv {
  return {
    PATH: env.PATH,
    DOCKER_HOST: validatedHost,
    XDG_RUNTIME_DIR: env.XDG_RUNTIME_DIR,
    ...dockerCliConfigEnv(env),
  }
}

interface DaemonDocs {
  /** `docker info --format '{{json .}}'` output, or null when the daemon / endpoint is unavailable. */
  readonly info: string | null
  /** `docker version --format '{{json .}}'` output (the server's `/version`), or null when that probe failed. */
  readonly version: string | null
}
let daemonDocs: DaemonDocs | undefined
/**
 * The ONE cached daemon probe pair (5 s spawn timeout each, once per process): `docker info` and `docker version`
 * (skipped when `info` already failed). The create itself fails closed with the real endpoint error when unavailable.
 */
function cachedDaemonDocs(env: NodeJS.ProcessEnv): DaemonDocs {
  if (daemonDocs === undefined) {
    let cliEnv: NodeJS.ProcessEnv | null
    try {
      cliEnv = workerDockerCliEnv(env, resolveWorkerDockerHost(env))
    } catch {
      cliEnv = null // invalid endpoint: the create itself fails closed with the real endpoint error
    }
    const probe = cliEnv ? spawnDockerProbe(cliEnv) : null
    const info = probe?.(['info', '--format', '{{json .}}'])
    const version = info?.status === 0 ? probe?.(['version', '--format', '{{json .}}']) : null
    daemonDocs = {
      info: info?.status === 0 ? info.stdout : null,
      version: version?.status === 0 ? version.stdout : null,
    }
  }
  return daemonDocs
}

/** The cached `docker info --format '{{json .}}'` output, or null when the daemon / endpoint is unavailable. */
export function cachedDaemonInfoJson(env: NodeJS.ProcessEnv): string | null {
  return cachedDaemonDocs(env).info
}

/** `docker info` as an object (first JSON document), or null when unavailable / unparseable. */
export function parseDaemonInfo(raw: string | null): Record<string, unknown> | null {
  return raw === null ? null : parseDockerJsonObject(raw)
}

/** Daemon NCPU from the cached `docker info`; host CPUs when the daemon/endpoint is unavailable. */
export function cachedDaemonCpuCount(env: NodeJS.ProcessEnv): number {
  const raw = cachedDaemonInfoJson(env)
  return probeDaemonCpuCount(
    () => ({ status: raw === null ? null : 0, stdout: raw ?? '' }),
    availableParallelism(),
  )
}

let portabilityPlan: WorkerPortabilityPlan | undefined
/** The worker portability plan, classified once per process from the ONE cached `docker info` probe. */
export function cachedWorkerPortabilityPlan(env: NodeJS.ProcessEnv): WorkerPortabilityPlan {
  if (portabilityPlan === undefined) {
    const docs = cachedDaemonDocs(env)
    portabilityPlan = workerPortabilityPlan(
      classifyContainerRuntime(parseDaemonInfo(docs.info), parseDaemonInfo(docs.version), {
        platform: process.platform,
        kernelRelease: release(),
      }),
      isContainerUid10001(),
    )
  }
  return portabilityPlan
}

/** Absolute path of an executable `name` on `searchPath` (the restricted CLI env `PATH`), or null. */
function executableOnPath(name: string, searchPath: string | undefined): string | null {
  for (const dir of (searchPath ?? '').split(delimiter)) {
    if (!isAbsolute(dir)) continue // relative / empty PATH entries never resolve engine binaries
    const candidate = join(dir, name)
    try {
      accessSync(candidate, fsConstants.X_OK)
      if (statSync(candidate).isFile()) return candidate
    } catch {
      // ENOENT / EACCES: not this PATH entry; the caller fails closed when no entry resolves
    }
  }
  return null
}

/** The engine CLI binary and env an admitted engine argv is spawned with. */
export interface EngineCli {
  readonly binary: string
  readonly env: NodeJS.ProcessEnv
}

/**
 * The plan's engine CLI for worker and relay argv: `docker`, or the `podman` binary resolved on the CLI env `PATH` with
 * `CONTAINER_HOST` pinned to the same validated endpoint the engine was classified through. A Podman engine without
 * a `podman` CLI fails closed (`PODMAN_CLI_UNAVAILABLE`): the Docker CLI rejects `--userns keep-id`.
 */
export function workerEngineCli(plan: WorkerPortabilityPlan, cliEnv: NodeJS.ProcessEnv): EngineCli {
  switch (plan.cli) {
    case 'docker':
      return { binary: 'docker', env: cliEnv }
    case 'podman': {
      const binary = executableOnPath('podman', cliEnv.PATH)
      if (binary === null) {
        throw new WorkerSandboxStartupError(
          'PODMAN_CLI_UNAVAILABLE',
          'the container endpoint is a Podman Engine (`/version`), but no executable `podman` CLI is on PATH; ' +
            'install podman (the Docker CLI rejects `--userns keep-id`).',
        )
      }
      return { binary, env: { ...cliEnv, CONTAINER_HOST: cliEnv.DOCKER_HOST } }
    }
    default:
      return assertNever(plan)
  }
}

/**
 * Worker identity args placed after `--user <uid>:<uid>`: the shared host GID (`--group-add`, omitted when none), or
 * the rootless Podman `--userns keep-id` remap onto the worker uid/gid. Throws (fail closed) when the engine has no
 * safe mapping, before any container is created.
 */
export function workerIdentityArgs(
  plan: WorkerPortabilityPlan,
  workerUid: number,
  sharedGid: number | null,
): string[] {
  const identity = plan.identity
  switch (identity.kind) {
    case 'shared_group':
      return sharedGid !== null ? ['--group-add', String(sharedGid)] : []
    case 'keep_id':
      return ['--userns', `keep-id:uid=${workerUid},gid=${workerUid}`]
    case 'unsupported':
      throw new WorkerSandboxStartupError(identity.code, identity.detail)
    default:
      return assertNever(identity)
  }
}

/** A bind `--mount` spec with the plan's SELinux `:Z` relabel (`relabel=private`); other specs pass through. */
export function withBindRelabel(
  spec: string,
  relabel: WorkerPortabilityPlan['bindRelabel'],
): string {
  return relabel === 'private' && spec.startsWith('type=bind,') ? `${spec},relabel=private` : spec
}

/** How a relay container uid reaches its bind-mounted socket dir (`LabSocketDirAccess`: 0700 or 0711 + 0666 sockets). */
export type RelayBindAccess = 'owner_only' | 'foreign_uid_peer'

/**
 * The host-facing argv of one `relay` container: `--user`, the user-namespace remap and the bind `--mount`, built
 * together so the `keep-id` ids are always the `--user` ids. Rootless Podman maps the invoking user (the owner of the
 * dir) onto that uid:gid. An engine with no safe mapping throws for an `owner_only` dir, before any container is
 * created; a `foreign_uid_peer` dir admits any uid by design and needs no mapping there.
 */
export function relayHostArgs(
  plan: WorkerPortabilityPlan,
  input: { readonly user: string; readonly bind: string; readonly access: RelayBindAccess },
): string[] {
  const { user, bind, access } = input
  return [
    '--user',
    user,
    ...relayUsernsArgs(plan, user, access),
    '--mount',
    withBindRelabel(bind, plan.bindRelabel),
  ]
}

function relayUsernsArgs(
  plan: WorkerPortabilityPlan,
  user: string,
  access: RelayBindAccess,
): string[] {
  const identity = plan.identity
  switch (identity.kind) {
    case 'shared_group':
      return []
    case 'keep_id': {
      const [uid, gid, ...rest] = user.split(':')
      if (!uid || !gid || rest.length > 0)
        throw new Error(`Relay container user "${user}" must be a numeric uid:gid.`)
      return ['--userns', `keep-id:uid=${uid},gid=${gid}`]
    }
    case 'unsupported':
      if (access === 'foreign_uid_peer') return []
      throw new WorkerSandboxStartupError(
        identity.code,
        `relay container user ${user} cannot reach its owner-only socket dir: ${identity.detail}`,
      )
    default:
      return assertNever(identity)
  }
}

function assertNever(value: never): never {
  throw new Error(`Unhandled worker portability value ${JSON.stringify(value)}`)
}

/** Delay before re-issuing `rm --force` when the first removal failed (the daemon may finish an aborted create). */
export const ORPHAN_RM_RETRY_DELAY_MS = 750

/**
 * Remove a worker container whose create may have been aborted mid-flight. An aborted `docker container create`
 * kills the CLI, but the daemon can still materialize the container afterwards, so a failed first `rm --force`
 * ("No such container") is retried once after a short delay. The caller keeps the name in its live ledger until
 * this resolves; the own-session stale sweep reaps anything the daemon materializes even later.
 */
export async function removeContainerConfirmed(
  docker: DockerRunner,
  name: string,
  retryDelayMs: number = ORPHAN_RM_RETRY_DELAY_MS,
): Promise<void> {
  const rm = () =>
    docker(['container', 'rm', '--force', name], AbortSignal.timeout(5_000)).then(
      () => true,
      () => false,
    )
  if (await rm()) return
  await new Promise<void>(resolve => setTimeout(resolve, retryDelayMs))
  await rm()
}
