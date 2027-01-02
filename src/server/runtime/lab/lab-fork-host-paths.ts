/**
 * Host-filesystem facts of a fork's isolation (`layer: runtime`, read by `lab-fork-pg-mounts.ts`): the engine reports
 * bind sources as paths on ITS host, so this process may only resolve them once it proved it runs on that same host.
 *
 *   - {@link attestEngineLocality}: `local` only when the engine's own `info` names this host, its data root exists
 *     here and no Docker-out-of-Docker scratch translation is configured. An engine that answers it runs elsewhere (a
 *     remote or VM-backed one) is `remote`: a standing fact, every host path it names is unattestable. An engine that did
 *     not answer is `unsettled`: a fault of this moment, which says nothing about the target.
 *   - {@link canonicalHostPath}: how that host stores a path the engine names (symlinks resolved).
 *   - {@link readForkMounts}: the one strict reader of an inspected container's mounts, for the stack closure
 *     (`lab-fork-stack-closure.ts`). What it cannot read is `unattested`, never a guess: an entry without a boolean `RW` is
 *     neither writable nor read-only. {@link sourceKeyOfMount} names the data behind a mount, always the whole volume.
 */
import { lstatSync, realpathSync } from 'node:fs'
import { hostname } from 'node:os'
import { posix } from 'node:path'
import { z } from 'zod'
import { runtimeConfigEnv } from '../../core/config/index.ts'
import { resolveDoodScratchConfig } from '../sandbox/worker-backend-docker.ts'
import type { DbPlantExecutor } from './db-plant.ts'
import type { AttachMount } from './lab-attach-fork-launch.ts'
import { readEngineList } from './lab-engine-list.ts'
import { assertSandboxRuleArgv } from './sandbox-rule.ts'

/** Whether the paths the engine reports are this process's own host paths. */
export type EngineLocality =
  | { readonly kind: 'local' }
  | { readonly kind: 'remote'; readonly detail: string }
  | {
      readonly kind: 'unsettled'
      readonly fault: 'fork_engine_locality_unattested'
      readonly detail: string
    }

/**
 * The engine's host name and data root: the Docker API's `info` (Podman's compat API too), or Podman's native one. The
 * CLI prints empty fields when its daemon is unreachable, so an empty one is no answer.
 */
const engineInfoSchema = z.union([
  z
    .object({ Name: z.string().min(1), DockerRootDir: z.string().min(1) })
    .transform(info => ({ host: info.Name, root: info.DockerRootDir })),
  z
    .object({
      host: z.object({ hostname: z.string().min(1) }),
      store: z.object({ graphRoot: z.string().min(1) }),
    })
    .transform(info => ({ host: info.host.hostname, root: info.store.graphRoot })),
])

const errDetail = (err: unknown): string => (err instanceof Error ? err.message : String(err))

/** Whether the engine runs on this very host (an abort still rejects). */
export async function attestEngineLocality(
  exec: Pick<DbPlantExecutor, 'run'>,
  signal: AbortSignal,
): Promise<EngineLocality> {
  if (resolveDoodScratchConfig(runtimeConfigEnv()) !== null)
    return { kind: 'remote', detail: 'the engine is a sibling daemon (DooD scratch translation)' }
  const argv = ['info', '--format', '{{json .}}']
  assertSandboxRuleArgv(argv, 'lab')
  const unsettled = (err: unknown): EngineLocality => {
    signal.throwIfAborted()
    const detail = `engine locality is unattested: ${errDetail(err)}`
    return { kind: 'unsettled', fault: 'fork_engine_locality_unattested', detail }
  }
  let info: z.infer<typeof engineInfoSchema>
  try {
    info = engineInfoSchema.parse(JSON.parse((await exec.run(argv, signal)).trim()))
  } catch (err) {
    return unsettled(err)
  }
  const { host, root } = info
  if (host !== hostname())
    return { kind: 'remote', detail: `the engine runs on ${host}, not ${hostname()}` }
  try {
    if (lstatSync(root).isDirectory()) return { kind: 'local' }
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code
    if (code !== 'ENOENT' && code !== 'ENOTDIR') return unsettled(err)
  }
  return { kind: 'remote', detail: `engine root ${root} is not a directory here` }
}

/**
 * A local engine host's canonical spelling of an absolute path: the `realpath` of its longest existing prefix, then
 * the rest. Only meaningful after {@link attestEngineLocality} answered `local`.
 */
export function canonicalHostPath(path: string): string {
  if (!posix.isAbsolute(path)) return '/'
  const rest: string[] = []
  let at = posix.normalize(path)
  while (at.length > 1 && at.endsWith('/')) at = at.slice(0, -1)
  for (;;) {
    try {
      const real = realpathSync(at)
      return rest.length === 0 ? real : posix.join(real, ...rest.reverse())
    } catch (err) {
      const code = (err as NodeJS.ErrnoException).code
      if (code !== 'ENOENT' && code !== 'EACCES' && code !== 'ENOTDIR') throw err
      if (at === '/') return posix.join('/', ...rest.reverse())
      rest.push(posix.basename(at))
      at = posix.dirname(at)
    }
  }
}

/** The whole backing volume (`volume:<name>`) or canonical host path (`bind:<path>`) of a mount, never one subpath of it. */
export type SourceKey = string & { readonly __brand: 'SourceKey' }

/** One mount that holds data, its source as the host stores it and its target normalized. */
export type CanonicalMount =
  | {
      readonly kind: 'volume'
      readonly name: string
      /** `HostConfig.Mounts[*].VolumeOptions.Subpath`, normalized; `null` when the whole volume is mounted. */
      readonly subpath: string | null
      readonly target: string
      readonly readOnly: boolean
    }
  | {
      readonly kind: 'bind'
      readonly canonicalSource: string
      readonly locality: 'local_realpath' | 'remote_normalized'
      readonly target: string
      readonly readOnly: boolean
    }

/** An inspected container's mounts, or why the engine's answer does not settle them. */
export type ForkMountsRead =
  | {
      readonly kind: 'attested'
      /** All but its tmpfs mounts (they share no source) and the host's own binds. */
      readonly mounts: readonly CanonicalMount[]
      /** Mounts of a type no fork can own a copy of. */
      readonly unsupported: readonly { readonly type: string; readonly target: string }[]
    }
  | { readonly kind: 'unattested'; readonly detail: string }

/** Two mounts with one key hold the same data, whichever subpath of the volume each shows. */
export const sourceKeyOfMount = (mount: CanonicalMount): SourceKey =>
  (mount.kind === 'volume' ? `volume:${mount.name}` : `bind:${mount.canonicalSource}`) as SourceKey

const asRecord = (value: unknown): Record<string, unknown> =>
  value !== null && typeof value === 'object' && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : {}

/** `path` without `.`, duplicate slashes or a trailing one. */
function normalizedPath(path: string): string {
  const plain = posix.normalize(path)
  return plain.length > 1 && plain.endsWith('/') ? plain.slice(0, -1) : plain
}

/**
 * The subpath a volume mounted at `target` was asked for, `null` for the whole volume; one that leaves its volume throws.
 * The engine answers it only among the `requested` mounts (`HostConfig.Mounts`), never in `.Mounts`.
 */
export function volumeSubpath(requested: readonly unknown[], mountedAt: string): string | null {
  const target = normalizedPath(mountedAt)
  const asked = requested
    .map(asRecord)
    .filter(({ Target: at }) => typeof at === 'string' && normalizedPath(at) === target)
  if (asked.length > 1) throw new Error(`HostConfig.Mounts names ${target} more than once`)
  const subpath = asRecord(asked[0]?.VolumeOptions).Subpath ?? ''
  if (typeof subpath !== 'string') throw new Error(`the volume subpath at ${target} is no string`)
  if (subpath.startsWith('/') || subpath.split('/').includes('..'))
    throw new Error(`the volume subpath ${JSON.stringify(subpath)} at ${target} leaves its volume`)
  const plain = subpath === '' ? '.' : normalizedPath(subpath)
  return plain === '.' ? null : plain
}

/**
 * The mounts of inspect document `doc` on an engine of settled `locality`, without the binds the host itself minted
 * (`hostOwned`: the run's FS sentinel, which every service of a booted lab holds and no fork copies).
 */
export function readForkMounts(
  doc: Readonly<Record<string, unknown>>,
  locality: Exclude<EngineLocality, { readonly kind: 'unsettled' }>,
  hostOwned: readonly AttachMount[],
): ForkMountsRead {
  const local = locality.kind === 'local'
  const canonical = (path: string): string =>
    local ? canonicalHostPath(path) : normalizedPath(path)
  const mounts: CanonicalMount[] = []
  const unsupported: { readonly type: string; readonly target: string }[] = []
  const unattested = (detail: string): ForkMountsRead => ({ kind: 'unattested', detail })
  const listed = readEngineList(doc.Mounts, '.Mounts')
  if (listed.kind === 'malformed') return unattested(listed.detail)
  const requested = readEngineList(asRecord(doc.HostConfig).Mounts, 'HostConfig.Mounts')
  if (requested.kind === 'malformed') return unattested(requested.detail)
  try {
    for (const raw of listed.items) {
      const { Type: type, Name: name, Source: source, Destination, RW } = asRecord(raw)
      if (typeof type !== 'string' || type === '')
        return unattested('a .Mounts entry names no Type')
      if (typeof Destination !== 'string' || !posix.isAbsolute(Destination))
        return unattested(`a ${type} mount names no absolute Destination`)
      const target = normalizedPath(Destination)
      if (type === 'tmpfs') continue
      if (type !== 'volume' && type !== 'bind') {
        unsupported.push({ type, target })
        continue
      }
      if (typeof RW !== 'boolean') return unattested(`the ${type} mount at ${target} has no RW`)
      const readOnly = !RW
      if (type === 'volume') {
        if (typeof name !== 'string' || name === '')
          return unattested(`the volume mount at ${target} names no volume`)
        const subpath = volumeSubpath(requested.items, target)
        mounts.push({ kind: 'volume', name, subpath, target, readOnly })
        continue
      }
      if (typeof source !== 'string' || !posix.isAbsolute(source))
        return unattested(`the bind mount at ${target} names no absolute Source`)
      const canonicalSource = canonical(source)
      const minted = hostOwned.some(
        own =>
          own.kind === 'bind' &&
          normalizedPath(own.target) === target &&
          canonical(own.source) === canonicalSource,
      )
      if (minted) continue
      const spelled = local ? 'local_realpath' : 'remote_normalized'
      mounts.push({ kind: 'bind', canonicalSource, locality: spelled, target, readOnly })
    }
  } catch (err) {
    return unattested(errDetail(err))
  }
  return { kind: 'attested', mounts, unsupported }
}
