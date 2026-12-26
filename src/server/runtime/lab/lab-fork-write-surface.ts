/**
 * Where a launched fork's app container can persist a write (`layer: runtime`, stamped by `lab-fork-coordinator.ts`), as
 * the engine itself accounts for the container. What is reported is every writable mount something outside this fork may
 * hold too; the rest is the fork's own:
 *
 *   - `hostOwned`: the store holding the fork's DB (its reset puts the DB back and the digest reads it whole), the clones
 *     the launcher made of the primary's mounts, and the host's sentinel write dir (a random path the app is never told;
 *     a round that drew a sentinel is never kept).
 *   - A tmpfs, and an image `VOLUME` the engine backed with a fresh volume for this container alone: a volume whose name
 *     the launch argv never spelled, since the engine shares a volume only when asked for it by name.
 *
 * What a round leaves in any of those stands like the rootfs: the dirty heap's explore-only standing, never a proof's.
 */
import { posix } from 'node:path'
import type { ForkWriteSurface } from './lab-fork-warm-pod.ts'
import type { DockerRunner } from './lab-proxy-spec.ts'
import { assertSandboxRuleArgv } from './sandbox-rule.ts'

export const WRITE_SURFACE_FORMAT = '[{{json .HostConfig.ReadonlyRootfs}},{{json .Mounts}}]'

/** A launched fork container, and what its launcher knows of its mounts. */
export interface LaunchedForkMounts {
  readonly container: string
  /** The `docker run` argv it was launched with: every volume it was handed by name is spelled there. */
  readonly launchArgv: readonly string[]
  /** In-container targets the launcher filled with the fork's own store, clone or sentinel dir. */
  readonly hostOwned: readonly string[]
}

/** Reads the container's write surface; an answer of any other shape throws (nothing is assumed unwritable). */
export async function readForkWriteSurface(
  docker: DockerRunner,
  launched: LaunchedForkMounts,
  signal: AbortSignal,
): Promise<ForkWriteSurface> {
  const argv = [
    ...['inspect', '--type', 'container', '--format', WRITE_SURFACE_FORMAT],
    launched.container,
  ]
  assertSandboxRuleArgv(argv, 'lab')
  return parseWriteSurface(await docker(argv, signal), launched)
}

/** A mount target as one spelling: normalized, without a trailing slash. */
const targetOf = (path: string): string => posix.resolve('/', path)

/** {@link WRITE_SURFACE_FORMAT}'s answer without the mounts that are the fork's own. */
export function parseWriteSurface(
  answer: string,
  { launchArgv, hostOwned }: Omit<LaunchedForkMounts, 'container'>,
): ForkWriteSurface {
  const raw = JSON.parse(answer) as unknown
  const [readOnly, mounts] = Array.isArray(raw) ? (raw as unknown[]) : []
  if (typeof readOnly !== 'boolean' || !(mounts === null || Array.isArray(mounts)))
    throw new Error('lab fork: the engine answered no write surface')
  const owned = new Set(hostOwned.map(targetOf))
  // An unnamed volume is unattested, and a bind is never the engine's own.
  const engineMinted = (type: unknown, name: unknown): boolean =>
    type === 'volume' &&
    typeof name === 'string' &&
    name !== '' &&
    !launchArgv.some(arg => arg.includes(name))
  const writableMounts = ((mounts ?? []) as unknown[]).flatMap(entry => {
    const { Type, Name, Destination, RW } = (entry ?? {}) as Record<string, unknown>
    if (typeof Destination !== 'string' || typeof RW !== 'boolean')
      throw new Error('lab fork: a .Mounts entry has no Destination / RW')
    const target = targetOf(Destination)
    const forkOwn = Type === 'tmpfs' || owned.has(target) || engineMinted(Type, Name)
    return !RW || forkOwn ? [] : [target]
  })
  return { rootfs: readOnly ? 'read_only' : 'writable', writableMounts: writableMounts.sort() }
}
