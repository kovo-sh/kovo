/**
 * Where a launched fork's app container can persist a write (`layer: runtime`, stamped by `lab-fork-coordinator.ts`), as
 * the engine itself accounts for the container: an image `VOLUME` no launch argument names is a writable mount there too.
 *
 * Left out are the mounts the host answers for: the store holding the fork's own DB (its reset puts the DB back and the
 * digest reads it whole) and the host's sentinel write dir (a random path the app is never told; a round that drew a
 * sentinel is never kept). A tmpfs is container-local like the rootfs: neither outlives the container, and what a round
 * leaves there has the dirty heap's explore-only standing.
 */
import { posix } from 'node:path'
import type { ForkWriteSurface } from './lab-fork-warm-pod.ts'
import type { DockerRunner } from './lab-proxy-spec.ts'
import { assertSandboxRuleArgv } from './sandbox-rule.ts'

export const WRITE_SURFACE_FORMAT = '[{{json .HostConfig.ReadonlyRootfs}},{{json .Mounts}}]'

/** Reads `container`'s write surface; an answer of any other shape throws (nothing is assumed unwritable). */
export async function readForkWriteSurface(
  docker: DockerRunner,
  container: string,
  hostOwned: readonly string[],
  signal: AbortSignal,
): Promise<ForkWriteSurface> {
  const argv = [...['inspect', '--type', 'container', '--format', WRITE_SURFACE_FORMAT], container]
  assertSandboxRuleArgv(argv, 'lab')
  return parseWriteSurface(await docker(argv, signal), hostOwned)
}

/** A mount target as one spelling: normalized, without a trailing slash. */
const targetOf = (path: string): string => posix.resolve('/', path)

/** {@link WRITE_SURFACE_FORMAT}'s answer without the `hostOwned` targets. */
export function parseWriteSurface(answer: string, hostOwned: readonly string[]): ForkWriteSurface {
  const raw = JSON.parse(answer) as unknown
  const [readOnly, mounts] = Array.isArray(raw) ? (raw as unknown[]) : []
  if (typeof readOnly !== 'boolean' || !(mounts === null || Array.isArray(mounts)))
    throw new Error('lab fork: the engine answered no write surface')
  const owned = new Set(hostOwned.map(targetOf))
  const writableMounts = ((mounts ?? []) as unknown[]).flatMap(entry => {
    const { Type, Destination, RW } = (entry ?? {}) as Record<string, unknown>
    if (typeof Destination !== 'string' || typeof RW !== 'boolean')
      throw new Error('lab fork: a .Mounts entry has no Destination / RW')
    const target = targetOf(Destination)
    return !RW || Type === 'tmpfs' || owned.has(target) ? [] : [target]
  })
  return { rootfs: readOnly ? 'read_only' : 'writable', writableMounts: writableMounts.sort() }
}
