// @closed-union
/**
 * Where a launched fork's app container can persist a write (`layer: runtime`, stamped by `lab-fork-coordinator.ts`), as
 * the engine itself accounts for the container. What is reported is every writable mount whose content a warm reset may
 * leave behind; left out are:
 *
 *   - The mounts only the host fills ({@link ForkMountOwner}): the DB file it staged (its reset puts the DB back and the
 *     digest reads it whole) and its sentinel write dir (a random path the app is never told; a round that drew a sentinel
 *     is never kept). A clone of a primary's mount is the fork's own too, yet it is reported: the app writes uploads,
 *     sessions and caches there, beside a SQLite file or without one, and a DB reset restores none of them.
 *   - A tmpfs, and an image `VOLUME` the engine backed with a fresh volume for this container alone: a volume whose name
 *     the launch argv never spelled, since the engine shares a volume only when asked for it by name.
 *
 * What a round leaves in the last two stands like the rootfs: the dirty heap's explore-only standing, never a proof's.
 */
import { posix } from 'node:path'
import { assertNever } from '../../../shared/run-status.ts'
import type { ForkWriteSurface } from './lab-fork-warm-pod.ts'
import type { DockerRunner } from './lab-proxy-spec.ts'
import { assertSandboxRuleArgv } from './sandbox-rule.ts'

export const WRITE_SURFACE_FORMAT = '[{{json .HostConfig.ReadonlyRootfs}},{{json .Mounts}}]'

/** Who fills a mount the launcher gave the fork, by in-container target. */
export type ForkMountOwner =
  | { readonly kind: 'host_sentinel'; readonly target: string }
  | { readonly kind: 'host_staged_db'; readonly target: string }
  /** The fork's clone of a primary's volume or bind, its SQLite data volume included. */
  | { readonly kind: 'app_volume_clone'; readonly target: string }

/** A launched fork container, and what its launcher knows of its mounts. */
export interface LaunchedForkMounts {
  readonly container: string
  /** The `docker run` argv it was launched with: every volume it was handed by name is spelled there. */
  readonly launchArgv: readonly string[]
  /** Every mount the launcher made for this fork. */
  readonly owners: readonly ForkMountOwner[]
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

/** Whether nothing the app writes at `owner`'s mount can outlast a round unseen. */
function hostAnswersFor(owner: ForkMountOwner): boolean {
  switch (owner.kind) {
    case 'host_sentinel':
    case 'host_staged_db':
      return true
    case 'app_volume_clone':
      return false
    default:
      return assertNever(owner, 'ForkMountOwner')
  }
}

/** {@link WRITE_SURFACE_FORMAT}'s answer without the mounts the module doc leaves out. */
export function parseWriteSurface(
  answer: string,
  { launchArgv, owners }: Omit<LaunchedForkMounts, 'container'>,
): ForkWriteSurface {
  const raw = JSON.parse(answer) as unknown
  const [readOnly, mounts] = Array.isArray(raw) ? (raw as unknown[]) : []
  if (typeof readOnly !== 'boolean' || !(mounts === null || Array.isArray(mounts)))
    throw new Error('lab fork: the engine answered no write surface')
  const ownerAt = new Map(owners.map(owner => [targetOf(owner.target), owner]))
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
    const owner = ownerAt.get(target)
    const leftOut =
      owner === undefined ? Type === 'tmpfs' || engineMinted(Type, Name) : hostAnswersFor(owner)
    return !RW || leftOut ? [] : [target]
  })
  return { rootfs: readOnly ? 'read_only' : 'writable', writableMounts: writableMounts.sort() }
}
