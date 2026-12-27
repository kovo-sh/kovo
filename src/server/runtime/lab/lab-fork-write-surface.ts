// @closed-union
/**
 * Where a launched fork's app container can persist a write (`layer: runtime`, stamped by `lab-fork-coordinator.ts`), as
 * the engine itself accounts for the container. What is reported is every writable mount whose content a warm reset may
 * leave behind; left out are:
 *
 *   - The mounts only the host fills ({@link ForkMountOwner}): the DB file it staged (its reset puts the DB back and the
 *     digest reads it whole) and its sentinel write dir (a random path the app is never told; a round that drew a sentinel
 *     is never kept).
 *   - A tmpfs, and an image `VOLUME` the engine backed with a fresh volume for this container alone: a volume whose name
 *     the launch argv never spelled, since the engine shares a volume only when asked for it by name.
 *
 * The fork's own clone of a primary's mount is reported apart (`clonedMounts`): the app writes uploads, sessions and
 * caches there, beside a SQLite file or without one, and only a reset of the mount itself restores them. It counts as a
 * clone only while the engine names the very volume the launcher made; anything else at its target is shared.
 *
 * The same answer names the container's boot ({@link IndependentBoot}): one inspect, so both describe one process start.
 *
 * What a round leaves in a tmpfs or an image `VOLUME` stands like the rootfs: the dirty heap's explore-only standing, never a proof's.
 */
import { posix } from 'node:path'
import { assertNever } from '../../../shared/run-status.ts'
import { independentBootOf, type IndependentBoot } from '../../core/ports/fork-entropy.ts'
import type { ForkWriteSurface } from './lab-fork-warm-pod.ts'
import type { DockerRunner } from './lab-proxy-spec.ts'
import { assertSandboxRuleArgv } from './sandbox-rule.ts'

export const LAUNCHED_FORK_FORMAT =
  '[{{json .HostConfig.ReadonlyRootfs}},{{json .Mounts}},{{json .Id}},{{json .State.StartedAt}}]'

/** Who fills a mount the launcher gave the fork, by in-container target. */
export type ForkMountOwner =
  | { readonly kind: 'host_sentinel'; readonly target: string }
  | { readonly kind: 'host_staged_db'; readonly target: string }
  /** The fork's clone of a primary's volume or bind, its SQLite data volume included. */
  | {
      readonly kind: 'app_volume_clone'
      readonly target: string
      /** The volume made for this fork alone. */
      readonly volumeName: string
    }

/** A launched fork container, and what its launcher knows of its mounts. */
export interface LaunchedForkMounts {
  readonly container: string
  /** The `docker run` argv it was launched with: every volume it was handed by name is spelled there. */
  readonly launchArgv: readonly string[]
  /** Every mount the launcher made for this fork. */
  readonly owners: readonly ForkMountOwner[]
}

/** What the engine says of a fork's running app container. */
export interface LaunchedForkFacts {
  readonly writeSurface: ForkWriteSurface
  readonly entropy: IndependentBoot
}

/** Reads the container's write surface and boot; an answer of any other shape throws (nothing is assumed). */
export async function readLaunchedFork(
  docker: DockerRunner,
  launched: LaunchedForkMounts,
  signal: AbortSignal,
): Promise<LaunchedForkFacts> {
  const argv = [
    ...['inspect', '--type', 'container', '--format', LAUNCHED_FORK_FORMAT],
    launched.container,
  ]
  assertSandboxRuleArgv(argv, 'lab')
  const answer = await docker(argv, signal)
  const [, , containerId, startedAt] = JSON.parse(answer) as unknown[]
  return {
    writeSurface: parseWriteSurface(answer, launched),
    entropy: independentBootOf({ engine: { kind: 'host' }, containerId, startedAt }),
  }
}

/** A mount target as one spelling: normalized, without a trailing slash. */
const targetOf = (path: string): string => posix.resolve('/', path)

/** What a writable mount is to a warm reset: nothing it must judge, the fork's own clone, or dirt it cannot undo. */
type MountStanding = 'left_out' | 'fork_clone' | 'shared'

/** The standing of the mount the engine reports as `type` / `name` where the launcher put `owner`'s. */
function standingOf(owner: ForkMountOwner, type: unknown, name: unknown): MountStanding {
  switch (owner.kind) {
    case 'host_sentinel':
    case 'host_staged_db':
      return 'left_out'
    case 'app_volume_clone':
      return type === 'volume' && name === owner.volumeName ? 'fork_clone' : 'shared'
    default:
      return assertNever(owner, 'ForkMountOwner')
  }
}

/** {@link LAUNCHED_FORK_FORMAT}'s answer without the mounts the module doc leaves out. */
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
  const writableMounts: string[] = []
  const clonedMounts: string[] = []
  for (const entry of (mounts ?? []) as unknown[]) {
    const { Type, Name, Destination, RW } = (entry ?? {}) as Record<string, unknown>
    if (typeof Destination !== 'string' || typeof RW !== 'boolean')
      throw new Error('lab fork: a .Mounts entry has no Destination / RW')
    const target = targetOf(Destination)
    const owner = ownerAt.get(target)
    const unowned = Type === 'tmpfs' || engineMinted(Type, Name) ? 'left_out' : 'shared'
    const standing = owner === undefined ? unowned : standingOf(owner, Type, Name)
    if (!RW || standing === 'left_out') continue
    if (standing === 'fork_clone') clonedMounts.push(target)
    else writableMounts.push(target)
  }
  return {
    rootfs: readOnly ? 'read_only' : 'writable',
    writableMounts: writableMounts.sort(),
    clonedMounts: clonedMounts.sort(),
  }
}
