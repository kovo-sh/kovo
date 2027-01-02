/**
 * One fork's own copies of its run's `S_0` (`layer: runtime`): what `lab-fork-opaque-sibling.ts` froze, copied once for this
 * fork and started on its bridges, by a cold fork and by the pod a VM template is captured from alike.
 *
 *   - {@link cloneStackSources} copies each frozen source ONCE. The fork's app and every sibling clone mount that one copy,
 *     so what one of them writes the others see, as they do live, and no fork writes `S_0` or a live volume.
 *   - {@link startOpaqueSiblingClones} starts a clone of each frozen sibling on the bridge of every live network it is on,
 *     answering the names it answers there. The clone of one that runs in another container's network namespace joins the
 *     clone of that container, once it runs: a sibling's as part of this step, the primary's when the fork's app does.
 *   - A clone run from a committed image carries none of the live container's labels: compose, or an attach discovery,
 *     would take it for a service of the live stack.
 */
import { randomBytes } from 'node:crypto'
import { channel } from 'node:diagnostics_channel'
import { assertNever } from '../../../shared/run-status.ts'
import { isErr, mapResult, ok } from '../../core/fx/result.ts'
import type { Result } from '../../core/fx/result.ts'
import { createForkCloneVolume } from './lab-attach-fork-launch.ts'
import type { AttachForkVolumeClone, AttachForkVolumeIo } from './lab-attach-fork-launch.ts'
import { bridgeMirroring } from './lab-fork-cloned-server-contracts.ts'
import type { ForkIo, MirroredBridges } from './lab-fork-cloned-server-contracts.ts'
import type { ForkLedger } from './lab-fork-cloned-server-isolation.ts'
import type { SiblingNetnsOwner } from './lab-fork-netns-peers.ts'
import { requireOpaqueReady } from './lab-fork-opaque-readiness.ts'
import type { OpaqueSiblingS0 } from './lab-fork-opaque-sibling.ts'
import { endingItsHelper } from './lab-fork-opaque-volumes.ts'
import { runOnBridges } from './lab-fork-pg-bridge.ts'
import type { BridgeEndpoint } from './lab-fork-pg-bridge.ts'
import { sourceKeyOfMount } from './lab-fork-host-paths.ts'
import type {
  CanonicalMount,
  ForkVolumeName,
  FrozenSource,
  SourceKey,
} from './lab-fork-stack-closure.ts'
import { stackMountValue } from './lab-fork-stack-mounts.ts'
import { witnessMountsOn } from './lab-fork-witness-mount.ts'
import type { StackMountSource } from './lab-fork-stack-mounts.ts'
import {
  LAB_MOUNT_CLONE_ROOT,
  LAB_MOUNT_CLONE_SUBPATH,
  copyMountIntoLabVolumeClone,
  labVolumeCloneLabels,
  settleCloneSteps,
  settleForkSteps,
} from './lab-fork-volume-clone.ts'
import type { VolumeCloneFault } from './lab-fork-volume-clone.ts'
import { labDataVolumeName } from './lab-proxy-container-args.ts'
import { LAB_LABELS } from './lab-proxy-spec.ts'
import { mirrorContainerQuotas } from './lab-runner-boot.ts'
import { LOGGED } from './sandbox-rule-log-driver.ts'

/** One message per sibling clone that serves its fork: `{ by, runId, sibling, readiness }`. */
const siblingReady = channel('lab.fork.opaque_sibling_ready')

/** A read-only volume nothing writes, copied for each user apart: no user's containers mount what another may open. */
export interface PerUserCopies {
  readonly kind: 'per_user'
  readonly byUser: ReadonlyMap<string, ForkVolumeName>
}

/** What a fork mounts each source of the stack from. */
export type ForkSources = ReadonlyMap<SourceKey, StackMountSource | PerUserCopies>

/** The same as the containers of one user mount it. */
export type UserSources = ReadonlyMap<SourceKey, StackMountSource>

/** What a container of `user` mounts each source from; a source copied for others alone is not among them. */
export function sourcesFor(sources: ForkSources, user: string): UserSources {
  const own = new Map<SourceKey, StackMountSource>()
  for (const [key, source] of sources) {
    if (source.kind !== 'per_user') {
      own.set(key, source)
      continue
    }
    const volume = source.byUser.get(user)
    if (volume !== undefined) own.set(key, { kind: 'fork_copy', volume })
  }
  return own
}

/** The `--mount` value that gives a container of the fork `mount`; a source its user has no copy of throws. */
export function forkMountValue(sources: UserSources, mount: CanonicalMount): string {
  const key = sourceKeyOfMount(mount)
  const source = sources.get(key)
  if (source === undefined) throw new Error(`lab fork: S_0 holds no copy of ${key}`)
  return stackMountValue(source, mount)
}

/**
 * One fork's own copy of every frozen source, made side by side and each owned by the user its `S_0` copy is; a volume
 * nothing can write is itself. Every volume is claimed and in `clones` before it exists, for the caller to reap.
 */
export async function cloneStackSources(
  io: AttachForkVolumeIo,
  input: {
    readonly runId: string
    readonly sources: ReadonlyMap<SourceKey, FrozenSource>
    /** The image whose `cp` copies every source (the fork's relay image, whatever the stack ships). */
    readonly helperImage: string
  },
  clones: AttachForkVolumeClone[],
  signal: AbortSignal,
): Promise<Result<UserSources, VolumeCloneFault>> {
  const { runId, helperImage: imageName } = input
  const docker = endingItsHelper(io.docker)
  type Cloned = readonly [SourceKey, StackMountSource]
  const cloneOf = async (source: FrozenSource): Promise<Result<Cloned, VolumeCloneFault>> => {
    const { key } = source
    switch (source.kind) {
      case 'writer_free_ro':
        return ok([key, source])
      case 'copied_volume':
      case 'copied_bind': {
        const { s0Volume, ownerUser: user } = source
        const volumeName = labDataVolumeName(runId, 'fork', randomBytes(4).toString('hex'))
        const into = {
          ...({ kind: 'volume', volumeName, volumeNonce: '', baselineVolume: null } as const),
          ...{ dataDir: LAB_MOUNT_CLONE_ROOT, user },
        }
        // Runs up to its first engine call before the next source starts: `clones` keeps their order.
        const made = await createForkCloneVolume(io, { runId, into }, clones, signal)
        if (isErr(made)) return made
        const from = `type=volume,source=${s0Volume},volume-subpath=${LAB_MOUNT_CLONE_SUBPATH}`
        const context = `lab fork clone of ${key}`
        const copy = { volumeName, user, source: from, imageName, labels: made.value, context }
        const volume = volumeName as ForkVolumeName
        const filled = await copyMountIntoLabVolumeClone(docker, copy, signal)
        return mapResult(filled, (): Cloned => [key, { kind: 'fork_copy', volume }])
      }
      default:
        return assertNever(source)
    }
  }
  const copies = [...input.sources.values()].map(cloneOf)
  const made = await settleCloneSteps(copies, 'lab fork stack source clones', signal)
  return mapResult(made, own => new Map(own))
}

/** One clone that serves. */
export interface OpaqueSiblingClone {
  readonly live: OpaqueSiblingS0['live']
  readonly container: string
}

/** The clones on the fork's bridges, and how those of the primary's network namespace start. */
export interface StartedSiblingClones {
  readonly clones: readonly OpaqueSiblingClone[]
  /**
   * Start every clone that joins the network namespace of the running fork app `container`, on `networks`, and wait
   * until it serves.
   */
  readonly joinPrimary: (
    container: string,
    networks: readonly string[],
  ) => Promise<readonly OpaqueSiblingClone[]>
}

type OwnNetns = Extract<SiblingNetnsOwner, { readonly kind: 'own' }>

/** The bridge in place of each live network of a sibling, with the names its clone answers there. */
const bridgesOf = ({ endpoints }: OwnNetns, bridges: MirroredBridges): BridgeEndpoint[] =>
  endpoints.map(({ network, aliases }) => ({ bridge: bridgeMirroring(bridges, network), aliases }))

/** The argv that puts a clone on its first bridge (or on no network), under the host name of the live one. */
const bridgeArgs = (first: BridgeEndpoint | undefined, { hostIdentity }: OwnNetns): string[] => [
  ...['--network', first?.bridge ?? 'none'],
  ...(first?.aliases ?? []).flatMap(alias => ['--network-alias', alias]),
  ...['--hostname', hostIdentity.hostname],
  ...(hostIdentity.domainname === '' ? [] : ['--domainname', hostIdentity.domainname]),
]

/** The argv that runs a clone in the namespace of `container`, whose names it shares: the engine refuses it any of its own. */
const joinArgs = (container: string): string[] => ['--network', `container:${container}`]

/** Siblings that run in one network namespace: the one it belongs to, and those that joined it. */
interface NetnsGroup {
  readonly owner: OpaqueSiblingS0
  readonly own: OwnNetns
  readonly joined: readonly OpaqueSiblingS0[]
}

/** The groups on the bridges, and the siblings in the primary's namespace; one whose owner is not frozen throws. */
function byNetns(siblings: readonly OpaqueSiblingS0[]): {
  readonly groups: readonly NetnsGroup[]
  readonly ofPrimary: readonly OpaqueSiblingS0[]
} {
  const groups = new Map<string, NetnsGroup & { readonly joined: OpaqueSiblingS0[] }>()
  for (const owner of siblings)
    if (owner.netnsOwner.kind === 'own')
      groups.set(owner.live.name, { owner, own: owner.netnsOwner, joined: [] })
  const ofPrimary: OpaqueSiblingS0[] = []
  for (const sibling of siblings) {
    const { netnsOwner, live } = sibling
    switch (netnsOwner.kind) {
      case 'own':
        break
      case 'primary':
        ofPrimary.push(sibling)
        break
      case 'sibling': {
        const group = groups.get(netnsOwner.name)
        if (group === undefined)
          throw new Error(
            `lab fork: ${live.name} runs in the network of ${netnsOwner.name}, which S_0 does not hold`,
          )
        group.joined.push(sibling)
        break
      }
      default:
        assertNever(netnsOwner)
    }
  }
  return { groups: [...groups.values()], ofPrimary }
}

/** The hardened `docker run` argv of one clone in the network `netns` names. */
function cloneRunArgs(input: {
  readonly name: string
  readonly netns: readonly string[]
  readonly sibling: OpaqueSiblingS0
  readonly sources: ForkSources
  /** The `--label` argv that names the run and its owner. */
  readonly labels: readonly string[]
  readonly env: NodeJS.ProcessEnv
  readonly endpoint: ForkIo['pod']['endpoint']
}): string[] {
  const { sibling, endpoint } = input
  const { launch, user, image, inheritedLabels } = sibling
  const sources = sourcesFor(input.sources, user)
  const limits = mirrorContainerQuotas(launch.quotas, input.env)
  const { entrypoint } = launch
  const [head, args] =
    entrypoint.kind === 'argv' ? [entrypoint.head, entrypoint.args] : (['', []] as const)
  return [
    ...['run', '--detach', '--pull=never', '--name', input.name, ...input.netns],
    ...['--user', user, '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges:true'],
    ...LOGGED,
    ...['--memory', limits.memoryLimit, '--memory-swap', limits.memoryLimit],
    ...['--cpus', limits.cpus, '--pids-limit', String(limits.pidsLimit)],
    // Its own come last: the engine keeps the last value of a label.
    ...inheritedLabels.flatMap(key => ['--label', `${key}=`]),
    ...input.labels,
    ...sibling.mounts.flatMap(mount => ['--mount', forkMountValue(sources, mount)]),
    ...witnessMountsOn(endpoint, sibling.mounts).flatMap(value => ['--mount', value]),
    ...launch.tmpfs.flatMap(({ target, options }) => ['--tmpfs', `${target}:${options.join(',')}`]),
    ...Object.entries(launch.env).flatMap(([key, value]) => ['--env', `${key}=${value}`]),
    ...(launch.workdir === '' ? [] : ['--workdir', launch.workdir]),
    ...['--entrypoint', head, '--', image, ...args, ...launch.cmd],
  ]
}

/**
 * Start one fork's own clones of `siblings` on the bridges that mirror their live networks, over the fork's own copy of
 * every source ({@link cloneStackSources}). Those that serve a port or report their health start first and are waited
 * for, on each of their bridges; the rest (a worker, a consumer) only dial them, and start after. Clones that share a
 * network namespace start with its owner, right after it runs and before anything waits for it: a port the owner
 * declares may be served by one of them. Every container lands in `ledger`, claimed before it is made: the caller reaps
 * it with `stopForkIsolation`, whatever fails.
 */
export async function startOpaqueSiblingClones(
  io: Pick<ForkIo, 'pod' | 'supervisor'>,
  input: {
    readonly siblings: readonly OpaqueSiblingS0[]
    readonly bridges: MirroredBridges
    readonly sources: ForkSources
    readonly helperImage: string
    /** Operator env holding the `KOVO_LAB_MAX_*` ceilings a clone's limits clamp to. */
    readonly env: NodeJS.ProcessEnv
    readonly readyTimeoutMs: number
    readonly signal: AbortSignal
  },
  ledger: ForkLedger,
): Promise<StartedSiblingClones> {
  const { siblings, bridges, sources, helperImage: probeImage, env, signal } = input
  const { groups, ofPrimary } = byNetns(siblings)
  const { docker, endpoint } = io.pod
  const { runId } = ledger
  const labels = labVolumeCloneLabels(runId, {
    [LAB_LABELS.role]: 'fork',
    ...io.supervisor.ownerExtraLabels(),
  })
  const context = 'lab fork opaque sibling clones'
  /** Run one clone, on every one of its bridges; it may not serve yet. */
  const launch = async (
    sibling: OpaqueSiblingS0,
    netns: readonly string[],
    further: readonly BridgeEndpoint[],
  ): Promise<string> => {
    const name = `kovo-lab-opaque-${randomBytes(6).toString('hex')}`
    const argv = cloneRunArgs({ name, netns, sibling, sources, labels, env, endpoint })
    io.supervisor.claimArtifact(runId, { kind: 'container', name, scope: 'fork' })
    ledger.created.push({ kind: 'container', name })
    await runOnBridges(docker, argv, { name, further }, signal)
    return name
  }
  /** Wait until the clone `name` serves at the address `netnsContainer` has on each of `networks`. */
  const served = async (
    sibling: OpaqueSiblingS0,
    name: string,
    at: { readonly netnsContainer: string; readonly networks: readonly string[] },
  ): Promise<OpaqueSiblingClone> => {
    const { live, readiness } = sibling
    await requireOpaqueReady(io.pod, readiness, {
      ...{ containerName: name, ...at, probeImage, labels, signal },
      timeoutMs: input.readyTimeoutMs,
    })
    siblingReady.publish({ by: 1, runId, sibling: live.name, readiness: readiness.kind })
    return { live, container: name }
  }
  const join = async (
    sibling: OpaqueSiblingS0,
    netnsContainer: string,
    networks: readonly string[],
  ): Promise<OpaqueSiblingClone> =>
    served(sibling, await launch(sibling, joinArgs(netnsContainer), []), {
      ...{ netnsContainer, networks },
    })
  const startGroup = async ({ owner, own, joined }: NetnsGroup): Promise<OpaqueSiblingClone[]> => {
    const on = bridgesOf(own, bridges)
    const [first, ...further] = on
    const name = await launch(owner, bridgeArgs(first, own), further)
    const networks = on.map(({ bridge }) => bridge)
    const all = [
      served(owner, name, { netnsContainer: name, networks }),
      ...joined.map(sibling => join(sibling, name, networks)),
    ]
    return settleForkSteps(all, context, signal)
  }
  const onlyDials = ({ readiness }: OpaqueSiblingS0): boolean => readiness.kind === 'process_up'
  /** Start those that serve something, then the rest. */
  const inWaves = async <T>(
    all: readonly T[],
    dials: (one: T) => boolean,
    start: (one: T) => Promise<readonly OpaqueSiblingClone[]>,
  ): Promise<readonly OpaqueSiblingClone[]> => {
    const clones: OpaqueSiblingClone[] = []
    for (const wave of [all.filter(one => !dials(one)), all.filter(dials)])
      clones.push(...(await settleForkSteps(wave.map(start), context, signal)).flat())
    return clones
  }
  const groupDials = ({ owner, joined }: NetnsGroup) => [owner, ...joined].every(onlyDials)
  return {
    clones: await inWaves(groups, groupDials, startGroup),
    joinPrimary: (container, networks) =>
      inWaves(ofPrimary, onlyDials, async sibling => [await join(sibling, container, networks)]),
  }
}
