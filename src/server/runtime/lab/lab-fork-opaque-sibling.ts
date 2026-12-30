/**
 * The frozen `S_0` of live siblings Kovo knows nothing about (`layer: runtime`): a document store, a cache, a queue. No
 * driver asks one for a dump. The kernel stops its processes, its writable state is copied as it stands, and a clone
 * recovers from that copy as it would from a power cut.
 *
 *   - The app itself is not frozen, but it stands still with them while its own mounts are copied, so what it wrote to them
 *     and what it told a sibling are of one instant.
 *   - Phase A, under the cgroup freezer ({@link quiesced}): lock the containers, name each one paused in the run's crash
 *     record, `pause` them all, then copy every named volume and read-only host bind, audit who owns the entries of a
 *     volume they write, and commit a rootfs that changed. Every container must still be paused at the end, else the
 *     copies are no single instant (`s0_quiesce_broken`). `unpause` then runs whatever happened, on no caller's signal.
 *   - Phase B, with the siblings running again: hash the copies, which nothing writes any more, into the digest.
 *   - Two containers sharing a volume are frozen together or not at all: a running writer outside the set is refused. So is
 *     a writable host bind (`lab-fork-opaque-sources.ts`).
 *   - Every volume and image is claimed before it is made. A freeze that fails removes its own; a finished one is the
 *     caller's to {@link dropOpaqueS0}.
 *   - State a sibling holds only in memory, or on a tmpfs, is not in `S_0`: its clone starts without it.
 */
import { randomBytes } from 'node:crypto'
import { assertNever } from '../../../shared/run-status.ts'
import { LAB_S0_UNPAUSE_TIMEOUT_MS } from '../../run-safety-budgets.ts'
import { resumeContainer } from '../sandbox/container-supervisor-artifact-helpers.ts'
import { isFullContainerId } from '../sandbox/container-supervisor-contract.ts'
import type { DbPlantExecutor } from './db-plant.ts'
import { createForkCloneVolume } from './lab-attach-fork-launch.ts'
import type { AttachForkVolumeClone, AttachMount, PrimaryUser } from './lab-attach-fork-launch.ts'
import { containerLaunchSpec, forkUserOf } from './lab-attach-fork-template.ts'
import type { ContainerLaunchSpec } from './lab-attach-fork-template.ts'
import type { LabCgroupUnmappedReason } from './lab-cgroup-resolver.ts'
import type { ContainerHost } from './lab-container-processes.ts'
import { copyAppMount, reapForkClones } from './lab-fork-app-mounts.ts'
import type { FrozenAppMount } from './lab-fork-app-mounts.ts'
import type { ForkSupervisor } from './lab-fork-cloned-server-contracts.ts'
import { attestedNames } from './lab-fork-cloned-server-inspect.ts'
import { withFreezeLocks } from './lab-fork-freeze-lock.ts'
import type { LabForkMountCache } from './lab-fork-mount-cache.ts'
import { inspectVolume, otherContainerMounts } from './lab-fork-pg-mounts.ts'
import type { PgForkFreezablePeer } from './lab-fork-pg-peers.ts'
import { OWN_FORK_ROLES } from './lab-fork-pg-route.ts'
import {
  LAB_MOUNT_CLONE_ROOT,
  LAB_VOLUME_CLONE_TIMEOUT_MS,
  copyMountIntoLabVolumeClone,
  isCloneSourceDenied,
  settleForkSteps,
} from './lab-fork-volume-clone.ts'
import type { OpaqueReadiness } from './lab-fork-opaque-readiness.ts'
import { contentDigestOf, endingItsHelper, foreignEntryOf } from './lab-fork-opaque-volumes.ts'
import { bindSourcesOf, siblingMountsToCopy, sourceKeyOf } from './lab-fork-opaque-sources.ts'
import type { LiveBind, LiveVolume } from './lab-fork-opaque-sources.ts'
import { labDataVolumeName } from './lab-proxy-container-args.ts'
import type { JoinedNetnsOwner } from './lab-netns-owner.ts'
import type { DockerRunner } from './lab-proxy-spec.ts'
import type { LabFsSentinelMount } from './lab-runner-types.ts'
import { liveSentinelMounts } from './lab-fork-shared-mounts.ts'
import { copyRootOnlyVolume } from './lab-volume-tar-stream.ts'
import { sha256OfParts } from './lab-s0-universe.ts'
import type { Sha256Hex } from './lab-s0-universe.ts'
import { mintS0ImageName } from './sandbox-rule-s0-freeze.ts'
import { assertSandboxRuleArgv } from './sandbox-rule.ts'

/** The name a container's processes know themselves by: a service that keys its on-disk state by it finds none under another. */
interface HostIdentity {
  readonly hostname: string
  /** Empty when the live container has none. */
  readonly domainname: string
}

/** The network namespace a clone runs in: its own on the fork's bridge, or that of the clone of its live owner. */
export type SiblingNetnsOwner =
  | {
      readonly kind: 'own'
      /** Every DNS name the live sibling answers on the live network. */
      readonly aliases: readonly string[]
      readonly hostIdentity: HostIdentity
    }
  | JoinedNetnsOwner

/** One frozen sibling: everything a clone is launched from. */
export interface OpaqueSiblingS0 {
  /** The live container's full id and name. */
  readonly live: { readonly id: string; readonly name: string }
  /** The live container's own image, or the one its changed rootfs was committed to. */
  readonly image: string
  readonly launch: Omit<ContainerLaunchSpec, 'image' | 'mounts'>
  /** Numeric non-root `uid:gid` the clone runs as, and owns every copied entry as. */
  readonly user: string
  readonly netnsOwner: SiblingNetnsOwner
  /** Its mounts, each by the `S_0` volume holding the copy (siblings that share a source share the copy). */
  readonly mounts: readonly {
    readonly volume: string
    readonly target: string
    readonly readOnly: boolean
  }[]
  readonly readiness: OpaqueReadiness
}

type CopiedAppMount = Extract<FrozenAppMount, { readonly kind: 'copied' }>

/** What a freeze made and holds until it is dropped. */
export interface HeldOpaqueS0 {
  readonly volumes: AttachForkVolumeClone[]
  readonly images: string[]
}

export interface OpaqueS0 {
  readonly siblings: readonly OpaqueSiblingS0[]
  /** The app's copied mounts. */
  readonly appMounts: readonly CopiedAppMount[]
  /** Over every frozen sibling's rootfs image and volume contents, and every copied app mount. */
  readonly digest: Sha256Hex
  /** How long the live containers stood still. */
  readonly pausedMs: number
  readonly held: HeldOpaqueS0
}

/**
 * Why these siblings were not frozen. It is about this one attempt: none of them is a `StandingUnforkableReason`, so none
 * ever lets a proof round run on the live target.
 */
export type FreezeRefusalReason =
  /** This host cannot stop the container's processes, or cannot see them: cgroup v1, a remote engine, no `/proc`. */
  | 's0_quiesce_unsupported'
  /** It was not running and unpaused when the freeze began, or did not stay paused until the last copy ended. */
  | 's0_quiesce_broken'
  | 'sibling_runs_as_root'
  /** Its processes, or the entries of a volume, belong to more than one user: one unprivileged clone cannot be both. */
  | 'sibling_multi_uid'
  | 'sibling_host_bind_unquiesced'
  | 'sibling_volume_writer_unquiesced'
  | 'sibling_mount_unsupported'

export type FreezeOutcome =
  | { readonly kind: 'frozen'; readonly s0: OpaqueS0 }
  | {
      readonly kind: 'refused'
      readonly reason: FreezeRefusalReason
      /** Names the container and the fact that refused it. */
      readonly detail: string
    }

/** Unwinds a freeze to {@link freezeOpaqueSiblings}, which answers it as `refused`. */
class FreezeRefusal extends Error {
  readonly reason: FreezeRefusalReason

  constructor(reason: FreezeRefusalReason, detail: string) {
    super(detail)
    this.name = 'FreezeRefusal'
    this.reason = reason
  }
}

/** The host's own engine: a guest's holds no live sibling. */
export interface FreezeIo {
  readonly docker: DockerRunner
  readonly exec: DbPlantExecutor
  readonly supervisor: ForkSupervisor
}

export interface FreezeInput {
  readonly runId: string
  /** The live siblings by full engine id, frozen as one instant, and whose network namespace each runs in. */
  readonly siblings: readonly Pick<PgForkFreezablePeer, 'containerId' | 'netnsOwner'>[]
  /** The live app, which stands still with them while `mounts` are copied for `user` (none: it is not touched). */
  readonly app: {
    readonly id: string
    readonly user: string
    readonly primaryUser: PrimaryUser
    readonly mounts: readonly AttachMount[]
  }
  /** The run's armed sentinel: its binds are the host's own, so they refuse no sibling and no clone holds them. */
  readonly sentinel: LabFsSentinelMount | undefined
  /** The live network whose names the clones answer. */
  readonly networkName: string
  /** The image whose `cp` and `node` run every helper (the fork's relay image, whatever a sibling ships). */
  readonly helperImage: string
  readonly host: ContainerHost
  readonly mountCache: LabForkMountCache
  readonly signal: AbortSignal
}

/** One live sibling as read just before the pause. */
interface LiveSibling {
  readonly id: string
  readonly name: string
  readonly run: ContainerRun
  readonly uid: number
  readonly user: string
  readonly launch: ContainerLaunchSpec
  /** Those of `launch` its clone gets a copy of. */
  readonly mounts: readonly AttachMount[]
  readonly netnsOwner: SiblingNetnsOwner
  readonly ports: readonly number[]
}

/** A container a freeze pauses, as it ran just before. */
type RunningContainer = Pick<LiveSibling, 'id' | 'name' | 'run'>

/** One run of a container's processes: a restart, unlike a pause, changes it. */
interface ContainerRun {
  readonly pid: number
  readonly startedAt: string
}

const asRecord = (value: unknown): Record<string, unknown> =>
  value !== null && typeof value === 'object' && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : {}
const asString = (value: unknown): string => (typeof value === 'string' ? value : '')

async function admitted(
  docker: DockerRunner,
  argv: string[],
  signal: AbortSignal,
): Promise<string> {
  assertSandboxRuleArgv(argv, 'lab')
  return docker(argv, signal)
}

async function inspectContainer(docker: DockerRunner, id: string, signal: AbortSignal) {
  const argv = ['inspect', '--type', 'container', '--format', '{{json .}}', id]
  const doc = asRecord(JSON.parse((await admitted(docker, argv, signal)).trim()) as unknown)
  if (doc.Id !== id) throw new Error(`lab opaque freeze: inspect of ${id} answered another id`)
  const state = asRecord(doc.State)
  const run: ContainerRun = { pid: Number(state.Pid), startedAt: asString(state.StartedAt) }
  const name = asString(doc.Name)
  const running = state.Running === true && state.Restarting !== true
  const paused = state.Paused === true
  return { doc, run, running, paused, name: name.startsWith('/') ? name.slice(1) : name }
}

function unmappedRefusal(reason: LabCgroupUnmappedReason): FreezeRefusalReason {
  switch (reason) {
    case 'non_linux':
    case 'guest_engine':
    case 'cgroup_v1_or_hybrid':
    case 'proc_unreadable':
      return 's0_quiesce_unsupported'
    case 'container_not_running':
    case 'pid_changed':
      return 's0_quiesce_broken'
    default:
      return assertNever(reason)
  }
}

/** The tcp ports an inspect document declares (`Config.ExposedPorts`: `6379/tcp`). */
const declaredTcpPorts = (doc: Record<string, unknown>): number[] =>
  Object.keys(asRecord(asRecord(doc.Config).ExposedPorts)).flatMap(key => {
    const [port, protocol = 'tcp'] = key.split('/')
    return protocol === 'tcp' ? [Number(port)] : []
  })

/** The host name an inspect document answers, the engine's own short-id default included; one without any throws. */
function hostIdentityOf(doc: Record<string, unknown>, name: string): HostIdentity {
  const { Hostname, Domainname } = asRecord(doc.Config)
  const hostname = asString(Hostname)
  if (hostname === '') throw new Error(`lab opaque freeze: inspect of ${name} answered no hostname`)
  return { hostname, domainname: asString(Domainname) }
}

/** Container `id` as it runs now, or a refusal: one that is stopped or already paused is not ours to resume. */
async function readRunning(docker: DockerRunner, id: string, signal: AbortSignal) {
  const { doc, run, running, paused, name } = await inspectContainer(docker, id, signal)
  if (!running || paused)
    throw new FreezeRefusal(
      's0_quiesce_broken',
      `${name} is ${paused ? 'already paused' : 'not running'}`,
    )
  return { id, doc, run, name }
}

/** Read a live sibling, or refuse it: nothing here has touched it yet. */
async function readSibling(
  io: FreezeIo,
  input: FreezeInput,
  { containerId: id, netnsOwner }: FreezeInput['siblings'][number],
): Promise<LiveSibling> {
  const { host, signal, networkName } = input
  const { doc, run, name } = await readRunning(io.docker, id, signal)
  const cgroup = await host.resolveCgroup(io.docker, id, signal)
  if (cgroup.kind === 'unmapped')
    throw new FreezeRefusal(unmappedRefusal(cgroup.reason), `${name}: ${cgroup.detail}`)
  // An engine in another pid namespace reports pids that name unrelated processes here.
  if (!cgroup.cgroupPath.includes(id))
    throw new FreezeRefusal(
      's0_quiesce_unsupported',
      `${name}: pid ${run.pid} of this host runs in ${cgroup.cgroupPath}, not in the container`,
    )
  const { users, listening } = await host.processes(cgroup.cgroupPath, run.pid)
  const uids = new Set(users.map(user => user.uid))
  if (uids.has(0))
    throw new FreezeRefusal('sibling_runs_as_root', `${name} runs a process as uid 0`)
  if (uids.size > 1)
    throw new FreezeRefusal('sibling_multi_uid', `${name} runs as uids ${[...uids].join(', ')}`)
  const read = containerLaunchSpec(doc)
  if (read.kind === 'unsupported_mounts') {
    const [{ type, target }] = read.mounts
    throw new FreezeRefusal('sibling_mount_unsupported', `${name} has a ${type} mount at ${target}`)
  }
  const { launch } = read
  const toCopy = siblingMountsToCopy(launch.mounts, liveSentinelMounts(input.sentinel))
  if (toCopy.kind === 'refused')
    throw new FreezeRefusal('sibling_host_bind_unquiesced', `${name} ${toCopy.detail}`)
  const declared = new Set(declaredTcpPorts(doc))
  return {
    ...{ id, name, run, launch, mounts: toCopy.mounts },
    uid: users[0].uid,
    user: forkUserOf(users[0]),
    // One in the namespace of another has no endpoint, no DNS name and no host name of its own.
    netnsOwner:
      netnsOwner.kind === 'own'
        ? {
            kind: 'own',
            aliases: [...new Set(attestedNames(doc, networkName, name))].sort(),
            hostIdentity: hostIdentityOf(doc, name),
          }
        : netnsOwner,
    ports: listening.filter(port => declared.has(port)),
  }
}

/** Every volume the siblings mount, each a plain local one no running container outside the set can write. */
async function readVolumes(
  io: FreezeIo,
  input: FreezeInput,
  siblings: readonly LiveSibling[],
): Promise<LiveVolume[]> {
  const { runId, mountCache, signal } = input
  const volumes = new Map<string, LiveVolume>()
  for (const { uid, user, mounts, name: sibling } of siblings)
    for (const mount of mounts) {
      if (mount.kind !== 'volume') continue
      const { name } = mount
      const seen = volumes.get(name)
      if (seen !== undefined && seen.uid !== uid)
        throw new FreezeRefusal(
          'sibling_multi_uid',
          `volume ${name} is mounted as uid ${seen.uid} and, by ${sibling}, as uid ${uid}`,
        )
      const writable = !mount.readOnly || seen?.writable === true
      const key = sourceKeyOf(mount, user)
      const copied = {
        kind: 'volume',
        key,
        source: `type=volume,source=${name}`,
        label: `volume ${name}`,
      } as const
      volumes.set(name, { ...copied, name, uid, user: seen?.user ?? user, writable })
    }
  const [first] = siblings
  if (volumes.size === 0 || first === undefined) return []
  for (const name of volumes.keys()) {
    const volume = await inspectVolume(io.exec, name, signal)
    if (volume.kind === 'unattestable')
      throw new FreezeRefusal('sibling_mount_unsupported', `volume ${name} is not a local volume`)
    if (volume.device !== 'none')
      throw new FreezeRefusal(
        'sibling_host_bind_unquiesced',
        `volume ${name} is host path ${volume.device.path}`,
      )
  }
  const frozen = new Set(siblings.map(sibling => sibling.id))
  const others = await otherContainerMounts(io.exec, {
    ...{ runId, mountCache, signal, primary: first, protectedIds: frozen },
    ...{ ownForkRoles: OWN_FORK_ROLES, read: 'cached' },
  })
  if (others.kind === 'unattested')
    throw new Error(`lab opaque freeze: other containers' mounts are unattested: ${others.detail}`)
  const writers = others.mounts.filter(
    ({ containerId, mount }) =>
      mount.kind === 'volume' &&
      !mount.readOnly &&
      volumes.has(mount.name) &&
      !frozen.has(containerId),
  )
  if (writers.length === 0) return [...volumes.values()]
  // A stopped writer (a finished init container) writes nothing while the copy runs.
  const ps = ['ps', '--quiet', '--no-trunc']
  const running = new Set((await admitted(io.docker, ps, signal)).split(/\s+/))
  const writer = writers.find(({ containerId }) => running.has(containerId))
  if (writer !== undefined && writer.mount.kind === 'volume')
    throw new FreezeRefusal(
      'sibling_volume_writer_unquiesced',
      `volume ${writer.mount.name} is also written by running container ${writer.containerId}`,
    )
  return [...volumes.values()]
}

/** Refuses a volume holding an entry of another user: the unprivileged copy would silently hand it to the clone's. */
async function auditOwner(io: FreezeIo, input: FreezeInput, volume: LiveVolume): Promise<void> {
  const { name, uid } = volume
  const foreign = await foreignEntryOf(io, input, volume)
  if (foreign !== null)
    throw new FreezeRefusal(
      'sibling_multi_uid',
      `volume ${name} is written as uid ${uid}, but uid ${foreign.uid} owns ${foreign.path}`,
    )
}

/**
 * Copy one live source into a fresh `S_0` volume its sibling's user owns; returns that volume's name. A named volume
 * holding an entry that user may not read is copied through the read-only root reader; a host path never is.
 */
async function copySource(
  io: FreezeIo,
  input: FreezeInput,
  live: LiveVolume | LiveBind,
  held: HeldOpaqueS0,
): Promise<string> {
  const { runId, helperImage: imageName, signal } = input
  const { source, label, user } = live
  const volumeName = labDataVolumeName(runId, 'opaques0', randomBytes(4).toString('hex'))
  const into = {
    kind: 'volume',
    ...{ volumeName, volumeNonce: '', baselineVolume: null },
    ...{ dataDir: LAB_MOUNT_CLONE_ROOT, user },
  } as const
  const labels = await createForkCloneVolume(io, { runId, into }, held.volumes, signal)
  const context = `lab opaque freeze of ${label}`
  const copy = { volumeName, user, source, imageName, labels, context }
  try {
    await copyMountIntoLabVolumeClone(endingItsHelper(io.docker), copy, signal)
  } catch (err) {
    if (live.kind === 'bind' || !isCloneSourceDenied(err)) throw err
    // It ends its own helpers on an abort.
    await copyRootOnlyVolume(io.docker, { ...copy, volume: live.name }, signal)
  }
  return volumeName
}

/** Whether a `diff` line is only the mountpoint the engine itself made for one of `targets` (or a directory above it). */
const isMountpointChange = (line: string, targets: readonly string[]): boolean => {
  const [kind, path = ''] = [line.slice(0, 1), line.slice(2)]
  return kind !== 'D' && targets.some(target => target === path || target.startsWith(`${path}/`))
}

/** The image holding a paused sibling's rootfs: its own when nothing in the rootfs changed, else a fresh commit. */
async function freezeRootfs(
  io: FreezeIo,
  input: FreezeInput,
  { id, launch }: LiveSibling,
  held: HeldOpaqueS0,
): Promise<{ readonly image: string; readonly imageId: string }> {
  const targets = [...launch.mounts, ...launch.tmpfs].map(mount => mount.target)
  const diff = await admitted(io.docker, ['diff', id], input.signal)
  const changed = diff.split('\n').some(line => line !== '' && !isMountpointChange(line, targets))
  if (!changed) return { image: launch.image, imageId: launch.image }
  input.signal.throwIfAborted()
  const image = mintS0ImageName()
  io.supervisor.claimArtifact(input.runId, { kind: 'image', name: image, scope: 'fork' })
  held.images.push(image)
  // Not on the caller's signal: the engine finishes a commit whose CLI was cut off, after our `image rm` found nothing.
  const bound = AbortSignal.timeout(LAB_VOLUME_CLONE_TIMEOUT_MS)
  const imageId = (await admitted(io.docker, ['commit', '--pause=false', id, image], bound)).trim()
  if (imageId === '') throw new Error(`lab opaque freeze: commit of ${id} named no image`)
  return { image, imageId }
}

/** Everything read before the pause: the siblings with their volumes and host binds, and every container to pause. */
interface LiveStack {
  readonly siblings: readonly LiveSibling[]
  readonly volumes: readonly LiveVolume[]
  readonly binds: readonly LiveBind[]
  readonly paused: readonly RunningContainer[]
}

/** What Phase A leaves: the live siblings run again, and nothing writes these any more. */
interface FrozenCut {
  /** The key of a live source to the `S_0` volume holding its copy. */
  readonly copies: ReadonlyMap<string, string>
  /** In the order of the siblings. */
  readonly rootfs: readonly { readonly image: string; readonly imageId: string }[]
  readonly appMounts: readonly CopiedAppMount[]
  readonly pausedMs: number
}

/** The first refusal among the failures {@link settleForkSteps} folded together. */
function refusalIn(err: unknown): FreezeRefusal | null {
  if (err instanceof FreezeRefusal) return err
  const nested = err instanceof AggregateError ? (err.errors as unknown[]) : []
  return nested.map(refusalIn).find(found => found !== null) ?? null
}

async function assertHeldPaused(
  io: FreezeIo,
  paused: readonly RunningContainer[],
  signal: AbortSignal,
): Promise<void> {
  for (const { id, name, run } of paused) {
    const now = await inspectContainer(io.docker, id, signal)
    const same = now.run.pid === run.pid && now.run.startedAt === run.startedAt
    if (!now.paused || !same)
      throw new FreezeRefusal(
        's0_quiesce_broken',
        `${name} was ${same ? 'unpaused' : 'restarted'} by something else while it was copied`,
      )
  }
}

/** Resume every one of `ids` and release its claim; one that may still be paused keeps it and rejects. */
async function resumeSiblings(io: FreezeIo, runId: string, ids: readonly string[]): Promise<void> {
  const stuck: string[] = []
  await Promise.all(
    ids.map(async containerId => {
      const outcome = await resumeContainer(
        (argv, on) => admitted(io.docker, argv, on),
        containerId,
      )
      const claim = { kind: 'paused_container', containerId, scope: 'fork' } as const
      io.supervisor.releaseArtifact(runId, claim, outcome)
      if (outcome === 'retained') stuck.push(containerId)
    }),
  )
  if (stuck.length > 0)
    throw new Error(`lab opaque freeze: live container(s) ${stuck.join(', ')} may still be paused`)
}

/** Phase A: every copy of one instant. The containers run again when it settles, whichever way it does. */
async function quiesced(
  io: FreezeIo,
  input: FreezeInput,
  live: LiveStack,
  held: HeldOpaqueS0,
): Promise<FrozenCut> {
  const { runId, signal } = input
  const ids = live.paused.map(container => container.id)
  const claimed: string[] = []
  const pausedAt = performance.now()
  let cut: Omit<FrozenCut, 'pausedMs'>
  let failed: { readonly error: unknown } | null = null
  try {
    signal.throwIfAborted()
    for (const containerId of ids) {
      io.supervisor.claimArtifact(runId, { kind: 'paused_container', containerId, scope: 'fork' })
      claimed.push(containerId)
    }
    // Not on the caller's signal: a pause whose CLI was cut off may land after the `unpause` below.
    await admitted(io.docker, ['pause', ...ids], AbortSignal.timeout(LAB_S0_UNPAUSE_TIMEOUT_MS))
    signal.throwIfAborted()
    cut = await copyPaused(io, input, live, held)
  } catch (error) {
    failed = { error }
    throw error
  } finally {
    try {
      await resumeSiblings(io, runId, claimed)
    } catch (stuck) {
      // A live service left frozen is the worse failure: it is never hidden behind the first one.
      if (failed !== null)
        throw new AggregateError(
          [failed.error, stuck],
          `${String(failed.error)}; then ${String(stuck)}`,
        )
      throw stuck
    }
  }
  return { ...cut, pausedMs: Math.round(performance.now() - pausedAt) }
}

async function copyPaused(
  io: FreezeIo,
  input: FreezeInput,
  { siblings, volumes, binds, paused }: LiveStack,
  held: HeldOpaqueS0,
): Promise<Omit<FrozenCut, 'pausedMs'>> {
  const { runId, signal, app, helperImage: imageName } = input
  const context = 'lab opaque sibling freeze'
  const owned = { runId, user: app.user, primaryUser: app.primaryUser, imageName }
  const mounts = app.mounts.map(mount => copyAppMount(io, owned, mount, held.volumes, signal))
  const sources = [...volumes, ...binds]
  const copies = sources.map(async s => [s.key, await copySource(io, input, s, held)] as const)
  const rootfs = siblings.map(sibling => freezeRootfs(io, input, sibling, held))
  // One mounted read-only everywhere needs no owner: its clone never writes it.
  const audits = volumes.filter(v => v.writable).map(v => auditOwner(io, input, v))
  try {
    const [appMounts, copied, images] = await settleForkSteps(
      [
        settleForkSteps(mounts, context, signal),
        settleForkSteps(copies, context, signal),
        settleForkSteps(rootfs, context, signal),
        settleForkSteps(audits, context, signal),
      ],
      context,
      signal,
    )
    await assertHeldPaused(io, paused, signal)
    return { copies: new Map(copied), rootfs: images, appMounts }
  } catch (err) {
    if (signal.aborted) throw err
    // A copy that failed because a container was let go says so; an audit that refused outranks the copy it doomed.
    await assertHeldPaused(io, paused, signal)
    throw refusalIn(err) ?? err
  }
}

/** Whether `image` carries a health check of its own, which every container run from it inherits. */
async function hasHealthcheck(
  docker: DockerRunner,
  image: string,
  signal: AbortSignal,
): Promise<boolean> {
  const argv = ['image', 'inspect', '--format', '{{json .Config}}', image]
  const config = asRecord(JSON.parse((await admitted(docker, argv, signal)).trim()) as unknown)
  const test = asRecord(config.Healthcheck).Test
  return Array.isArray(test) && test.length > 0 && test[0] !== 'NONE'
}

function readinessOf(healthcheck: boolean, ports: readonly number[]): OpaqueReadiness {
  if (healthcheck) return { kind: 'healthcheck' }
  const [first, ...rest] = ports
  return first === undefined
    ? { kind: 'process_up' }
    : { kind: 'tcp_ports', ports: [first, ...rest] }
}

/** Phase B: hash what Phase A copied, and describe the clones that start from it. */
async function sealCut(
  io: FreezeIo,
  input: FreezeInput,
  { siblings, volumes, binds }: LiveStack,
  cut: FrozenCut,
): Promise<Pick<OpaqueS0, 'siblings' | 'appMounts' | 'digest'>> {
  const { signal, app } = input
  const { appMounts } = cut
  const digestOf = (name: string, user: string): Promise<string> =>
    contentDigestOf(io, input, { name, user, layout: 'clone_subpath' })
  const copyOf = (key: string): string => {
    const copy = cut.copies.get(key)
    if (copy === undefined) throw new Error(`lab opaque freeze: ${key} was never copied`)
    return copy
  }
  const digests = new Map(
    await settleForkSteps(
      [...volumes, ...binds].map(async ({ key, user }) => {
        return [key, await digestOf(copyOf(key), user)] as const
      }),
      'lab opaque sibling digest',
      signal,
    ),
  )
  const manifest: unknown[] = []
  const frozen: OpaqueSiblingS0[] = []
  for (const [at, sibling] of siblings.entries()) {
    const { id, name, user, netnsOwner, ports, launch } = sibling
    const rootfs = cut.rootfs[at]
    if (rootfs === undefined) throw new Error(`lab opaque freeze: ${name} has no rootfs image`)
    const { image: _live, mounts: _mounts, ...rest } = launch
    const mounts = sibling.mounts.map(mount => ({ ...mount, key: sourceKeyOf(mount, user) }))
    manifest.push([
      name,
      rootfs.imageId,
      mounts.map(m => [m.target, m.readOnly, digests.get(m.key)]).sort(),
    ])
    frozen.push({
      ...{ live: { id, name }, image: rootfs.image, launch: rest, user },
      netnsOwner,
      mounts: mounts.map(({ key, target, readOnly }) => {
        return { volume: copyOf(key), target, readOnly }
      }),
      readiness: readinessOf(await hasHealthcheck(io.docker, rootfs.image, signal), ports),
    })
  }
  const mountDigests = await settleForkSteps(
    appMounts.map(async ({ live, volume }) => {
      return [live.target, live.readOnly, await digestOf(volume, app.user)] as const
    }),
    'lab app mount digest',
    signal,
  )
  const digest = sha256OfParts([manifest, mountDigests.toSorted()])
  return { siblings: frozen, appMounts, digest }
}

/** Remove what a freeze holds, once no fork is cloned from it (idempotent); rejects with every failure, keeping its claim. */
export async function dropOpaqueS0(io: FreezeIo, runId: string, held: HeldOpaqueS0): Promise<void> {
  const failures: unknown[] = []
  const step = async (run: () => Promise<void>): Promise<void> => {
    try {
      await run()
    } catch (error) {
      failures.push(error)
    }
  }
  // Removals run after the run's own signal may have fired.
  await reapForkClones(io, runId, held.volumes, step, new AbortController().signal)
  for (const name of [...held.images])
    await step(async () => {
      // `--force`: an image that was never made is already gone.
      const argv = ['image', 'rm', '--force', name]
      await admitted(io.docker, argv, AbortSignal.timeout(LAB_VOLUME_CLONE_TIMEOUT_MS))
      io.supervisor.releaseArtifact(runId, { kind: 'image', name, scope: 'fork' }, 'removed')
      held.images.splice(held.images.indexOf(name), 1)
    })
  if (failures.length === 1) throw failures[0]
  if (failures.length > 1)
    throw new AggregateError(failures, `lab opaque freeze: dropping S_0 of run ${runId} failed`)
}

/** Read everything the freeze needs of the live containers, before one is paused. */
async function readStack(
  io: FreezeIo,
  input: FreezeInput,
  planned: FreezeInput['siblings'],
): Promise<LiveStack> {
  const siblings: LiveSibling[] = []
  for (const sibling of planned) siblings.push(await readSibling(io, input, sibling))
  const volumes = await readVolumes(io, input, siblings)
  const { app, signal } = input
  const live = { siblings, volumes, binds: bindSourcesOf(siblings) }
  if (app.mounts.length === 0) return { ...live, paused: siblings }
  return { ...live, paused: [...siblings, await readRunning(io.docker, app.id, signal)] }
}

/**
 * Freeze live containers `siblings` as one crash-consistent instant, together with the mounts of the app. A refusal
 * leaves nothing behind and every container running; so does a rejection, unless it says a container may still be paused
 * (its claim then stays for recovery).
 */
export async function freezeOpaqueSiblings(
  io: FreezeIo,
  input: FreezeInput,
): Promise<FreezeOutcome> {
  const { runId, signal } = input
  const planned = [...new Map(input.siblings.map(s => [s.containerId, s])).values()].sort((a, b) =>
    a.containerId < b.containerId ? -1 : 1,
  )
  const ids = planned.map(({ containerId }) => containerId)
  const toPause = input.app.mounts.length === 0 ? ids : [...ids, input.app.id]
  if (!toPause.every(isFullContainerId))
    throw new Error('lab opaque freeze: containers are named by their full 64-hex ids')
  const held: HeldOpaqueS0 = { volumes: [], images: [] }
  try {
    const { stateDir } = io.supervisor
    const { live, cut } = await withFreezeLocks(stateDir, toPause, signal, async () => {
      const live = await readStack(io, input, planned)
      return { live, cut: await quiesced(io, input, live, held) }
    })
    const sealed = await sealCut(io, input, live, cut)
    return { kind: 'frozen', s0: { ...sealed, pausedMs: cut.pausedMs, held } }
  } catch (err) {
    try {
      await dropOpaqueS0(io, runId, held)
    } catch (left) {
      throw new AggregateError([err, left], `${String(err)}; then its cleanup: ${String(left)}`)
    }
    if (err instanceof FreezeRefusal)
      return { kind: 'refused', reason: err.reason, detail: err.message }
    throw err
  }
}
