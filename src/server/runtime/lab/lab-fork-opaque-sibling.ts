/**
 * The frozen `S_0` of live siblings Kovo knows nothing about (`layer: runtime`): a document store, a cache, a queue. No
 * driver asks one for a dump. The kernel stops its processes, its writable state is copied as it stands, and a clone
 * recovers from that copy as it would from a power cut.
 *
 *   - Phase A, under the cgroup freezer ({@link quiesced}): lock the containers, name each one paused in the run's crash
 *     record, `pause` them all, then copy every named volume, audit who owns its entries, and commit a rootfs that
 *     changed. Every container must still be paused at the end, else the copies are no single instant
 *     (`s0_quiesce_broken`). `unpause` then runs whatever happened, on no caller's signal.
 *   - Phase B, with the siblings running again: hash the copies, which nothing writes any more, into the digest.
 *   - Two containers sharing a volume are frozen together or not at all: a running writer outside the set is refused. So is
 *     a host bind, which any host process may write while every container is paused.
 *   - Every volume and image is claimed before it is made. A freeze that fails removes its own; a finished one is the
 *     caller's to {@link dropOpaqueS0}.
 *   - State a sibling holds only in memory, or on a tmpfs, is not in `S_0`: its clone starts without it.
 */
import { createHash, randomBytes } from 'node:crypto'
import { assertNever } from '../../../shared/run-status.ts'
import { LAB_S0_UNPAUSE_TIMEOUT_MS } from '../../run-safety-budgets.ts'
import { resumeContainer } from '../sandbox/container-supervisor-artifact-helpers.ts'
import { isFullContainerId } from '../sandbox/container-supervisor-contract.ts'
import type { DbPlantExecutor } from './db-plant.ts'
import { createForkCloneVolume } from './lab-attach-fork-launch.ts'
import type { AttachForkVolumeClone } from './lab-attach-fork-launch.ts'
import { containerLaunchSpec, forkUserOf } from './lab-attach-fork-template.ts'
import type { ContainerLaunchSpec } from './lab-attach-fork-template.ts'
import type { LabCgroupUnmappedReason } from './lab-cgroup-resolver.ts'
import type { ContainerHost } from './lab-container-processes.ts'
import { reapForkClones } from './lab-fork-app-mounts.ts'
import { attestedNames } from './lab-fork-cloned-server.ts'
import type { ForkIo, ForkLedger, ForkSupervisor } from './lab-fork-cloned-server.ts'
import { withFreezeLocks } from './lab-fork-freeze-lock.ts'
import type { LabForkMountCache } from './lab-fork-mount-cache.ts'
import { inspectVolume, otherContainerMounts } from './lab-fork-pg-mounts.ts'
import { OWN_FORK_ROLES } from './lab-fork-pg-route.ts'
import {
  LAB_MOUNT_CLONE_ROOT,
  LAB_MOUNT_CLONE_SUBPATH,
  LAB_VOLUME_CLONE_TIMEOUT_MS,
  copyMountIntoLabVolumeClone,
  createLabVolumeClone,
  labVolumeCloneLabels,
  mountCloneValue,
  settleForkSteps,
} from './lab-fork-volume-clone.ts'
import { contentDigestOf, endingItsHelper, foreignEntryOf } from './lab-fork-opaque-volumes.ts'
import { labDataVolumeName } from './lab-proxy-container-args.ts'
import { LAB_LABELS } from './lab-proxy-spec.ts'
import type { DockerRunner } from './lab-proxy-spec.ts'
import { mirrorContainerQuotas } from './lab-runner-boot.ts'
import { mintS0ImageName } from './sandbox-rule-s0-freeze.ts'
import { assertSandboxRuleArgv } from './sandbox-rule.ts'

declare const S0_STATE_DIGEST: unique symbol

/** SHA-256 over every frozen sibling's rootfs image and volume contents: only a freeze's Phase B mints one. */
export type S0StateDigest = string & { readonly [S0_STATE_DIGEST]: true }

/** How to tell that a clone serves, from what the engine and the kernel attested about the live sibling. */
export type OpaqueReadiness =
  /** The image the clone runs carries its own health check. */
  | { readonly kind: 'healthcheck' }
  /** Ports the sibling both declares and was listening on when it was frozen. */
  | { readonly kind: 'tcp_ports'; readonly ports: readonly [number, ...number[]] }
  /** Nothing to dial: it is as ready as its process is running. */
  | { readonly kind: 'process_up' }

/** The name a container's processes know themselves by: a service that keys its on-disk state by it finds none under another. */
interface HostIdentity {
  readonly hostname: string
  /** Empty when the live container has none. */
  readonly domainname: string
}

/** One frozen sibling: everything a clone is launched from. */
export interface OpaqueSiblingS0 {
  /** The live container's full id and name. */
  readonly live: { readonly id: string; readonly name: string }
  /** The live container's own image, or the one its changed rootfs was committed to. */
  readonly image: string
  readonly launch: Omit<ContainerLaunchSpec, 'image' | 'mounts'>
  /** Numeric non-root `uid:gid` the clone runs as, and owns every copied entry as. */
  readonly user: string
  /** Every DNS name the live sibling answers on the live network. */
  readonly aliases: readonly string[]
  readonly hostIdentity: HostIdentity
  /** Its mounts, each by the `S_0` volume holding the copy (siblings that share a volume share the copy). */
  readonly mounts: readonly {
    readonly volume: string
    readonly target: string
    readonly readOnly: boolean
  }[]
  readonly readiness: OpaqueReadiness
}

/** What a freeze made and holds until it is dropped. */
interface HeldOpaqueS0 {
  readonly volumes: AttachForkVolumeClone[]
  readonly images: string[]
}

export interface OpaqueS0 {
  readonly siblings: readonly OpaqueSiblingS0[]
  readonly digest: S0StateDigest
  /** How long the live siblings stood still. */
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
  /** Full engine ids of the live siblings, frozen as one instant. */
  readonly containerIds: readonly [string, ...string[]]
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
  readonly aliases: readonly string[]
  readonly hostIdentity: HostIdentity
  readonly ports: readonly number[]
}

/** One run of a container's processes: a restart, unlike a pause, changes it. */
interface ContainerRun {
  readonly pid: number
  readonly startedAt: string
}

/** One live volume to copy, once however many siblings mount it. */
interface LiveVolume {
  readonly name: string
  readonly uid: number
  readonly user: string
  /** Some sibling writes it, so the clone must own every entry. */
  readonly writable: boolean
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

/** Read live sibling `id`, or refuse it: nothing here has touched it yet. */
async function readSibling(io: FreezeIo, input: FreezeInput, id: string): Promise<LiveSibling> {
  const { host, signal, networkName } = input
  const { doc, run, running, paused, name } = await inspectContainer(io.docker, id, signal)
  if (!running || paused)
    throw new FreezeRefusal(
      's0_quiesce_broken',
      `${name} is ${paused ? 'already paused' : 'not running'}`,
    )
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
  const bind = launch.mounts.find(mount => mount.kind === 'bind')
  if (bind !== undefined)
    throw new FreezeRefusal(
      'sibling_host_bind_unquiesced',
      `${name} binds a host path at ${bind.target}, which no container pause stops writes to`,
    )
  const declared = new Set(declaredTcpPorts(doc))
  return {
    ...{ id, name, run, launch },
    uid: users[0].uid,
    user: forkUserOf(users[0]),
    aliases: [...new Set(attestedNames(doc, networkName, name))].sort(),
    hostIdentity: hostIdentityOf(doc, name),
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
  for (const { uid, user, launch, name: sibling } of siblings)
    for (const mount of launch.mounts) {
      if (mount.kind !== 'volume') continue
      const { name } = mount
      const seen = volumes.get(name)
      if (seen !== undefined && seen.uid !== uid)
        throw new FreezeRefusal(
          'sibling_multi_uid',
          `volume ${name} is mounted as uid ${seen.uid} and, by ${sibling}, as uid ${uid}`,
        )
      const writable = !mount.readOnly || seen?.writable === true
      volumes.set(name, { name, uid, user: seen?.user ?? user, writable })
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

/** Copy one live volume into a fresh `S_0` volume its sibling's user owns; returns that volume's name. */
async function copyVolume(
  io: FreezeIo,
  input: FreezeInput,
  volume: LiveVolume,
  held: HeldOpaqueS0,
): Promise<string> {
  const { runId, helperImage: imageName, signal } = input
  const { user, name } = volume
  const volumeName = labDataVolumeName(runId, 'opaques0', randomBytes(4).toString('hex'))
  const into = {
    kind: 'volume',
    ...{ volumeName, volumeNonce: '', baselineVolume: null },
    ...{ dataDir: LAB_MOUNT_CLONE_ROOT, user },
  } as const
  const labels = await createForkCloneVolume(io, { runId, into }, held.volumes, signal)
  const source = `type=volume,source=${name}`
  const context = `lab opaque freeze of volume ${name}`
  const copy = { volumeName, user, source, imageName, labels, context }
  await copyMountIntoLabVolumeClone(endingItsHelper(io.docker), copy, signal)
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

/** What Phase A leaves: the live siblings run again, and nothing writes these any more. */
interface FrozenCut {
  /** Live volume name to the `S_0` volume holding its copy. */
  readonly volumes: ReadonlyMap<string, string>
  /** In the order of the siblings. */
  readonly rootfs: readonly { readonly image: string; readonly imageId: string }[]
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
  siblings: readonly LiveSibling[],
  signal: AbortSignal,
): Promise<void> {
  for (const { id, name, run } of siblings) {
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

/** Phase A: every copy of one instant. The siblings run again when it settles, whichever way it does. */
async function quiesced(
  io: FreezeIo,
  input: FreezeInput,
  siblings: readonly LiveSibling[],
  volumes: readonly LiveVolume[],
  held: HeldOpaqueS0,
): Promise<FrozenCut> {
  const { runId, signal } = input
  const ids = siblings.map(sibling => sibling.id)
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
    cut = await copyPaused(io, input, siblings, volumes, held)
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
  siblings: readonly LiveSibling[],
  volumes: readonly LiveVolume[],
  held: HeldOpaqueS0,
): Promise<Omit<FrozenCut, 'pausedMs'>> {
  const { signal } = input
  const context = 'lab opaque sibling freeze'
  const copies = volumes.map(async v => [v.name, await copyVolume(io, input, v, held)] as const)
  const rootfs = siblings.map(sibling => freezeRootfs(io, input, sibling, held))
  // One mounted read-only everywhere needs no owner: its clone never writes it, and the copy fails if it cannot read it.
  const audits = volumes.filter(v => v.writable).map(v => auditOwner(io, input, v))
  try {
    const [copied, images] = await settleForkSteps(
      [
        settleForkSteps(copies, context, signal),
        settleForkSteps(rootfs, context, signal),
        settleForkSteps(audits, context, signal),
      ],
      context,
      signal,
    )
    await assertHeldPaused(io, siblings, signal)
    return { volumes: new Map(copied), rootfs: images }
  } catch (err) {
    if (signal.aborted) throw err
    // A copy that failed because the sibling was let go says so; an audit that refused outranks the copy it doomed.
    await assertHeldPaused(io, siblings, signal)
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
  siblings: readonly LiveSibling[],
  volumes: readonly LiveVolume[],
  cut: FrozenCut,
): Promise<Pick<OpaqueS0, 'siblings' | 'digest'>> {
  const { signal } = input
  const copyOf = (live: string): string => {
    const copy = cut.volumes.get(live)
    if (copy === undefined) throw new Error(`lab opaque freeze: volume ${live} was never copied`)
    return copy
  }
  const digests = new Map(
    await settleForkSteps(
      volumes.map(async ({ name, user }) => {
        return [name, await contentDigestOf(io, input, { name: copyOf(name), user })] as const
      }),
      'lab opaque sibling digest',
      signal,
    ),
  )
  const manifest: unknown[] = []
  const frozen: OpaqueSiblingS0[] = []
  for (const [at, sibling] of siblings.entries()) {
    const { id, name, user, aliases, hostIdentity, ports, launch } = sibling
    const rootfs = cut.rootfs[at]
    if (rootfs === undefined) throw new Error(`lab opaque freeze: ${name} has no rootfs image`)
    const { image: _live, mounts: _mounts, ...rest } = launch
    const mounts = launch.mounts.flatMap(mount =>
      mount.kind === 'volume' ? [{ ...mount, copy: copyOf(mount.name) }] : [],
    )
    manifest.push([
      name,
      rootfs.imageId,
      mounts.map(m => [m.target, m.readOnly, digests.get(m.name)]).sort(),
    ])
    frozen.push({
      ...{ live: { id, name }, image: rootfs.image, launch: rest, user, aliases },
      hostIdentity,
      mounts: mounts.map(({ copy: volume, target, readOnly }) => ({ volume, target, readOnly })),
      readiness: readinessOf(await hasHealthcheck(io.docker, rootfs.image, signal), ports),
    })
  }
  const digest = createHash('sha256').update(JSON.stringify(manifest)).digest('hex')
  return { siblings: frozen, digest: digest as S0StateDigest }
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

/**
 * Freeze live containers `containerIds` as one crash-consistent instant. A refusal leaves nothing behind and the siblings
 * running; so does a rejection, unless it says a container may still be paused (its claim then stays for recovery).
 */
export async function freezeOpaqueSiblings(
  io: FreezeIo,
  input: FreezeInput,
): Promise<FreezeOutcome> {
  const { runId, signal } = input
  const ids = [...new Set(input.containerIds)].sort()
  if (!ids.every(isFullContainerId))
    throw new Error('lab opaque freeze: containers are named by their full 64-hex ids')
  const held: HeldOpaqueS0 = { volumes: [], images: [] }
  try {
    const { siblings, volumes, cut } = await withFreezeLocks(
      io.supervisor.stateDir,
      ids,
      signal,
      async () => {
        const siblings: LiveSibling[] = []
        for (const id of ids) siblings.push(await readSibling(io, input, id))
        const volumes = await readVolumes(io, input, siblings)
        return { siblings, volumes, cut: await quiesced(io, input, siblings, volumes, held) }
      },
    )
    const sealed = await sealCut(io, input, siblings, volumes, cut)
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

/** One started clone. It runs, but may not serve yet: the caller waits for `readiness` before a fork depends on it. */
export interface OpaqueSiblingClone {
  readonly live: OpaqueSiblingS0['live']
  readonly container: string
  readonly readiness: OpaqueReadiness
}

/** The hardened `docker run` argv of one clone, only on the fork's bridge, answering every live name. */
function cloneRunArgs(input: {
  readonly name: string
  readonly network: string
  readonly sibling: OpaqueSiblingS0
  readonly volumeOf: (s0Volume: string) => string
  readonly labels: readonly string[]
  readonly env: NodeJS.ProcessEnv
}): string[] {
  const { sibling, volumeOf } = input
  const { launch, user, image, hostIdentity } = sibling
  const { hostname, domainname } = hostIdentity
  const limits = mirrorContainerQuotas(launch.quotas, input.env)
  const { entrypoint } = launch
  const [head, args] =
    entrypoint.kind === 'argv' ? [entrypoint.head, entrypoint.args] : (['', []] as const)
  return [
    ...['run', '--detach', '--pull=never', '--name', input.name, '--network', input.network],
    ...sibling.aliases.flatMap(alias => ['--network-alias', alias]),
    ...['--hostname', hostname, ...(domainname === '' ? [] : ['--domainname', domainname])],
    ...['--user', user, '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges:true'],
    ...['--memory', limits.memoryLimit, '--memory-swap', limits.memoryLimit],
    ...['--cpus', limits.cpus, '--pids-limit', String(limits.pidsLimit), ...input.labels],
    ...sibling.mounts.flatMap(({ volume, target, readOnly }) => {
      const value = mountCloneValue(volumeOf(volume), target)
      return ['--mount', readOnly ? `${value},readonly` : value]
    }),
    ...launch.tmpfs.flatMap(({ target, options }) => ['--tmpfs', `${target}:${options.join(',')}`]),
    ...Object.entries(launch.env).flatMap(([key, value]) => ['--env', `${key}=${value}`]),
    ...(launch.workdir === '' ? [] : ['--workdir', launch.workdir]),
    ...['--entrypoint', head, '--', image, ...args, ...launch.cmd],
  ]
}

/**
 * Start one fork's own clones of `siblings` on its bridge `network`: each `S_0` volume is copied once for this fork, so
 * clones that shared a live volume share its copy and no fork writes `S_0`. Every resource lands in `ledger`, claimed
 * before it is made: the caller reaps it with `stopForkIsolation`, whatever fails.
 */
export async function startOpaqueSiblingClones(
  io: Pick<ForkIo, 'pod' | 'supervisor'>,
  input: {
    readonly siblings: readonly OpaqueSiblingS0[]
    readonly network: string
    readonly helperImage: string
    /** Operator env holding the `KOVO_LAB_MAX_*` ceilings a clone's limits clamp to. */
    readonly env: NodeJS.ProcessEnv
    readonly signal: AbortSignal
  },
  ledger: ForkLedger,
): Promise<OpaqueSiblingClone[]> {
  const { siblings, network, helperImage: imageName, env, signal } = input
  const { docker } = io.pod
  const { runId } = ledger
  const labels = labVolumeCloneLabels(runId, {
    [LAB_LABELS.role]: 'fork',
    ...io.supervisor.ownerExtraLabels(),
  })
  const users = new Map(siblings.flatMap(s => s.mounts.map(m => [m.volume, s.user] as const)))
  const copyFor = async ([s0Volume, user]: readonly [string, string]) => {
    const volumeName = labDataVolumeName(runId, 'fork', randomBytes(4).toString('hex'))
    io.supervisor.claimArtifact(runId, { kind: 'volume', name: volumeName, scope: 'fork' })
    ledger.created.push({ kind: 'volume', name: volumeName })
    await createLabVolumeClone(docker, { volumeName, labels }, signal)
    const source = `type=volume,source=${s0Volume},volume-subpath=${LAB_MOUNT_CLONE_SUBPATH}`
    const copy = { volumeName, user, source, imageName, labels, context: 'lab fork opaque clone' }
    await copyMountIntoLabVolumeClone(endingItsHelper(docker), copy, signal)
    return [s0Volume, volumeName] as const
  }
  const context = 'lab fork opaque sibling clones'
  const own = new Map(await settleForkSteps([...users].map(copyFor), context, signal))
  const volumeOf = (s0Volume: string): string => {
    const volume = own.get(s0Volume)
    if (volume === undefined) throw new Error(`lab fork: S_0 volume ${s0Volume} was never cloned`)
    return volume
  }
  const start = async (sibling: OpaqueSiblingS0): Promise<OpaqueSiblingClone> => {
    const name = `kovo-lab-opaque-${randomBytes(6).toString('hex')}`
    const argv = cloneRunArgs({ name, network, sibling, volumeOf, labels, env })
    io.supervisor.claimArtifact(runId, { kind: 'container', name, scope: 'fork' })
    ledger.created.push({ kind: 'container', name })
    await admitted(docker, argv, signal)
    return { live: sibling.live, container: name, readiness: sibling.readiness }
  }
  return settleForkSteps(siblings.map(start), context, signal)
}
