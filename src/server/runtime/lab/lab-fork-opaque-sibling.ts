/**
 * The frozen `S_0` of a closed stack (`layer: runtime`): the app's own mounts, and its live siblings Kovo knows nothing
 * about, a document store, a cache, a queue. No driver asks one for a dump. The kernel stops its processes, its writable
 * state is copied as it stands, and a clone recovers from that copy as it would from a power cut.
 *
 *   - The app is frozen as its siblings are: its rootfs is committed when anything in it changed, whatever databases the
 *     stack has. An app keeps install state and runtime config there, and a fork without them is another app. It stands
 *     still with its siblings, so what it wrote there and what it told a sibling are of one instant.
 *   - What is copied, and as whom, is planned before anything is paused (`planStackMounts`, `lab-fork-stack-mounts.ts`):
 *     one copy per volume or host path, however many of the app and its siblings mount it. A refused plan touches nothing.
 *   - Phase A, under the cgroup freezer ({@link quiesced}): lock the containers, name each one paused in the run's crash
 *     record, `pause` them all, then make every planned copy (`copyStackSource`) and commit a rootfs that changed. Every
 *     container must still be paused at the end, and nothing outside the stack may have written what was copied
 *     (`strayWriterOf`), else the copies are no single instant (`s0_quiesce_broken`). `unpause` then runs whatever
 *     happened, on no caller's signal.
 *   - Phase B, with the stack running again: hash the copies, which nothing writes any more, into the digest.
 *   - Every volume and image is claimed before it is made. A freeze that fails removes its own; a finished one is the
 *     caller's to {@link dropOpaqueS0}.
 *   - State a sibling holds only in memory, or on a tmpfs, is not in `S_0`: its clone starts without it, and the `S_0`
 *     says so (`lab-fork-volatile-siblings.ts`).
 */
import { isDeepStrictEqual } from 'node:util'
import { assertNever } from '../../../shared/run-status.ts'
import { err, isErr, mapResult, ok } from '../../core/fx/result.ts'
import type { Result } from '../../core/fx/result.ts'
import { LAB_S0_UNPAUSE_TIMEOUT_MS } from '../../run-safety-budgets.ts'
import { resumeContainer } from '../sandbox/container-supervisor-artifact-helpers.ts'
import { isFullContainerId } from '../sandbox/container-supervisor-contract.ts'
import type { DbConnection, DbPlantExecutor } from './db-plant.ts'
import type {
  AppRootfs,
  AttachForkVolumeClone,
  AttachMount,
  PrimaryUser,
} from './lab-attach-fork-launch.ts'
import { containerLaunchSpec } from './lab-attach-fork-template.ts'
import type { ContainerLaunchSpec } from './lab-attach-fork-template.ts'
import type { LabCgroupUnmappedReason } from './lab-cgroup-resolver.ts'
import type { ContainerHost } from './lab-container-processes.ts'
import type { ForkSupervisor } from './lab-fork-cloned-server-contracts.ts'
import { planPhysicalObservers } from './lab-fork-db-rebind.ts'
import type { DbHolderLaunch, PhysicalDbPlan } from './lab-fork-db-rebind.ts'
import { withFreezeLocks } from './lab-fork-freeze-lock.ts'
import type { LabForkMountCache } from './lab-fork-mount-cache.ts'
import { siblingNetnsOf } from './lab-fork-netns-peers.ts'
import type { SiblingNetnsOwner } from './lab-fork-netns-peers.ts'
import type { OpaqueReadiness } from './lab-fork-opaque-readiness.ts'
import { contentDigestOf } from './lab-fork-opaque-volumes.ts'
import type { VolumeContents } from './lab-fork-opaque-volumes.ts'
import { volatilityOf } from './lab-fork-volatile-siblings.ts'
import type { SiblingVolatility } from './lab-fork-volatile-siblings.ts'
import { isRootfsChanged } from './lab-fork-rootfs-diff.ts'
import { sourceKeyOfMount } from './lab-fork-host-paths.ts'
import { frozenCopyOf, strayWriterOf } from './lab-fork-stack-closure.ts'
import type {
  CanonicalMount,
  ClosedStack,
  ClosedStackMember,
  FrozenSource,
  LiveContainerId,
  NonRootUidGid,
  PhysicalDbObserver,
  SourceKey,
} from './lab-fork-stack-closure.ts'
import { copyStackSource, planStackMounts } from './lab-fork-stack-mounts.ts'
import type {
  LiveUser,
  PlannedCopy,
  StackMountPlan,
  StackSourceCopy,
} from './lab-fork-stack-mounts.ts'
import {
  LAB_VOLUME_CLONE_TIMEOUT_MS,
  reapForkClones,
  settleCloneSteps,
  settleForkSteps,
  volumeCloneError,
} from './lab-fork-volume-clone.ts'
import type { VolumeCloneFault } from './lab-fork-volume-clone.ts'
import type { DockerRunner } from './lab-proxy-spec.ts'
import { sha256OfParts } from './lab-s0-universe.ts'
import type { Sha256Hex } from './lab-s0-universe.ts'
import { mintS0ImageName } from './sandbox-rule-s0-freeze.ts'
import { assertSandboxRuleArgv } from './sandbox-rule.ts'

/** One frozen sibling: everything a clone is launched from. */
export interface OpaqueSiblingS0 {
  /** The live container's full id and name. */
  readonly live: { readonly id: string; readonly name: string }
  /** The live container's own image, or the one its changed rootfs was committed to. */
  readonly image: string
  readonly launch: Omit<ContainerLaunchSpec, 'image' | 'mounts'>
  /** The live container's labels a committed `image` carries too (none on its own image): its clone empties each. */
  readonly inheritedLabels: readonly string[]
  /** Numeric non-root `uid:gid` the clone runs as. */
  readonly user: string
  readonly netnsOwner: SiblingNetnsOwner
  readonly mounts: readonly CanonicalMount[]
  readonly readiness: OpaqueReadiness
  /** What of its state the freeze could not copy, as far as its mounts and its rootfs tell. */
  readonly volatility: SiblingVolatility
}

/** The app as every fork of the run launches it. */
export interface FrozenApp {
  /** The live app's full engine id. */
  readonly id: LiveContainerId
  readonly rootfs: AppRootfs
  /** Who its fork runs as: its own user, or that of the siblings a root app shares a volume with. */
  readonly user: string
  readonly mounts: readonly CanonicalMount[]
}

/** What a freeze made and holds until it is dropped. */
export interface HeldOpaqueS0 {
  readonly volumes: AttachForkVolumeClone[]
  readonly images: string[]
}

export interface OpaqueS0 {
  readonly siblings: readonly OpaqueSiblingS0[]
  readonly app: FrozenApp
  /** Every database of the stack, each once. */
  readonly observers: readonly PhysicalDbObserver[]
  /** Everything the app and its siblings mount, each source once. */
  readonly sources: ReadonlyMap<SourceKey, FrozenSource>
  /** Over the rootfs image and mounts of the app and of every sibling; `null`: no sibling, and nothing of the app to copy. */
  readonly digest: Sha256Hex | null
  /** How long the live containers stood still. */
  readonly pausedMs: number
  readonly held: HeldOpaqueS0
}

/**
 * Why these siblings were not frozen. It is about this one attempt: none of them is a `StandingUnforkableReason`, so none
 * ever lets a proof round run on the live target.
 */
export type FreezeRefusalReason =
  /** This host cannot stop the container's processes, or cannot see them: cgroup v1, a remote engine, no `/proc`, no pid. */
  | 's0_quiesce_unsupported'
  /** It was not running and unpaused when the freeze began, or something ran or wrote until the last copy ended. */
  | 's0_quiesce_broken'
  /** Its processes, or the entries of a volume, belong to more than one user: one unprivileged clone cannot be both. */
  | 'sibling_multi_uid'
  | 'sibling_host_bind_unquiesced'
  | 'sibling_mount_unsupported'

export type FreezeOutcome =
  | { readonly kind: 'frozen'; readonly s0: OpaqueS0 }
  | {
      readonly kind: 'refused'
      readonly reason: FreezeRefusalReason
      /** Names the container and the fact that refused it. */
      readonly detail: string
    }
  /** No fork can have a true copy of one of its databases. */
  | { readonly kind: 'database_refused'; readonly refusal: DatabaseRefusal }
  /** The engine made no copy this time. */
  | VolumeCloneFault

type DatabaseRefusal = Exclude<PhysicalDbPlan, { readonly kind: 'planned' }>

type FreezeFailure = Exclude<FreezeOutcome, { readonly kind: 'frozen' }>
/** What a step of the freeze answers. */
type Step<T> = Result<T, FreezeFailure>

const refused = (reason: FreezeRefusalReason, detail: string) =>
  err({ kind: 'refused', reason, detail } as const)

/** `failure` beside the error of the clean-up after it. */
function freezeError(failure: FreezeFailure): Error {
  switch (failure.kind) {
    case 'refused':
      return new Error(failure.detail)
    case 'database_refused':
      return new Error(failure.refusal.detail)
    case 'unsettled':
      return volumeCloneError(failure)
    default:
      return assertNever(failure)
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
  /** The app, its siblings and its servers, as just closed. */
  readonly stack: ClosedStack
  readonly app: {
    readonly primaryUser: PrimaryUser
    /** Those of its live mounts its forks launch with a copy of. */
    readonly mounts: readonly CanonicalMount[]
  }
  /** Every database discovered in the stack. */
  readonly databases: readonly DbConnection[]
  /** The binds the host minted into the target's services: no clone holds them. */
  readonly hostOwnedMounts: readonly AttachMount[]
  /** Engine ids the operator attests as external sidecars. */
  readonly externalBridgePeerIds: ReadonlySet<string>
  /** The image whose `cp` and `node` run every helper (the fork's relay image, whatever a sibling ships). */
  readonly helperImage: string
  readonly host: ContainerHost
  readonly mountCache: LabForkMountCache
  readonly signal: AbortSignal
}

/** One live sibling as read just before the pause. */
interface LiveSibling {
  readonly id: LiveContainerId
  readonly name: string
  readonly run: ContainerRun
  readonly user: LiveUser
  readonly launch: ContainerLaunchSpec
  /** The engine lets nothing write its rootfs (`--read-only`). */
  readonly readonlyRootfs: boolean
  readonly labels: readonly string[]
  /** Those its clone gets a copy of. */
  readonly mounts: readonly CanonicalMount[]
  readonly netnsOwner: SiblingNetnsOwner
  readonly ports: readonly number[]
}

/** A container a freeze pauses, as it ran just before. */
interface RunningContainer {
  readonly id: string
  readonly name: string
  readonly run: ContainerRun
}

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

/** Why a sibling read as `run` has no cgroup here. One the engine still calls that same run never moved: its pid is hidden. */
async function unmappedRefusal(
  docker: DockerRunner,
  { id, run }: Pick<RunningContainer, 'id' | 'run'>,
  reason: LabCgroupUnmappedReason,
  signal: AbortSignal,
): Promise<FreezeRefusalReason> {
  switch (reason) {
    case 'non_linux':
    case 'guest_engine':
    case 'cgroup_v1_or_hybrid':
    case 'proc_unreadable':
      return 's0_quiesce_unsupported'
    case 'container_not_running':
    case 'pid_changed': {
      const now = await inspectContainer(docker, id, signal)
      const stands = now.running && !now.paused && isDeepStrictEqual(now.run, run)
      return stands ? 's0_quiesce_unsupported' : 's0_quiesce_broken'
    }
    default:
      return assertNever(reason)
  }
}

const hasReadonlyRootfs = (doc: Record<string, unknown>): boolean =>
  asRecord(doc.HostConfig).ReadonlyRootfs === true

/** The tcp ports an inspect document declares (`Config.ExposedPorts`: `6379/tcp`). */
const declaredTcpPorts = (doc: Record<string, unknown>): number[] =>
  Object.keys(asRecord(asRecord(doc.Config).ExposedPorts)).flatMap(key => {
    const [port, protocol = 'tcp'] = key.split('/')
    return protocol === 'tcp' ? [Number(port)] : []
  })

/** Container `id` as it runs now, or a refusal: one that is stopped or already paused is not ours to resume. */
async function readRunning(docker: DockerRunner, id: string, signal: AbortSignal) {
  const { doc, run, running, paused, name } = await inspectContainer(docker, id, signal)
  if (!running || paused)
    return refused('s0_quiesce_broken', `${name} is ${paused ? 'already paused' : 'not running'}`)
  return ok({ id, doc, run, name })
}

/** Read a live sibling, or refuse it: nothing here has touched it yet. */
async function readSibling(
  io: FreezeIo,
  { host, signal, stack }: FreezeInput,
  member: ClosedStackMember,
): Promise<Step<LiveSibling>> {
  const { id } = member
  const running = await readRunning(io.docker, id, signal)
  if (isErr(running)) return running
  const { doc, run, name } = running.value
  const cgroup = await host.resolveCgroup(io.docker, id, signal)
  if (cgroup.kind === 'unmapped')
    return refused(
      await unmappedRefusal(io.docker, { id, run }, cgroup.reason, signal),
      `${name}: ${cgroup.detail}`,
    )
  // An engine in another pid namespace reports pids that name unrelated processes here.
  if (!cgroup.cgroupPath.includes(id))
    return refused(
      's0_quiesce_unsupported',
      `${name}: pid ${run.pid} of this host runs in ${cgroup.cgroupPath}, not in the container`,
    )
  const { users, listening } = await host.processes(cgroup.cgroupPath, run.pid)
  const uids = new Set(users.map(user => user.uid))
  if (uids.size > 1)
    return refused('sibling_multi_uid', `${name} runs as uids ${[...uids].join(', ')}`)
  const read = containerLaunchSpec(doc)
  if (read.kind === 'unsupported_mounts') {
    const [{ type, target }] = read.mounts
    return refused('sibling_mount_unsupported', `${name} has a ${type} mount at ${target}`)
  }
  const declared = new Set(declaredTcpPorts(doc))
  return ok({
    ...{ id, name, run, launch: read.launch, mounts: member.mounts, user: users[0] },
    labels: Object.keys(member.labels),
    readonlyRootfs: hasReadonlyRootfs(doc),
    netnsOwner: siblingNetnsOf(member, stack),
    ports: listening.filter(port => declared.has(port)),
  })
}

/** Who the live app runs as: only root is told apart from the one user its forks run as. */
function liveUserOf(user: PrimaryUser): LiveUser {
  if (user.kind === 'root') return { uid: 0, gid: 0 }
  const [uid = Number.NaN, gid = Number.NaN] = user.user.split(':').map(Number)
  if (!Number.isSafeInteger(uid) || !Number.isSafeInteger(gid))
    throw new Error(`lab opaque freeze: the app runs as ${JSON.stringify(user.user)}, no uid:gid`)
  return { uid, gid }
}

interface RootfsImage {
  readonly image: string
  readonly imageId: string
}

/** The image holding a paused container's rootfs: its own when nothing in the rootfs changed or could, else a fresh commit. */
async function freezeRootfs(
  io: FreezeIo,
  input: FreezeInput,
  { id, launch, readonlyRootfs }: Pick<LiveSibling, 'id' | 'launch' | 'readonlyRootfs'>,
  held: HeldOpaqueS0,
): Promise<RootfsImage> {
  const own: RootfsImage = { image: launch.image, imageId: launch.image }
  if (readonlyRootfs) return own
  const targets = [...launch.mounts, ...launch.tmpfs].map(mount => mount.target)
  const diff = await admitted(io.docker, ['diff', id], input.signal)
  if (!isRootfsChanged(diff, targets)) return own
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

type PlannedStack = Extract<StackMountPlan, { readonly kind: 'planned' }>

/** The live app, as far as freezing its rootfs needs it. */
type LiveApp = Pick<LiveSibling, 'id' | 'launch' | 'labels' | 'readonlyRootfs'>

/** Everything read and decided before the pause. */
interface LiveStack {
  readonly siblings: readonly LiveSibling[]
  /** The stack whose sources are copied: the app holds only what its forks launch with. */
  readonly stack: ClosedStack
  readonly primary: ClosedStackMember
  readonly plan: PlannedStack
  readonly observers: readonly PhysicalDbObserver[]
  readonly app: LiveApp
  readonly paused: readonly RunningContainer[]
}

/** What Phase A leaves: the live stack runs again, and nothing writes these any more. */
interface FrozenCut {
  readonly sources: ReadonlyMap<SourceKey, FrozenSource>
  /** In the order of the siblings. */
  readonly rootfs: readonly RootfsImage[]
  readonly appRootfs: RootfsImage
  readonly pausedMs: number
}

const isToCopy = (source: { readonly kind: string }): source is PlannedCopy =>
  source.kind !== 'writer_free_ro'

/** Whether every container stood still, as the one run it was, until now. */
async function heldPaused(
  io: FreezeIo,
  paused: readonly RunningContainer[],
  signal: AbortSignal,
): Promise<Step<void>> {
  for (const { id, name, run } of paused) {
    const now = await inspectContainer(io.docker, id, signal)
    const same = now.run.pid === run.pid && now.run.startedAt === run.startedAt
    if (!now.paused || !same)
      return refused(
        's0_quiesce_broken',
        `${name} was ${same ? 'unpaused' : 'restarted'} by something else while it was copied`,
      )
  }
  return ok(undefined)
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
): Promise<Step<FrozenCut>> {
  const { runId, signal } = input
  const ids = live.paused.map(container => container.id)
  const claimed: string[] = []
  const pausedAt = performance.now()
  let cut: Step<Omit<FrozenCut, 'pausedMs'>>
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
    if (isErr(cut)) failed = { error: freezeError(cut.error) }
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
  const pausedMs = Math.round(performance.now() - pausedAt)
  return mapResult(cut, made => ({ ...made, pausedMs }))
}

/** One planned source, and its copy or why its clones could not own one. */
interface SettledCopy {
  readonly planned: PlannedCopy
  readonly copy: Exclude<StackSourceCopy, VolumeCloneFault>
}

/** Copy one planned source, whose every writer is paused. */
async function copySource(
  io: FreezeIo,
  input: FreezeInput,
  planned: PlannedCopy,
  held: HeldOpaqueS0,
): Promise<Result<SettledCopy, VolumeCloneFault>> {
  const copy = await copyStackSource(io, input, planned, held.volumes)
  return copy.kind === 'unsettled' ? err(copy) : ok({ planned, copy })
}

/** The first refusal among `copies`, whatever became of the others. */
async function refusedAmong(
  copies: readonly Promise<Result<SettledCopy, VolumeCloneFault>>[],
): Promise<Step<void>> {
  for (const step of await Promise.allSettled(copies)) {
    if (step.status === 'rejected' || isErr(step.value)) continue
    const { copy } = step.value.value
    if (copy.kind === 'refused') return refused(copy.reason, copy.detail)
  }
  return ok(undefined)
}

async function copyPaused(
  io: FreezeIo,
  input: FreezeInput,
  { siblings, stack, primary, plan, app, paused }: LiveStack,
  held: HeldOpaqueS0,
): Promise<Step<Omit<FrozenCut, 'pausedMs'>>> {
  const { runId, signal, mountCache, hostOwnedMounts, externalBridgePeerIds } = input
  const context = 'lab opaque sibling freeze'
  const planned = [...plan.sources.values()]
  const copies = planned.filter(isToCopy).map(source => copySource(io, input, source, held))
  const rootfs = siblings.map(sibling => freezeRootfs(io, input, sibling, held))
  const ofApp = freezeRootfs(io, input, app, held)
  const copying = async (): Promise<Step<Omit<FrozenCut, 'pausedMs'>>> => {
    const images = settleForkSteps(rootfs, context, signal).then(ok)
    const steps = [settleCloneSteps(copies, context, signal), images, ofApp.then(ok)] as const
    const made = await settleCloneSteps(steps, context, signal)
    if (isErr(made)) return made
    const sources = new Map<SourceKey, FrozenSource>()
    const [copied, rootfsImages, appRootfs] = made.value
    for (const { planned, copy } of copied) {
      if (copy.kind === 'refused') return refused(copy.reason, copy.detail)
      sources.set(planned.key, frozenCopyOf(planned, copy.s0Volume))
    }
    const closing = {
      ...{ runId, primary, mountCache, hostOwnedMounts, externalBridgePeerIds, signal },
      serverIds: new Set(stack.members.flatMap(m => (m.role === 'server' ? [m.id] : []))),
    }
    const stray = await strayWriterOf(io.exec, closing, stack)
    if (stray !== null) return refused('s0_quiesce_broken', stray)
    for (const source of planned) if (!isToCopy(source)) sources.set(source.key, source)
    return ok({ sources, rootfs: rootfsImages, appRootfs })
  }
  const [cut] = await Promise.allSettled([copying()])
  if (signal.aborted && cut.status === 'rejected') throw cut.reason
  // A copy that failed because a container was let go says so; a refused copy outranks the ones it doomed.
  const still = await heldPaused(io, paused, signal)
  if (isErr(still)) return still
  const owned = await refusedAmong(copies)
  if (isErr(owned)) return owned
  if (cut.status === 'rejected') throw cut.reason
  return cut.value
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

/** Who the clone of member `id` runs as, by the plan. */
function cloneUserOf({ cloneUsers }: PlannedStack, id: LiveContainerId): NonRootUidGid {
  const user = cloneUsers.get(id)
  if (user === undefined) throw new Error(`lab opaque freeze: nobody planned who ${id} runs as`)
  return user
}

/** Phase B: hash what Phase A copied, and describe the clones that start from it. */
async function sealCut(
  io: FreezeIo,
  input: FreezeInput,
  { siblings, primary, plan, observers, app: liveApp }: LiveStack,
  { sources, rootfs, appRootfs }: FrozenCut,
): Promise<Pick<OpaqueS0, 'siblings' | 'app' | 'observers' | 'sources' | 'digest'>> {
  const { signal } = input
  const copied = new Map<SourceKey, VolumeContents>()
  const digestOf = async (source: FrozenSource): Promise<readonly [SourceKey, string]> => {
    // Nothing can write it: its name says what it holds.
    if (source.kind === 'writer_free_ro') return [source.key, `live:${source.liveVolume}`]
    const { key, s0Volume: name, ownerUser: user } = source
    const read = await contentDigestOf(io, input, { name, user, layout: 'clone_subpath' })
    copied.set(key, read.contents)
    return [key, read.digest]
  }
  const hashed = [...sources.values()].map(digestOf)
  const digests = new Map(await settleForkSteps(hashed, 'lab stack source digest', signal))
  const manifestOf = (mounts: readonly CanonicalMount[]): unknown[] =>
    mounts
      .map(mount => {
        const subpath = mount.kind === 'volume' ? mount.subpath : null
        return [mount.target, mount.readOnly, digests.get(sourceKeyOfMount(mount)), subpath]
      })
      .sort()
  const manifest: unknown[] = []
  const frozen: OpaqueSiblingS0[] = []
  for (const [at, sibling] of siblings.entries()) {
    const { id, name, netnsOwner, ports, launch, mounts, labels } = sibling
    const held = rootfs[at]
    if (held === undefined) throw new Error(`lab opaque freeze: ${name} has no rootfs image`)
    const { image: ownImage, mounts: _mounts, ...rest } = launch
    manifest.push([name, held.imageId, manifestOf(mounts)])
    frozen.push({
      ...{ live: { id, name }, image: held.image, launch: rest, user: cloneUserOf(plan, id) },
      inheritedLabels: held.image === ownImage ? [] : labels,
      ...{ netnsOwner, mounts },
      readiness: readinessOf(await hasHealthcheck(io.docker, held.image, signal), ports),
      volatility: volatilityOf({
        tmpfs: launch.tmpfs.map(({ target }) => target),
        rootfsChanged: held.image !== ownImage,
        writable: mounts.flatMap(mount =>
          mount.readOnly ? [] : [copied.get(sourceKeyOfMount(mount)) ?? 'holds_entries'],
        ),
      }),
    })
  }
  const app: FrozenApp = {
    ...{ id: primary.id, user: cloneUserOf(plan, primary.id), mounts: primary.mounts },
    rootfs:
      appRootfs.image === liveApp.launch.image
        ? { kind: 'own_image' }
        : { kind: 'committed', image: appRootfs.image, inheritedLabels: liveApp.labels },
  }
  const isCopied = siblings.length > 0 || copied.size > 0 || app.rootfs.kind === 'committed'
  const ofApp = [manifestOf(app.mounts), appRootfs.imageId]
  const digest = isCopied ? sha256OfParts([manifest, ...ofApp]) : null
  return { siblings: frozen, app, observers, sources, digest }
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

/** The running app as it was launched; its mounts were read when the stack was closed. */
async function readApp(io: FreezeIo, { id, labels }: ClosedStackMember, signal: AbortSignal) {
  const read = await readRunning(io.docker, id, signal)
  if (isErr(read)) return read
  const running = read.value
  const spec = containerLaunchSpec(running.doc)
  const readonlyRootfs = hasReadonlyRootfs(running.doc)
  if (spec.kind === 'launch')
    return ok({
      running,
      live: { id, launch: spec.launch, labels: Object.keys(labels), readonlyRootfs },
    })
  const [{ type, target }] = spec.mounts
  return refused('sibling_mount_unsupported', `${running.name} has a ${type} mount at ${target}`)
}

/** Read everything the freeze needs of the live containers, and plan its copies, before one is paused. */
async function readStack(io: FreezeIo, input: FreezeInput): Promise<Step<LiveStack>> {
  const { app, databases, signal } = input
  const [live, ...others] = input.stack.members
  if (live === undefined) throw new Error('lab opaque freeze: a closed stack has no primary')
  const primary = { ...live, mounts: app.mounts }
  const stack: ClosedStack = { ...input.stack, members: [primary, ...others] }
  const siblings: LiveSibling[] = []
  for (const member of others) {
    if (member.role !== 'sibling') continue
    const sibling = await readSibling(io, input, member)
    if (isErr(sibling)) return sibling
    siblings.push(sibling.value)
  }
  const ofApp = await readApp(io, live, signal)
  if (isErr(ofApp)) return ofApp
  const read = ofApp.value
  const holders = new Map<LiveContainerId, DbHolderLaunch>(
    siblings.map(({ id, launch, user }) => [
      id,
      {
        launch,
        user: user.uid === 0 ? { kind: 'root' } : { kind: 'non_root', user: String(user.uid) },
      },
    ]),
  )
  holders.set(live.id, { launch: read.live.launch, user: app.primaryUser })
  const dbs = planPhysicalObservers({ stack: input.stack, databases, holders })
  if (dbs.kind !== 'planned') return err({ kind: 'database_refused', refusal: dbs })
  const users = new Map(siblings.map(({ id, user }) => [id, user]))
  users.set(primary.id, liveUserOf(app.primaryUser))
  const plan = await planStackMounts(io.exec, { stack, users, signal })
  if (plan.kind === 'refused') return refused(plan.reason, plan.detail)
  const { observers } = dbs
  const paused = [...siblings, read.running]
  return ok({ siblings, stack, primary, plan, observers, app: read.live, paused })
}

/**
 * Freeze the siblings of a closed stack, and everything the app and they mount, as one crash-consistent instant. A
 * refusal leaves nothing behind and every container running; so does a rejection, unless it says a container may still
 * be paused (its claim then stays for recovery).
 */
export async function freezeStackS0(io: FreezeIo, input: FreezeInput): Promise<FreezeOutcome> {
  const { runId, signal, stack } = input
  const ids = stack.members.flatMap(({ id, role }) => (role === 'server' ? [] : [id]))
  if (!ids.every(isFullContainerId))
    throw new Error('lab opaque freeze: containers are named by their full 64-hex ids')
  const held: HeldOpaqueS0 = { volumes: [], images: [] }
  const dropAfter = (error: unknown): Promise<void> =>
    dropOpaqueS0(io, runId, held).catch((left: unknown) => {
      const text = `${String(error)}; then its cleanup: ${String(left)}`
      throw new AggregateError([error, left], text)
    })
  const freeze = async (): Promise<Step<OpaqueS0>> => {
    const taken = await withFreezeLocks(io.supervisor.stateDir, ids, signal, async () => {
      const live = await readStack(io, input)
      if (isErr(live)) return live
      const cut = await quiesced(io, input, live.value, held)
      return mapResult(cut, cut => ({ live: live.value, cut }))
    })
    if (isErr(taken)) return taken
    const { live, cut } = taken.value
    return ok({ ...(await sealCut(io, input, live, cut)), pausedMs: cut.pausedMs, held })
  }
  const frozen = await freeze().catch(async (error: unknown) => {
    await dropAfter(error)
    throw error
  })
  if (!isErr(frozen)) return { kind: 'frozen', s0: frozen.value }
  await dropAfter(freezeError(frozen.error))
  return frozen.error
}
