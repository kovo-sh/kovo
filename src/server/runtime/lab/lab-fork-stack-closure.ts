/**
 * The closed stack of a fork's primary (`layer: runtime`): every running container a fork has to clone beside it, found by
 * walking the engine's own graph from the primary, and the types a frozen stack is made of.
 *
 *   - Two running containers are joined by an edge when they are on one network, when one runs in the network namespace of
 *     the other, or when they mount the same data and one of them writes it. {@link closeStack} follows every edge alike,
 *     over any number of hops. No compose label is read: a stack of plain `docker run` containers closes the same way.
 *   - The walk stops at a container that is not the target's ({@link StackBoundary}): one an operator's sensors
 *     descriptor attests, one of another Kovo run, and this run's own relays and helpers. (A service of a booted lab
 *     carries Kovo's labels too, with its service name: it is the target's.) Each one reached is reported, so the caller
 *     decides what a fork's bridge carries. Labels can be forged, so a boundary never writes what the stack mounts.
 *   - A stopped container is never a member. One that could write a source of the stack is reported with its start and
 *     finish times: a freeze has to find both unchanged before it resumes the stack.
 *   - Whatever no pause or copy can stand for refuses the stack for now (`unsettled`, never a standing fact): a boundary or
 *     a live SQL server that writes a shared source, a writable host path two containers share, a member that is paused,
 *     restarting, or in the network namespace of the host or of no known container, and any engine answer that is
 *     incomplete.
 *
 *   - A running container the walk does not reach, in the network namespace of the host or of nobody the engine names, is
 *     reported as {@link UnplacedContainer}: no network lists it, yet a service of the target may be dialed there.
 *
 * Sources compare by {@link sourceKeyOfMount}, and host paths by overlap. A host path that reaches into a volume's own
 * directory on the host is `hasSharedPgMount`'s to find (`lab-fork-pg-mounts.ts`).
 */
import { err, flatMapResult, isErr, mapResult, ok } from '../../core/fx/result.ts'
import type { Result } from '../../core/fx/result.ts'
import type { DbConnection, DbPlantExecutor } from './db-plant.ts'
import type { AttachMount } from './lab-attach-fork-launch.ts'
import { labelsOfDoc } from './lab-container-lifecycle.ts'
import { shortId } from './lab-db-anchor.ts'
import {
  listContainers,
  listThenInspect,
  readEngineStrings,
  settledListing,
} from './lab-engine-list.ts'
import type { ClonedServerLive } from './lab-fork-cloned-server-contracts.ts'
import { readForkMounts, sourceKeyOfMount } from './lab-fork-host-paths.ts'
import type { CanonicalMount, ForkMountsRead, SourceKey } from './lab-fork-host-paths.ts'
import type { LabForkMountCache } from './lab-fork-mount-cache.ts'
import { overlaps } from './lab-fork-pg-mounts.ts'
import { joinsNetns, netnsOwnerOf } from './lab-netns-owner.ts'
import { LAB_LABELS } from './lab-proxy-spec.ts'
import { unsettled } from './lab-s0-forkability.ts'
import type { UnsettledFinding } from './lab-s0-forkability.ts'
import { isPlainHostAlias } from './sandbox-rule-add-host.ts'
import { assertSandboxRuleArgv } from './sandbox-rule.ts'
import { fullContainerId } from './target-log-arm-ledger.ts'

export type { CanonicalMount, SourceKey } from './lab-fork-host-paths.ts'

/** Set by {@link closeStack} alone. */
const CLOSED_STACK: unique symbol = Symbol('closed_stack')
/** Set by {@link frozenCopyOf} alone. */
const PAUSED_CUT: unique symbol = Symbol('paused_cut')

/** A live container's full 64-hex engine id. */
export type LiveContainerId = string & { readonly __brand: 'LiveContainerId' }
/** A live network's engine id. */
export type LiveNetworkId = string & { readonly __brand: 'LiveNetworkId' }
/** One of a fork's own bridges (`kovo-lab-forknet-*`). */
export type ForkBridgeName = string & { readonly __brand: 'ForkBridgeName' }
export type S0VolumeName = string & { readonly __brand: 'S0VolumeName' }
export type ForkVolumeName = string & { readonly __brand: 'ForkVolumeName' }
/** Numeric `uid:gid`, neither of them 0. */
export type NonRootUidGid = string & { readonly __brand: 'NonRootUidGid' }

/** The name a container's processes know themselves by: a service that keys its on-disk state by it finds none under another. */
export interface HostIdentity {
  readonly hostname: string
  /** Empty when the live container has none. */
  readonly domainname: string
}

/** A container's place on one network, and every DNS name it answers there. */
export interface StackEndpoint {
  readonly network: LiveNetworkId
  readonly aliases: readonly string[]
}

/** The network namespace a member runs in: its own (no endpoint: `--network none`, rootless `pasta`), or another member's. */
export type ClosedNetns =
  | {
      readonly kind: 'segments'
      readonly endpoints: readonly StackEndpoint[]
      readonly hostIdentity: HostIdentity
    }
  | { readonly kind: 'joined'; readonly owner: LiveContainerId }

/** One data source of a frozen stack, held once however many members mount it. */
export type FrozenSource =
  | {
      readonly kind: 'copied_volume'
      readonly key: SourceKey
      readonly liveVolume: string
      readonly s0Volume: S0VolumeName
      readonly ownerUser: NonRootUidGid
      /** `true` only when every live container mounting this volume ran as uid 0. */
      readonly allHoldersRoot: boolean
      readonly [PAUSED_CUT]: true
    }
  | {
      readonly kind: 'copied_bind'
      readonly key: SourceKey
      readonly canonicalSource: string
      readonly s0Volume: S0VolumeName
      readonly ownerUser: NonRootUidGid
      readonly [PAUSED_CUT]: true
    }
  | { readonly kind: 'writer_free_ro'; readonly key: SourceKey; readonly liveVolume: string }

type CopiedVolume = Extract<FrozenSource, { readonly kind: 'copied_volume' }>
type CopiedBind = Extract<FrozenSource, { readonly kind: 'copied_bind' }>

/** `source` as its copy `s0Volume` holds it, made while every container that writes the source was paused. */
export function frozenCopyOf(
  source:
    | Pick<CopiedVolume, 'kind' | 'key' | 'liveVolume' | 'ownerUser' | 'allHoldersRoot'>
    | Pick<CopiedBind, 'kind' | 'key' | 'canonicalSource' | 'ownerUser'>,
  s0Volume: S0VolumeName,
): CopiedVolume | CopiedBind {
  const { key, ownerUser } = source
  if (source.kind === 'copied_bind') {
    const { kind, canonicalSource } = source
    return { kind, key, canonicalSource, s0Volume, ownerUser, [PAUSED_CUT]: true }
  }
  const { kind, liveVolume, allHoldersRoot } = source
  return { kind, key, liveVolume, s0Volume, ownerUser, allHoldersRoot, [PAUSED_CUT]: true }
}

/** One database a fork observes, once however many members open it. */
export type PhysicalDbObserver =
  | {
      readonly kind: 'server'
      readonly live: ClonedServerLive
      readonly serverId: LiveContainerId
    }
  | {
      readonly kind: 'sqlite'
      readonly live: Extract<DbConnection, { engine: 'sqlite' }>
      readonly ownerId: LiveContainerId
      readonly physicalKey: string
    }

/** One running container of the closed stack. */
export interface ClosedStackMember {
  readonly id: LiveContainerId
  readonly name: string
  /** A `server` is cloned from a dump of its databases; every other member is paused and copied. */
  readonly role: 'primary' | 'server' | 'sibling'
  readonly netns: ClosedNetns
  readonly mounts: readonly CanonicalMount[]
  /** `Config.Labels` as inspected: the walk itself reads only Kovo's own. */
  readonly labels: Readonly<Record<string, unknown>>
}

/** A running container outside the stack whose network namespace is the host's, or one no listed container owns. */
export interface UnplacedContainer extends Pick<ClosedStackMember, 'id' | 'name' | 'labels'> {
  readonly netns: 'host' | 'unknown'
}

/** A running container the walk reached and did not pass: none of the target's, so no fork clones it. */
export interface StackBoundary {
  readonly kind: 'external_bridge_peer' | 'other_kovo_run' | 'run_infrastructure'
  readonly id: LiveContainerId
  readonly name: string
  /** The `dev.kovo.role` it is labelled with, if any. */
  readonly role: string | null
  readonly endpoints: readonly StackEndpoint[]
}

/** A stopped container that would write `sources` once started. */
export interface StoppedWriter {
  readonly id: LiveContainerId
  readonly name: string
  readonly startedAt: string
  readonly finishedAt: string
  readonly sources: readonly SourceKey[]
}

export interface ClosedStack {
  readonly [CLOSED_STACK]: true
  /** The primary first. */
  readonly members: readonly ClosedStackMember[]
  /** Every network a member is on. */
  readonly networks: readonly LiveNetworkId[]
  /** Who mounts each source of the stack, and whether any of them writes it. */
  readonly sources: ReadonlyMap<SourceKey, StackSourceUse>
  readonly boundary: readonly StackBoundary[]
  readonly unplaced: readonly UnplacedContainer[]
  readonly stoppedWriters: readonly StoppedWriter[]
}

export interface StackSourceUse {
  readonly holders: readonly LiveContainerId[]
  readonly written: boolean
}

export type StackClosure =
  | { readonly kind: 'closed'; readonly stack: ClosedStack }
  | UnsettledFinding

export interface CloseStackInput {
  readonly runId: string
  readonly primary: { readonly name: string; readonly id: string }
  /** Full engine ids of the live SQL servers a fork clones from a dump. */
  readonly serverIds: ReadonlySet<string>
  /** Full engine ids the operator's sensors descriptor attests as external sidecars. */
  readonly externalBridgePeerIds: ReadonlySet<string>
  /** The binds the host minted into the target's services (`liveSentinelMounts`): no fork copies them. */
  readonly hostOwnedMounts: readonly AttachMount[]
  readonly mountCache: Pick<LabForkMountCache, 'locality'>
  readonly signal: AbortSignal
}

/** A value of the walk, or why no closed stack comes out of it for now. */
type Walked<T> = Result<T, UnsettledFinding>
const peersRefusal = (detail: string) => err(unsettled('fork_peers_unattested', detail))
const mountsRefusal = (detail: string) => err(unsettled('fork_mounts_unattested', detail))

/** Every value, or the first refusal. */
function allOf<T>(walked: readonly Walked<T>[]): Walked<readonly T[]> {
  const values: T[] = []
  for (const one of walked) {
    if (isErr(one)) return one
    values.push(one.value)
  }
  return ok(values)
}

type Doc = Readonly<Record<string, unknown>>
type RunState = 'running' | 'paused' | 'restarting' | 'stopped'

/** One container of the engine, as far as the walk reads it. */
interface Container {
  readonly id: LiveContainerId
  readonly name: string
  readonly state: RunState
  readonly networkMode: string
  readonly mounts: readonly CanonicalMount[]
  readonly unsupported: Extract<ForkMountsRead, { readonly kind: 'attested' }>['unsupported']
  /** Its endpoints by network name (none when it runs in no network of its own). */
  readonly networks: readonly (readonly [string, Doc])[]
  readonly doc: Doc
}

const asRecord = (value: unknown): Record<string, unknown> =>
  value !== null && typeof value === 'object' && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : {}
const asString = (value: unknown): string => (typeof value === 'string' ? value : '')

const NETNS_PATH = 'ns:'

/** A paused container is `Running` on Docker and not on Podman, and a restarting one may be either. */
function runStateOf(doc: Doc, name: string): Walked<RunState> {
  const { Running, Paused, Restarting } = asRecord(doc.State)
  if (typeof Running !== 'boolean') return peersRefusal(`${name} answers no State.Running`)
  if (Restarting === true) return ok('restarting')
  if (Paused === true) return ok('paused')
  return ok(Running ? 'running' : 'stopped')
}

function containerOf(raw: unknown, mountsOf: (doc: Doc) => ForkMountsRead): Walked<Container> {
  const doc = asRecord(raw)
  const id = asString(doc.Id)
  if (!fullContainerId.safeParse(id).success)
    return peersRefusal(`inspect answered container id ${JSON.stringify(doc.Id)}`)
  const spelled = asString(doc.Name)
  const name = spelled.startsWith('/') ? spelled.slice(1) : spelled
  if (name === '') return peersRefusal(`${shortId(id)} has no name`)
  const networkMode = asRecord(doc.HostConfig).NetworkMode
  if (typeof networkMode !== 'string') return peersRefusal(`${name} answers no NetworkMode`)
  const read = mountsOf(doc)
  if (read.kind === 'unattested') return mountsRefusal(`${name}: ${read.detail}`)
  const apart =
    networkMode === 'none' ||
    networkMode === 'host' ||
    networkMode.startsWith(NETNS_PATH) ||
    joinsNetns(networkMode)
  // Go renders an empty map as `null`; any other shape would hide the container's neighbours.
  const answered = asRecord(doc.NetworkSettings).Networks ?? {}
  if (typeof answered !== 'object' || Array.isArray(answered))
    return peersRefusal(`${name} answers no map of networks`)
  const networks = apart ? {} : asRecord(answered)
  const state = runStateOf(doc, name)
  if (isErr(state)) return state
  return ok({
    ...{ id: id as LiveContainerId, name, state: state.value, networkMode, doc },
    ...{ mounts: read.mounts, unsupported: read.unsupported },
    networks: Object.entries(networks).map(([network, ep]) => [network, asRecord(ep)] as const),
  })
}

/** Every container on the engine, running or stopped, from one inspect; an answer that settles nothing is a refusal. */
async function readEngine(
  exec: DbPlantExecutor,
  input: CloseStackInput,
): Promise<Walked<readonly Container[]>> {
  const { signal, primary, mountCache, hostOwnedMounts } = input
  let docs: readonly Doc[]
  let locality: Awaited<ReturnType<typeof mountCache.locality>>
  try {
    locality = await mountCache.locality(exec, signal)
    if (locality.kind === 'unsettled') return err(locality)
    const listing = await listThenInspect({
      list: () => listContainers(exec, 'any', signal),
      select: listed => listed.map(({ id }) => id),
      inspect: async ids => {
        const argv = ['inspect', '--type', 'container', ...ids]
        assertSandboxRuleArgv(argv, 'lab')
        const docs = JSON.parse((await exec.run(argv, signal)).trim()) as unknown
        if (!Array.isArray(docs)) throw new Error('inspect answered no list of containers')
        const byId = Map.groupBy(docs.map(asRecord), doc => doc.Id)
        // A document counts only for the id it names, never for its position.
        const answered = ids.flatMap(id => byId.get(id) ?? [])
        if (docs.length !== ids.length || new Set(answered).size !== ids.length)
          throw new Error(`inspect answered ${ids.length} containers otherwise`)
        return answered
      },
      afterRefusal: 'fresh_listing',
      isProtected: id => id === primary.id,
      signal,
    })
    docs = settledListing(listing).read
  } catch (error) {
    signal.throwIfAborted()
    return peersRefusal(error instanceof Error ? error.message : String(error))
  }
  const held = locality
  return allOf(docs.map(doc => containerOf(doc, d => readForkMounts(d, held, hostOwnedMounts))))
}

/** Whether both are on one network: by its id, or by its name while an endpoint has none (a container that restarts). */
const shareNetwork = (a: Container, b: Container): boolean =>
  a.networks.some(([name, ep]) =>
    b.networks.some(([otherName, other]) => {
      const [id, otherId] = [asString(ep.NetworkID), asString(other.NetworkID)]
      return id === '' || otherId === '' ? name === otherName : id === otherId
    }),
  )

/** Whether `a` was started in the network namespace of `b`, named by container or by path. */
function joins(a: Container, b: Container): boolean {
  const mode = a.networkMode
  if (mode.startsWith(NETNS_PATH)) {
    const path = mode.slice(NETNS_PATH.length)
    const pid = asRecord(b.doc.State).Pid
    const sandbox = asString(asRecord(b.doc.NetworkSettings).SandboxKey)
    return path !== '' && (path === sandbox || path === `/proc/${String(pid)}/ns/net`)
  }
  if (!joinsNetns(mode)) return false
  const ref = mode.slice(mode.indexOf(':') + 1)
  return ref === b.name || (ref.startsWith(shortId(b.id)) && b.id.startsWith(ref))
}

/** Whether two mounts show the same data, by whole volume or by overlapping host path. */
const sameData = (a: CanonicalMount, b: CanonicalMount): boolean =>
  a.kind === 'volume'
    ? b.kind === 'volume' && a.name === b.name
    : b.kind === 'bind' && overlaps(a.canonicalSource, b.canonicalSource)

/** Every pair of mounts through which one of two containers could see the other write. */
const writtenPairs = (a: Container, b: Container) =>
  a.mounts.flatMap(mine =>
    b.mounts
      .filter(theirs => sameData(mine, theirs) && !(mine.readOnly && theirs.readOnly))
      .map(theirs => ({ mine, theirs })),
  )

const areJoined = (a: Container, b: Container): boolean =>
  shareNetwork(a, b) || joins(a, b) || joins(b, a) || writtenPairs(a, b).length > 0

/** Which boundary `container` is, or null when it is the target's. */
function boundaryKindOf(
  { id, doc }: Container,
  { runId, primary, serverIds, externalBridgePeerIds }: CloseStackInput,
): StackBoundary['kind'] | null {
  if (id === primary.id || serverIds.has(id)) return null
  if (externalBridgePeerIds.has(id)) return 'external_bridge_peer'
  const labels = labelsOfDoc(doc)
  if (labels[LAB_LABELS.lab] !== '1') return null
  if (labels[LAB_LABELS.run] !== runId) return 'other_kovo_run'
  // A clone of a committed image has the live service's label emptied, not gone.
  const service = asString(labels[LAB_LABELS.service]) !== ''
  return service && labels[LAB_LABELS.role] !== 'db-tap' ? null : 'run_infrastructure'
}

/** The walk itself: the members reached from `primary` in the order they were, and the boundaries it stopped at. */
function walk(primary: Container, live: readonly Container[], input: CloseStackInput) {
  const members = [primary]
  const boundary: { readonly kind: StackBoundary['kind']; readonly at: Container }[] = []
  let unreached = live.filter(({ id }) => id !== primary.id)
  // The list grows while it is walked: each member is expanded once.
  for (const member of members) {
    const reached = new Set(unreached.filter(other => areJoined(member, other)))
    unreached = unreached.filter(other => !reached.has(other))
    for (const at of reached) {
      const kind = boundaryKindOf(at, input)
      if (kind === null) members.push(at)
      else boundary.push({ kind, at })
    }
  }
  return { members, boundary }
}

function endpointsOf({ id, name, networks }: Container): Walked<readonly StackEndpoint[]> {
  return allOf(
    networks.map(([network, ep]): Walked<StackEndpoint> => {
      const networkId = asString(ep.NetworkID)
      if (networkId === '') return peersRefusal(`${name} has no network id on ${network}`)
      const own = readEngineStrings(ep.Aliases, 'Aliases')
      if (own.kind === 'malformed') return peersRefusal(own.detail)
      const dns = readEngineStrings(ep.DNSNames, 'DNSNames')
      if (dns.kind === 'malformed') return peersRefusal(dns.detail)
      const aliases = [...new Set([...own.items, ...dns.items, name, shortId(id)])].sort()
      const unplain = aliases.filter(alias => !isPlainHostAlias(alias))
      if (unplain.length > 0)
        return peersRefusal(`${name} answers names ${unplain.join(', ')} no fork can alias`)
      return ok({ network: networkId as LiveNetworkId, aliases })
    }),
  )
}

/** The namespace `member` runs in, through every container that only joined another's. */
function netnsOf(
  member: Container,
  live: readonly Container[],
  members: ReadonlySet<Container>,
): Walked<ClosedNetns> {
  const { name, doc, networkMode } = member
  if (networkMode === 'host' || networkMode.startsWith(NETNS_PATH))
    return peersRefusal(`${name} runs in network namespace ${networkMode}, which no clone may join`)
  if (!joinsNetns(networkMode)) {
    const { Hostname, Domainname } = asRecord(doc.Config)
    const hostname = asString(Hostname)
    if (hostname === '') return peersRefusal(`${name} answers no hostname`)
    const hostIdentity = { hostname, domainname: asString(Domainname) }
    const at = endpointsOf(member)
    return mapResult(at, (endpoints): ClosedNetns => ({
      kind: 'segments',
      endpoints,
      hostIdentity,
    }))
  }
  const seen = new Set<Container>()
  let at = member
  while (joinsNetns(at.networkMode)) {
    seen.add(at)
    const [owner, ...others] = live.filter(other => joins(at, other))
    if (owner === undefined || others.length > 0 || seen.has(owner) || !members.has(owner))
      return peersRefusal(`${name} runs in a network namespace no member of the stack owns`)
    at = owner
  }
  return ok({ kind: 'joined', owner: at.id })
}

/** Refuse a member no pause and copy can stand for. */
function demandFreezable({ name, state, unsupported }: Container): Walked<void> {
  if (state === 'restarting') return peersRefusal(`${name} is restarting`)
  if (state === 'paused')
    return err(unsettled('s0_freeze_refused', `s0_quiesce_broken: ${name} is already paused`))
  const [mount] = unsupported
  return mount === undefined
    ? ok(undefined)
    : mountsRefusal(`${name} has a ${mount.type} mount at ${mount.target} no fork can copy`)
}

/** Refuse data two members share that one pause and one copy would not hold still. */
function demandQuiescedShares(
  members: readonly Container[],
  serverIds: ReadonlySet<string>,
): Walked<void> {
  for (const [at, a] of members.entries())
    for (const b of members.slice(at + 1))
      for (const { mine, theirs } of writtenPairs(a, b)) {
        const key = sourceKeyOfMount(mine)
        if (mine.kind === 'bind')
          return mountsRefusal(`${a.name} and ${b.name} share writable host path ${key}`)
        const server =
          serverIds.has(a.id) && !mine.readOnly
            ? a
            : serverIds.has(b.id) && !theirs.readOnly
              ? b
              : null
        if (server !== null)
          return mountsRefusal(`live SQL server ${server.name} writes ${key}, which others mount`)
      }
  return ok(undefined)
}

/** The sources of `members` that `container` mounts writable, by the keys the members know them by. */
const sourcesWrittenBy = (
  container: Container,
  members: readonly Pick<ClosedStackMember, 'mounts'>[],
): SourceKey[] => {
  const writes = container.mounts.filter(mount => !mount.readOnly)
  const held = members.flatMap(member => member.mounts)
  const written = held.filter(mount => writes.some(own => sameData(own, mount)))
  return [...new Set(written.map(sourceKeyOfMount))]
}

/** Every container of `live` that is not `placed` and is in no network namespace a listed container owns. */
function unplacedAmong(
  live: readonly Container[],
  placed: ReadonlySet<Container>,
): UnplacedContainer[] {
  return live.flatMap(container => {
    const { id, name, doc } = container
    const owned = (at: Container): boolean => live.some(other => other !== at && joins(at, other))
    const { kind } = netnsOwnerOf(container, live)
    if (placed.has(container) || kind === 'own' || kind === 'joined') return []
    // Podman names a namespace by its path; the container it belongs to may still be known.
    if (kind === 'ns_path' && owned(container)) return []
    return [{ id, name, labels: labelsOfDoc(doc), netns: kind === 'host' ? 'host' : 'unknown' }]
  })
}

function stoppedWritersOf(
  stopped: readonly Container[],
  members: readonly Container[],
): Walked<readonly StoppedWriter[]> {
  const writers = stopped.flatMap((container): readonly Walked<StoppedWriter>[] => {
    const sources = sourcesWrittenBy(container, members)
    if (sources.length === 0) return []
    const { id, name, doc } = container
    const { StartedAt: startedAt, FinishedAt: finishedAt } = asRecord(doc.State)
    if (typeof startedAt !== 'string' || typeof finishedAt !== 'string')
      return [mountsRefusal(`stopped writer ${name} answers no start and finish time`)]
    return [ok({ id, name, startedAt, finishedAt, sources })]
  })
  return allOf(writers)
}

function sourcesOf(members: readonly Container[]): ReadonlyMap<SourceKey, StackSourceUse> {
  const sources = new Map<SourceKey, StackSourceUse>()
  for (const { id, mounts } of members)
    for (const mount of mounts) {
      const key = sourceKeyOfMount(mount)
      const { holders, written } = sources.get(key) ?? { holders: [], written: false }
      sources.set(key, {
        holders: holders.includes(id) ? holders : [...holders, id],
        written: written || !mount.readOnly,
      })
    }
  return sources
}

function closedStackOf(engine: readonly Container[], input: CloseStackInput): Walked<ClosedStack> {
  const { serverIds } = input
  const live = engine.filter(({ state }) => state !== 'stopped')
  const primary = live.find(({ id }) => id === input.primary.id)
  if (primary === undefined || primary.name !== input.primary.name)
    return err(
      unsettled('fork_primary_drifted', `primary ${input.primary.name} stopped or was replaced`),
    )
  const { members, boundary } = walk(primary, live, input)
  const freezable = allOf(members.map(demandFreezable))
  if (isErr(freezable)) return freezable
  const quiesced = demandQuiescedShares(members, serverIds)
  if (isErr(quiesced)) return quiesced
  for (const { at } of boundary) {
    const [written] = sourcesWrittenBy(at, members)
    if (written !== undefined)
      return mountsRefusal(`${at.name}, which no fork may pause, writes ${written}`)
  }
  const inStack = new Set(members)
  const placed = members.map((member): Walked<ClosedStackMember> => {
    const { id, name, mounts } = member
    const role = member === primary ? 'primary' : serverIds.has(id) ? 'server' : 'sibling'
    const labels = labelsOfDoc(member.doc)
    const netns = netnsOf(member, live, inStack)
    return mapResult(netns, netns => ({ id, name, role, mounts, labels, netns }))
  })
  const closed = allOf(placed)
  if (isErr(closed)) return closed
  const networks = closed.value.flatMap(({ netns }) =>
    netns.kind === 'segments' ? netns.endpoints.map(({ network }) => network) : [],
  )
  const around = allOf(
    boundary.map(({ kind, at }) =>
      mapResult(endpointsOf(at), (endpoints): StackBoundary => {
        const role = asString(labelsOfDoc(at.doc)[LAB_LABELS.role]) || null
        return { kind, id: at.id, name: at.name, role, endpoints }
      }),
    ),
  )
  if (isErr(around)) return around
  const stopped = engine.filter(({ state }) => state === 'stopped')
  return mapResult(stoppedWritersOf(stopped, members), stoppedWriters => ({
    ...{ [CLOSED_STACK]: true, members: closed.value, networks: [...new Set(networks)] },
    ...{ sources: sourcesOf(members), boundary: around.value, stoppedWriters },
    unplaced: unplacedAmong(live, new Set([...members, ...boundary.map(({ at }) => at)])),
  }))
}

/** The closed stack around the live primary as the engine describes it now, or why there is none (an abort rejects). */
export async function closeStack(
  exec: DbPlantExecutor,
  input: CloseStackInput,
): Promise<StackClosure> {
  const closed = flatMapResult(await readEngine(exec, input), read => closedStackOf(read, input))
  if (!isErr(closed)) return { kind: 'closed', stack: closed.value }
  input.signal.throwIfAborted()
  return closed.error
}

/**
 * Who, outside the paused `stack`, may have written one of its sources since it was closed, or `null`: a container that
 * was not there or not reported then, or a stopped writer that ran meanwhile (or left, so nobody can say). Every container
 * is read again; an engine answer that settles nothing says so.
 */
export async function strayWriterOf(
  exec: DbPlantExecutor,
  input: CloseStackInput,
  { members, stoppedWriters }: ClosedStack,
): Promise<string | null> {
  const paused = new Set<string>(members.map(({ id }) => id))
  const unseen = new Map<string, StoppedWriter>(stoppedWriters.map(w => [w.id, w]))
  const read = await readEngine(exec, input)
  if (isErr(read)) {
    input.signal.throwIfAborted()
    return read.error.detail
  }
  for (const container of read.value) {
    const { id, name, state, doc } = container
    const [source] = paused.has(id) ? [] : sourcesWrittenBy(container, members)
    if (source === undefined) continue
    const before = unseen.get(id)
    if (before === undefined) return `${name} may have written ${source} while it was copied`
    const { StartedAt, FinishedAt } = asRecord(doc.State)
    const same = StartedAt === before.startedAt && FinishedAt === before.finishedAt
    if (state !== 'stopped' || !same) return `${name} ran again while ${source} was copied`
    unseen.delete(id)
  }
  const [gone] = unseen.values()
  return gone === undefined ? null : `${gone.name}, which writes a copied source, left meanwhile`
}
