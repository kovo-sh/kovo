/**
 * Per-fork cloned-server isolation glue (`layer: runtime`, read by `lab-fork-coordinator.ts`): a
 * server-backed fork (PostgreSQL, MySQL, MariaDB) keeps the primary's env verbatim and runs on its own `--internal`
 * bridge, where a clone of every live server's `S_0` answers that server's names (`lab-fork-pg-server.ts`,
 * `lab-fork-mysql-server.ts`). The env is never read to route: whatever
 * host, IP form or config file it names, the live servers are not on the fork's network.
 *
 *   - {@link freezeClonedForkServers}: once per run, before any DB fork is minted, each live server of the universe is
 *     inspected on the live network (its host-known fronts folded in) and frozen into its `S_0` volume through its
 *     engine's registered `ClonedServerAdapter` (`lab-fork-cloned-server.ts`); {@link dropClonedForkServers}
 *     removes them when the run is disposed.
 *   - {@link admitIsolatedFork}: the ONE admission of every fork, whatever its engine (a SQLite / pool universe passes
 *     no servers). It closes the stack around the primary (`lab-fork-stack-closure.ts`): every running container its forks
 *     have to clone beside it, over any number of networks and shared volumes. What the stack's own single copy of each
 *     source covers refuses nothing, and a stopped container writes nothing. Refused is what no copy covers: a primary
 *     mounting a socket dir (live server or packaged, by target or host source), a writable mount source (as the host
 *     stores it: canonical paths, inspected volumes; `lab-fork-pg-mounts.ts`) shared with a live server, under two
 *     spellings of one source, or, for a host path, with any container (`live_mount_shared`), and one this engine never
 *     names a host path for (`engine_unforkable`). Those are facts of the standing topology. A fault of the moment refuses
 *     too, and says nothing about the target: an engine, mount or peer it could not attest, a container in the way no fork
 *     may pause or carry (`bridgePeersOf`), or no running service of the primary's compose project behind the refusal
 *     (`fork_engine_locality_unattested`, `fork_mounts_unattested`, `fork_peers_unattested`), or a primary that stopped or
 *     was replaced (`fork_primary_drifted`). Otherwise the fork is admitted with
 *     the live peers its bridges carry. {@link surveyForkIsolation} is that decision with what proves it (the `S_0`
 *     attestation reads it, `lab-s0-forkability.ts`); {@link readmitIsolatedFork} asks the same again right before a
 *     fork runs and before a standby is handed over, and only ever answers a fault. Callers that ask the same at once
 *     share one survey, always one that started after each of them asked ({@link nextForkSurvey}).
 *   - {@link pgForkConnections}: the fork's DB connections, each live member's own database on its server's clone.
 */
import { channel } from 'node:diagnostics_channel'
import { isDeepStrictEqual } from 'node:util'
import { z } from 'zod'
import { assertNever } from '../../../shared/run-status.ts'
import type { StandingUnforkableReason } from '../../core/ports/target-forkability.ts'
import { LAB_PROXY_IMAGE_ENV, LAB_RELAY_ROLES } from './lab-proxy-spec.ts'
import type { AttachMount } from './lab-attach-fork-launch.ts'
import {
  clonedServerAdapterFor,
  dropServerS0,
  freezeServerS0,
  inspectClonedServerSpec,
} from './lab-fork-cloned-server.ts'
import type {
  ClonedServerAdapter,
  ClonedServerLive,
  ClonedServerS0,
  ForkIo,
  ForkIsolation,
  LabForkRelayImage,
} from './lab-fork-cloned-server.ts'
import { withFreezeLocks } from './lab-fork-freeze-lock.ts'
import type { LabForkMountCache } from './lab-fork-mount-cache.ts'
import { sourceKeyOfMount } from './lab-fork-host-paths.ts'
import { lostServicesOf } from './lab-fork-netns-peers.ts'
import { bridgePeersOf } from './lab-fork-pg-bridge.ts'
import type { ForkBridgePeer } from './lab-fork-pg-bridge.ts'
import { hasSharedPgMount, otherContainerMounts, overlaps } from './lab-fork-pg-mounts.ts'
import type { LiveMountShare, OtherContainerMount } from './lab-fork-pg-mounts.ts'
import { closeStack } from './lab-fork-stack-closure.ts'
import type { ClosedStack, StackClosure } from './lab-fork-stack-closure.ts'
import { heldMountOf } from './lab-fork-stack-mounts.ts'
import { checkoutFaultOf, forkRefusal, standingOnPrimary, unsettled } from './lab-s0-forkability.ts'
import type {
  LabForkFault,
  RefusedFinding,
  S0Finding,
  StandingRefusal,
  UnsettledFinding,
} from './lab-s0-forkability.ts'
import { MARIADB_ADAPTER, MYSQL_ADAPTER } from './lab-fork-mysql-server.ts'
import { PG_ADAPTER } from './lab-fork-pg-server.ts'
import type { LabUniverseMembers } from './lab-runner-types.ts'
import { assertSandboxRuleArgv } from './sandbox-rule.ts'

/** Every engine whose live servers a fork can clone (one adapter per connection engine). */
const CLONED_SERVER_ADAPTERS: readonly ClonedServerAdapter[] = [
  PG_ADAPTER,
  MYSQL_ADAPTER,
  MARIADB_ADAPTER,
]

/**
 * The host-known fronts of a live server on the live network: container names that answer DNS names for it and
 * forward to it, given the server's own attested names (`[]` when nothing fronts it, e.g. an attached stack).
 */
export type PgServerFronts = (serverNames: readonly string[]) => readonly string[]

/** One live server as its adapter reads it: enough to plan a fork of it, and nothing of it is copied yet. */
export interface LiveForkServer extends Pick<ClonedServerS0, 'spec' | 'adapter'> {
  /** Every attested client identity of the server (the spec's own included). */
  readonly identities: readonly ClonedServerLive[]
}

/** Every live server of a selected universe; none unless every member's engine has an adapter (else: a SQLite universe). */
export type LiveForkServers =
  | { readonly kind: 'none' }
  | { readonly kind: 'servers'; readonly servers: readonly [LiveForkServer, ...LiveForkServer[]] }

/** Every network `container` is on, by engine id: the server answers its names on each, wherever its clients are. */
async function networksOf(
  { live: { exec } }: Pick<ForkIo, 'live'>,
  container: string,
  signal: AbortSignal,
): Promise<string[]> {
  const argv = ['inspect', '--type', 'container', '--format', '{{json .}}', container]
  assertSandboxRuleArgv(argv, 'lab')
  const doc = serverNetworks.parse(JSON.parse((await exec.run(argv, signal)).trim()))
  return Object.values(doc.NetworkSettings.Networks ?? {}).map(({ NetworkID }) => NetworkID)
}
const serverNetworks = z.object({
  NetworkSettings: z.object({
    Networks: z.record(z.string(), z.object({ NetworkID: z.string().min(1) })).nullish(),
  }),
})

/**
 * Read every live server of a selected universe through its engine's registered adapter: each grouped by container and
 * inspected, on every network it is on, through its first member's identity.
 */
export async function inspectForkServers(
  io: Pick<ForkIo, 'live'>,
  input: {
    readonly live: LabUniverseMembers
    readonly fronts: PgServerFronts
    readonly signal: AbortSignal
  },
): Promise<LiveForkServers> {
  const servers = new Map<
    string,
    {
      readonly adapter: ClonedServerAdapter
      readonly identities: [ClonedServerLive, ...ClonedServerLive[]]
    }
  >()
  for (const conn of input.live) {
    const found = clonedServerAdapterFor(CLONED_SERVER_ADAPTERS, conn)
    if (found.kind === 'none') return { kind: 'none' }
    const { adapter } = found
    const identity = adapter.liveOf(found.live)
    const group = servers.get(conn.container)
    if (group === undefined) servers.set(conn.container, { adapter, identities: [identity] })
    else if (group.adapter !== adapter)
      throw new Error(
        `lab fork: ${conn.container} answers as ${group.adapter.engine} and ${adapter.engine}`,
      )
    else group.identities.push(identity)
  }
  const inspected: LiveForkServer[] = []
  for (const { adapter, identities } of servers.values()) {
    const [live] = identities
    const { fronts, signal } = input
    const networkNames = await networksOf(io, live.container, signal)
    const at = { live, networkNames, fronts, signal }
    const spec = await inspectClonedServerSpec(adapter, io.live.exec, at)
    inspected.push({ adapter, identities, spec })
  }
  const [head, ...rest] = inspected
  return head === undefined ? { kind: 'none' } : { kind: 'servers', servers: [head, ...rest] }
}

/**
 * Freeze each of `servers`, every member's identity attested to the freeze. A failure drops every `S_0` frozen so far
 * before it rejects.
 */
export async function freezeClonedForkServers(
  io: ForkIo,
  input: {
    readonly runId: string
    readonly servers: readonly [LiveForkServer, ...LiveForkServer[]]
    readonly signal: AbortSignal
  },
): Promise<readonly [ClonedServerS0, ...ClonedServerS0[]]> {
  const { runId, signal } = input
  const [first, ...others] = input.servers
  const freeze = ({ adapter, spec, identities }: LiveForkServer): Promise<ClonedServerS0> =>
    freezeServerS0(adapter, io, { runId, spec, identities, signal })
  const frozen: [ClonedServerS0, ...ClonedServerS0[]] = [await freeze(first)]
  try {
    for (const server of others) frozen.push(await freeze(server))
  } catch (err) {
    await dropClonedForkServers(io, runId, frozen).catch((dropErr: unknown) => {
      throw new AggregateError([err, dropErr], 'lab fork: S_0 freeze and its drop both failed')
    })
    throw err
  }
  return frozen
}

/** Remove every frozen `S_0` volume of a run (after its forks are gone), rejecting with every failure. */
export async function dropClonedForkServers(
  io: ForkIo,
  runId: string,
  frozen: readonly ClonedServerS0[],
): Promise<void> {
  const settled = await Promise.allSettled(frozen.map(s0 => dropServerS0(io, runId, s0)))
  const failures = settled.flatMap(s => (s.status === 'rejected' ? [s.reason as unknown] : []))
  if (failures.length === 1) throw failures[0]
  if (failures.length > 1)
    throw new AggregateError(failures, `lab fork: removing S_0 volumes of run ${runId} failed`)
}

/** An isolated fork's admission: the live peers its bridges carry, or the typed reason it is refused. */
export type IsolatedForkAdmission =
  | { readonly kind: 'admitted'; readonly peers: readonly ForkBridgePeer[] }
  | {
      readonly kind: 'unavailable'
      readonly reason: StandingUnforkableReason | LabForkFault
      readonly detail: string
    }

/** The closed stack a target's `S_0` has to hold, and the live peers every fork's bridges carry; or a refusal. */
export type ForkSiblingPlan =
  | {
      readonly kind: 'planned'
      readonly stack: ClosedStack
      readonly peers: readonly ForkBridgePeer[]
    }
  | RefusedFinding

/** One admission; a refusal is not standing until the containers it cites are attested ({@link standingOnPrimary}). */
type ForkIsolationSurvey =
  | (Extract<IsolatedForkAdmission, { readonly kind: 'admitted' }> & {
      readonly stack: ClosedStack
    })
  | ForkIsolationRefusal
type ForkIsolationRefusal =
  | { readonly kind: 'refused'; readonly refusal: StandingRefusal; readonly detail: string }
  | UnsettledFinding

/** Everything one fork admission reads; a re-admission asks the engine the same again. */
export interface IsolatedForkInput {
  readonly runId: string
  readonly primary: { readonly name: string; readonly id: string }
  /**
   * The primary's mounts, as it holds them, but the ones in `replacedMounts` and the host-minted FS sentinel: each
   * launches as the fork's own clone, a read-only one still `readonly` (a writer-free read-only volume is shared).
   */
  readonly primaryMounts: readonly AttachMount[]
  /** The primary's mounts the fork never shares because its DB fork replaces them (the cloned SQLite data volume). */
  readonly replacedMounts: readonly AttachMount[]
  /** The binds the host minted into the target's services (its FS sentinel): no fork copies them. */
  readonly hostOwnedMounts: readonly AttachMount[]
  /** The live servers `S_0` holds, or will: a plan reads them before any is dumped. */
  readonly servers: readonly Pick<ClonedServerS0, 'spec'>[]
  /** Full engine ids of the live siblings `S_0` holds. */
  readonly siblings: ReadonlySet<string>
  /** Engine ids the host-only sensors descriptor attests as bridgeable external sidecars (booted mode: empty). */
  readonly externalBridgePeerIds: ReadonlySet<string>
  /** The engine's immutable container facts, shared by every admission on it. */
  readonly mountCache: LabForkMountCache
  readonly signal: AbortSignal
}

/**
 * Survey an isolated fork of `primary` over the frozen `servers` (`[]` for a SQLite / pool universe: the same admission,
 * engine-blind): close its stack, then refuse it when a mount could reach a live process past the stack's own copies
 * ({@link liveMountRefusal}), or when a network of the stack holds what no bridge can carry; else it is admitted with every
 * peer its bridges carry. Every fork, whatever its engine, then runs only on its own `--internal` bridges.
 */
async function surveyForkIsolation(
  io: Pick<ForkIo, 'live'>,
  input: IsolatedForkInput,
): Promise<ForkIsolationSurvey> {
  const { runId, primary, servers, mountCache, signal } = input
  const { externalBridgePeerIds, hostOwnedMounts } = input
  const serverIds = new Set(servers.map(({ spec }) => spec.liveId))
  const closure = await closeStack(io.live.exec, {
    ...{ runId, primary, externalBridgePeerIds, hostOwnedMounts, mountCache, signal },
    // A database the app's own container runs is dumped like any other, but its container is the app.
    serverIds: new Set([...serverIds].filter(id => id !== primary.id)),
  })
  // Only what the closure says of the mounts can hide a standing fact about them.
  if (closure.kind === 'unsettled' && closure.fault !== 'fork_mounts_unattested') return closure
  const reach = await liveMountRefusal(io, input, closure)
  if (reach !== null) return reach
  if (closure.kind === 'unsettled') return closure
  const { stack } = closure
  const moved = movedMountOf(stack, input)
  if (moved !== null) return unsettled('fork_mounts_unattested', moved)
  if (stack.members[0]?.netns.kind === 'joined')
    return unsettled(
      'fork_peers_unattested',
      'the primary runs in the network of another container',
    )
  const { peers, refused } = bridgePeersOf(stack, servers)
  const lost = [...refused, ...lostServicesOf(stack)]
  return lost.length === 0
    ? { kind: 'admitted', peers, stack }
    : unsettled('fork_peers_unattested', `its bridges cannot carry ${lost.join(', ')}`)
}

/** A mount the caller read of the primary that the engine does not attest of it now, or null. */
function movedMountOf(
  { members: [primary] }: ClosedStack,
  { primaryMounts, replacedMounts }: IsolatedForkInput,
): string | null {
  const held = primary?.mounts ?? []
  const lost = [...primaryMounts, ...replacedMounts].find(m => heldMountOf(held, m) === undefined)
  if (lost === undefined) return null
  const access = lost.readOnly ? 'read-only' : 'writable'
  return `primary ${primary?.name ?? ''} holds no ${access} mount at ${lost.target}`
}

/** The survey `ask` makes, once more when a freeze may have been what refused it: another run's lock is held as long. */
async function pastOtherFreezes(
  { supervisor }: ForkIo,
  { primary, signal }: IsolatedForkInput,
  ask: () => Promise<ForkIsolationSurvey>,
): Promise<ForkIsolationSurvey> {
  const survey = await ask()
  if (survey.kind !== 'unsettled' || survey.fault !== 's0_freeze_refused') return survey
  await withFreezeLocks(supervisor.stateDir, [primary.id], signal, () => Promise.resolve())
  return ask()
}

/** What the target's `S_0` has to hold beside its databases, read before any of it is frozen (`siblings` is empty). */
export async function planForkSiblings(
  io: ForkIo,
  input: IsolatedForkInput,
): Promise<ForkSiblingPlan> {
  const survey = await pastOtherFreezes(io, input, () => surveyForkIsolation(io, input))
  switch (survey.kind) {
    case 'admitted': {
      const { stack, peers } = survey
      const shared = [...stack.sources.values()].filter(({ holders }) => holders.length > 1)
      stackClosed.publish({
        ...{ by: 1, runId: input.runId, members: stack.members.length },
        ...{ networks: stack.networks.length, sharedSources: shared.length },
      })
      return { kind: 'planned', stack, peers }
    }
    case 'unsettled':
      return survey
    case 'refused':
      return settleRefusal(io, input, survey.refusal)
    default:
      return assertNever(survey)
  }
}

/** A survey over a frozen `S_0`: a sibling it does not hold started later, and no fork has a clone of it. */
async function surveyFrozen(
  io: Pick<ForkIo, 'live'>,
  input: IsolatedForkInput,
): Promise<ForkIsolationSurvey> {
  const survey = await surveyForkIsolation(io, input)
  if (survey.kind !== 'admitted') return survey
  const unfrozen = survey.stack.members.filter(
    ({ id, role }) => role === 'sibling' && !input.siblings.has(id),
  )
  if (unfrozen.length === 0) return survey
  const names = unfrozen.map(({ name }) => name).join(', ')
  return unsettled('fork_peers_unattested', `S_0 holds no copy of ${names}`)
}

/** What one survey reads, but the engine it asks and the mount cache it fills. */
type SurveyScope = Omit<IsolatedForkInput, 'signal' | 'mountCache'>

/** Why a caller asked for a survey: a launch's first admission, a re-admission, or the target's `S_0` reading. */
type SurveyAsk = 'launch' | 'readmission' | 'attestation'

/** One caller's share of one survey, published as it stops waiting for it (`performance.now()` readings, telemetry only). */
export interface ForkSurveySettled {
  readonly runId: string
  readonly ask: SurveyAsk
  /** Who asked: every survey of one launch carries that launch's signal, a hand-over's re-admission one of its own. */
  readonly asker: AbortSignal
  readonly askedAt: number
  readonly startedAt: number
  /** The survey's end, or the caller's when it left first. */
  readonly endedAt: number
}
/** One message per stack an `S_0` is frozen from: `{ by, runId, members, networks, sharedSources }`. */
const stackClosed = channel('lab.fork.stack_closure_settled')
const surveySettled = channel('lab.fork.survey_settled')

/** One survey and the callers still waiting for it; it is aborted once none is. */
interface SharedSurvey {
  readonly answer: PromiseWithResolvers<ForkIsolationSurvey>
  readonly abort: AbortController
  waiting: number
  /** `performance.now()` readings, for telemetry only. */
  startedAt: number | null
  endedAt: number | null
}

/** The surveys of one scope: at most one runs, and at most one more is due once it ends. */
interface SurveyLane {
  readonly exec: ForkIo['live']['exec']
  readonly mountCache: LabForkMountCache
  readonly scope: SurveyScope
  running: SharedSurvey | null
  next: SharedSurvey | null
}

/** The lanes with a survey running or due, by the coordinator's mount cache; an idle lane is dropped. */
const SURVEY_LANES = new WeakMap<LabForkMountCache, Set<SurveyLane>>()

function surveyLaneOf(exec: ForkIo['live']['exec'], input: IsolatedForkInput): SurveyLane {
  const { signal: _, mountCache, ...scope } = input
  const lanes = SURVEY_LANES.get(mountCache) ?? new Set<SurveyLane>()
  SURVEY_LANES.set(mountCache, lanes)
  for (const lane of lanes)
    if (lane.exec === exec && isDeepStrictEqual(lane.scope, scope)) return lane
  const lane: SurveyLane = { exec, mountCache, scope, running: null, next: null }
  lanes.add(lane)
  return lane
}

/** Start the due survey unless one still runs. Whoever asks from here on waits for the one after it. */
function startDueSurvey(lane: SurveyLane): void {
  const { running, next: survey, exec, mountCache, scope } = lane
  if (running !== null || survey === null) return
  lane.running = survey
  lane.next = null
  survey.startedAt = performance.now()
  const live = { endpoint: { kind: 'host' }, exec } as const
  void surveyFrozen({ live }, { ...scope, mountCache, signal: survey.abort.signal })
    .finally(() => {
      survey.endedAt = performance.now()
    })
    .then(survey.answer.resolve, survey.answer.reject)
    .then(() => leaveLane(lane, survey))
}

/** Take an ended or abandoned survey off its lane, and let the due one start. */
function leaveLane(lane: SurveyLane, survey: SharedSurvey): void {
  if (lane.running === survey) lane.running = null
  if (lane.next === survey) lane.next = null
  startDueSurvey(lane)
  if (lane.running === null && lane.next === null) SURVEY_LANES.get(lane.mountCache)?.delete(lane)
}

/**
 * {@link surveyForkIsolation}, shared by every caller asking the same: the answer is of a survey that started strictly
 * after this call, never of one already running, whose reads may predate what the caller did. A caller whose signal
 * aborts rejects at once; the survey goes on for the others and is aborted only when nobody waits for it.
 */
async function nextForkSurvey(
  { live: { exec } }: Pick<ForkIo, 'live'>,
  input: IsolatedForkInput,
  ask: SurveyAsk,
): Promise<ForkIsolationSurvey> {
  const { runId, signal } = input
  signal.throwIfAborted()
  const askedAt = performance.now()
  const lane = surveyLaneOf(exec, input)
  lane.next ??= {
    ...{ answer: Promise.withResolvers(), abort: new AbortController(), waiting: 0 },
    ...{ startedAt: null, endedAt: null },
  }
  const survey = lane.next
  survey.waiting += 1
  // Deferred, so callers of the same tick share the first survey too.
  queueMicrotask(() => startDueSurvey(lane))
  const aborted = Promise.withResolvers<never>()
  const leave = (): void => {
    aborted.reject(signal.reason)
    survey.waiting -= 1
    if (survey.waiting > 0) return
    survey.abort.abort(signal.reason)
    leaveLane(lane, survey)
  }
  signal.addEventListener('abort', leave, { once: true })
  try {
    return await Promise.race([survey.answer.promise, aborted.promise])
  } finally {
    signal.removeEventListener('abort', leave)
    const { startedAt, endedAt } = survey
    if (startedAt !== null) {
      const share = { askedAt, startedAt, endedAt: endedAt ?? performance.now() }
      const record: ForkSurveySettled = { runId, ask, asker: signal, ...share }
      surveySettled.publish(record)
    }
  }
}

/** Whether an isolated fork of `primary` may launch now ({@link surveyForkIsolation}). */
export const admitIsolatedFork = (
  io: ForkIo,
  input: IsolatedForkInput,
): Promise<IsolatedForkAdmission> => admission(io, input, 'launch')

async function admission(
  io: ForkIo,
  input: IsolatedForkInput,
  ask: SurveyAsk,
): Promise<IsolatedForkAdmission> {
  const survey = await pastOtherFreezes(io, input, () => nextForkSurvey(io, input, ask))
  if (survey.kind === 'admitted') return { kind: 'admitted', peers: survey.peers }
  console.warn(`[lab] fork of ${input.primary.name} refused: ${survey.detail}`)
  const finding =
    survey.kind === 'refused' ? await settleRefusal(io, input, survey.refusal) : survey
  return finding.kind === 'standing'
    ? { kind: 'unavailable', reason: finding.reason, detail: survey.detail }
    : { kind: 'unavailable', reason: finding.fault, detail: finding.detail }
}

/** The same admission as an `S_0` finding: a standing refusal carries the containers that prove it. */
export async function findForkIsolation(
  io: Pick<ForkIo, 'live'>,
  input: IsolatedForkInput,
): Promise<S0Finding> {
  const survey = await nextForkSurvey(io, input, 'attestation')
  switch (survey.kind) {
    case 'admitted':
      return { kind: 'forkable' }
    case 'unsettled':
      return survey
    case 'refused':
      return settleRefusal(io, input, survey.refusal)
    default:
      return assertNever(survey)
  }
}

const settleRefusal = (
  io: Pick<ForkIo, 'live'>,
  { runId, primary, signal }: IsolatedForkInput,
  refusal: StandingRefusal,
): Promise<RefusedFinding> => standingOnPrimary(io.live.exec, { runId, primary, refusal, signal })

/** Whether an admitted fork still holds: the same admission, with exactly the peers its bridge already carries. */
export type ForkReadmission =
  | { readonly kind: 'admitted' }
  | { readonly kind: 'unavailable'; readonly reason: LabForkFault; readonly detail?: string }

/**
 * Re-run {@link admitIsolatedFork} for a fork admitted with `peers`. Whatever it now refuses arrived after that
 * admission (a changed peer set is `fork_peers_unattested`): the topology moved, so the answer is always a fault.
 */
export async function readmitIsolatedFork(
  io: ForkIo,
  input: IsolatedForkInput,
  peers: readonly ForkBridgePeer[],
): Promise<ForkReadmission> {
  const again = await admission(io, input, 'readmission')
  if (again.kind === 'unavailable') return forkRefusal(checkoutFaultOf(again.reason), again.detail)
  return isDeepStrictEqual(again.peers, peers)
    ? { kind: 'admitted' }
    : forkRefusal('fork_peers_unattested', 'the peers of its bridges changed after its admission')
}

/** Every registered engine's packaged socket dirs: a fork of ANY universe refuses a mount at or from one of them. */
const PACKAGED_SOCKET_DIRS: readonly string[] = [
  ...new Set(CLONED_SERVER_ADAPTERS.flatMap(adapter => adapter.packagedSocketDirs)),
]

/**
 * Every role label this run's own forks and their helpers carry (the fork, an attach run's proxy, every registered engine's
 * `S_0` init and cloned server): none of them ever counts as a live container.
 */
export const OWN_FORK_ROLES: ReadonlySet<string> = new Set([
  'fork',
  LAB_RELAY_ROLES.attachProxy,
  ...CLONED_SERVER_ADAPTERS.flatMap(({ names }) => [names.s0Role, names.cloneRole]),
])

/** Mounts of the primary by one source at several places: the fork mounts its one copy at each of them. */
const sameSource = (a: AttachMount, b: AttachMount): boolean =>
  a.kind === 'volume'
    ? b.kind === 'volume' && a.name === b.name
    : b.kind === 'bind' && a.source === b.source

/**
 * How a fork could reach a live process over its mounts, past what `closure` settles, or null when it cannot: the frozen
 * servers' mounts and socket dirs unioned with those mounts of every other container the closure leaves open ({@link
 * unsettledShares}); then a read-only mount the primary also writes under another source (the fork's two copies would
 * diverge where the live mounts agree). A socket inside a mount never matters: the fork holds a copy of every
 * mount, where it has no listener, whenever the live one appears; the one kind it shares, a read-only volume, has no
 * writer to serve one.
 *
 * Cached mounts can clear a fork, but never refuse one by a service only its labels claim: whether that service still
 * runs decides what the refusal proves, so such a refusal is surveyed again with every container inspected.
 */
async function liveMountRefusal(
  io: Pick<ForkIo, 'live'>,
  input: IsolatedForkInput,
  closure: StackClosure,
): Promise<ForkIsolationRefusal | null> {
  const { primaryMounts, replacedMounts, mountCache, signal } = input
  const cached = await otherMountRefusal(io, input, closure, 'cached')
  const reached =
    cached.services === 'claimed' && cached.refusal !== null
      ? await otherMountRefusal(io, input, closure, 'live')
      : cached
  if (reached.refusal !== null) return reached.refusal
  const written = primaryMounts.filter(m => !m.readOnly)
  const own = {
    primaryMounts: primaryMounts.filter(m => m.readOnly && !written.some(rw => sameSource(rw, m))),
    livePgMounts: [...written, ...replacedMounts.filter(m => !m.readOnly)],
    otherMounts: [],
    unixSocketDirs: [],
    mountCache,
    signal,
  }
  const rewritten = await hasSharedPgMount(io.live.exec, own, [])
  if (rewritten.kind !== 'shared') return shareRefusal(rewritten)
  // Both sides are the primary's own mounts: it alone proves the share.
  const detail = 'the primary can write a mount it also holds read-only'
  return { kind: 'refused', refusal: { proof: 'primary', reason: 'live_mount_shared' }, detail }
}

/**
 * The mounts among `others` that `closure` says nothing final about. One by the name of a volume the primary mounts is
 * settled: whoever writes it is frozen with the primary, stopped, or refused by the closure itself. So is one of a host
 * path the primary's overlap, once the stack closed; when it did not, that path may prove a standing refusal. Left over
 * are a live server's, and one source under two spellings, a host path that reaches into a volume.
 */
function unsettledShares(
  others: readonly OtherContainerMount[],
  { primaryMounts, servers }: IsolatedForkInput,
  closure: StackClosure,
): readonly OtherContainerMount[] {
  const serverIds = new Set(servers.map(({ spec }) => spec.liveId))
  const settles = (mine: AttachMount, theirs: AttachMount): boolean =>
    theirs.kind === 'volume'
      ? sameSource(mine, theirs)
      : closure.kind === 'closed' && mine.kind === 'bind' && overlaps(mine.source, theirs.source)
  return others.filter(
    ({ containerId, mount }) =>
      serverIds.has(containerId) || !primaryMounts.some(mine => settles(mine, mount)),
  )
}

/** How a fork could reach a live server or any other container, whose mounts are `read` that way, or a null refusal. */
async function otherMountRefusal(
  io: Pick<ForkIo, 'live'>,
  input: IsolatedForkInput,
  closure: StackClosure,
  read: 'cached' | 'live',
): Promise<{
  readonly refusal: ForkIsolationRefusal | null
  /** Whether every service the refusal could cite was read from its state just now. */
  readonly services: 'attested' | 'claimed'
}> {
  const { runId, primary, primaryMounts, mountCache, signal } = input
  const liveVolumes = siblingLiveVolumes(closure)
  // Nothing the fork mounts could reach anybody: its own socket dirs would be mounts too.
  if (primaryMounts.length + liveVolumes.length === 0)
    return { refusal: null, services: 'attested' }
  const protectedIds = new Set([primary.id, ...input.servers.map(s0 => s0.spec.liveId)])
  const others = await otherContainerMounts(io.live.exec, {
    ...{ runId, primary, protectedIds, mountCache, read, signal },
    ownForkRoles: OWN_FORK_ROLES,
  })
  if (others.kind === 'unattested')
    return {
      refusal: unsettled('fork_mounts_unattested', others.detail),
      services: 'attested',
    }
  const live = input.servers.map(s0 => s0.spec)
  const shared = {
    primaryMounts,
    livePgMounts: live.flatMap(spec => spec.mounts),
    otherMounts: unsettledShares(others.mounts, input, closure),
    unixSocketDirs: live.flatMap(spec => spec.socketDirs),
    mountCache,
    signal,
  }
  const share = await hasSharedPgMount(io.live.exec, shared, PACKAGED_SOCKET_DIRS)
  const refusal = shareRefusal(share)
  if (refusal !== null || liveVolumes.length === 0) return { refusal, services: others.services }
  const aliased = await hasSharedPgMount(
    io.live.exec,
    {
      ...{ primaryMounts: liveVolumes, livePgMounts: [], unixSocketDirs: [], mountCache, signal },
      otherMounts: others.mounts.filter(
        ({ mount }) => !liveVolumes.some(volume => sameSource(volume, mount)),
      ),
    },
    [],
  )
  if (aliased.kind === 'unshared') return { refusal: null, services: 'attested' }
  const detail = 'a volume its siblings only read may be written through a host path'
  return { refusal: unsettled('fork_mounts_unattested', detail), services: 'attested' }
}

/** The volumes no container of a closed stack writes that its siblings mount: their clones may mount them live. */
const siblingLiveVolumes = (closure: StackClosure): AttachMount[] =>
  closure.kind !== 'closed'
    ? []
    : closure.stack.members.flatMap(({ role, mounts }) =>
        mounts.flatMap(mount =>
          role === 'sibling' &&
          mount.kind === 'volume' &&
          closure.stack.sources.get(sourceKeyOfMount(mount))?.written === false
            ? [{ kind: 'volume', name: mount.name, target: mount.target, readOnly: true } as const]
            : [],
        ),
      )

/** What a mount share refuses the fork for, or null. */
function shareRefusal(share: LiveMountShare): ForkIsolationRefusal | null {
  switch (share.kind) {
    case 'unshared':
      return null
    case 'unattested':
      return unsettled(share.fault, share.detail)
    case 'unattestable':
      return {
        kind: 'refused',
        refusal:
          share.via === 'own_mount'
            ? { proof: 'primary', reason: 'engine_unforkable' }
            : { proof: 'peers', claims: [{ reason: 'engine_unforkable', found: share.holders }] },
        detail: share.detail,
      }
    case 'shared': {
      const detail = 'it shares a socket dir or a writable mount with a live container'
      if (share.via === 'socket_dir')
        return {
          kind: 'refused',
          refusal: { proof: 'primary', reason: 'live_mount_shared' },
          detail,
        }
      const { sharers, unattestable } = share
      const shared = { reason: 'live_mount_shared', found: sharers } as const
      const unplaced = { reason: 'engine_unforkable', found: unattestable } as const
      const claims = unattestable.length > 0 ? ([shared, unplaced] as const) : ([shared] as const)
      return { kind: 'refused', refusal: { proof: 'peers', claims }, detail }
    }
    default:
      return assertNever(share)
  }
}

/** The fork's DB connections: each live member's own database (same identity) on its server's clone. */
export function pgForkConnections(
  live: LabUniverseMembers,
  isolation: Pick<ForkIsolation, 'clones'>,
): LabUniverseMembers {
  const cloneOf = (container: string): string => {
    const clone = isolation.clones.find(c => c.live.container === container)
    if (clone === undefined) throw new Error(`lab fork: live server ${container} has no clone`)
    return clone.container
  }
  const [head, ...rest] = live.map(conn => ({ ...conn, container: cloneOf(conn.container) }))
  if (head === undefined) throw new Error('lab fork: a universe has no members')
  return [head, ...rest]
}

/** The attach proxy and mount copy image: the run's lab proxy image override (`KOVO_LAB_PROXY_IMAGE`), else the default. */
export function labForkRelayImage(
  env: Readonly<Record<string, string | undefined>>,
): LabForkRelayImage {
  const image = env[LAB_PROXY_IMAGE_ENV]
  return image !== undefined && image !== ''
    ? { kind: 'override', image }
    : { kind: 'lab_proxy_default' }
}
