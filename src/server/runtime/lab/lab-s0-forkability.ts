/**
 * The frozen `S_0` forkability of a run's target (`layer: runtime`): {@link attestS0Forkability} is the only place a
 * branded `TargetForkability` is minted (`core/ports/target-forkability.ts`), once per run (`lab-fork-pool.ts`).
 *
 *   - A survey reads the engine and answers an {@link S0Finding}. `standing` carries the topology that proves it: the
 *     primary itself, or running services of its own compose project the engine attested twice, once in the survey and
 *     again when the finding is made ({@link standingOnPrimary}). Anything a fault, any other container or a moving
 *     stack could explain is `unsettled`: nothing is frozen, and the next caller asks again.
 *   - The survey only reads. The reading carries how many containers the universe's start and the survey launched, as
 *     counted on the executors they ran through ({@link ContainerSpawnMeter}).
 *   - One {@link S0Ledger} holds the attested values of every router of a runner: the first one frozen for a run and the
 *     origin it was attested of is the only one, whichever router asks; it says nothing about another origin.
 *   - Once a target is attested `forkable`, no later checkout can call it anything standing ({@link checkoutFaultOf}).
 */
import { randomUUID } from 'node:crypto'
import { isDeepStrictEqual } from 'node:util'
import { assertNever } from '../../../shared/run-status.ts'
import type {
  AttestedStandingContainer,
  StandingTopologyByReason,
  StandingUnforkableReason,
  TargetForkability,
  TransientForkFaultReason,
} from '../../core/ports/target-forkability.ts'
import { deferRunCleanup } from '../../run-disposers.ts'
import type { DbPlantExecutor } from './db-plant.ts'
import {
  composeServicesAmong,
  isPaused,
  isTransientPrimary,
  isUp,
  labelsOfDoc,
  standingServiceOf,
} from './lab-container-lifecycle.ts'
import type { SurveyedContainer } from './lab-container-lifecycle.ts'
import { containerGone } from './lab-engine-list.ts'
import type { DockerRunner } from './lab-proxy-spec.ts'
import { assertSandboxRuleArgv } from './sandbox-rule.ts'

/** A fault the lab itself answers. */
export type LabForkFault = TransientForkFaultReason

/** An attested standing reason with the topology that proves it. */
type StandingFinding = {
  readonly [R in StandingUnforkableReason]: {
    readonly kind: 'standing'
    readonly reason: R
    readonly topology: StandingTopologyByReason[R]
  }
}[StandingUnforkableReason]

export interface UnsettledFinding {
  readonly kind: 'unsettled'
  readonly fault: LabForkFault
  readonly detail: string
}

/** Why a target cannot be forked, or not now. */
export type RefusedFinding = StandingFinding | UnsettledFinding

/** What one survey of the engine says about the target. */
export type S0Finding = { readonly kind: 'forkable' } | RefusedFinding

export const unsettled = (fault: LabForkFault, detail: string): UnsettledFinding => ({
  kind: 'unsettled',
  fault,
  detail,
})

/**
 * A refused checkout that keeps what the host saw: `detail` verbatim, absent only when there is none. The prove host
 * masks quoted SQL literals in it, so host prose names no possessive: its apostrophe would mask the rest.
 */
export const forkRefusal = <R extends StandingUnforkableReason | LabForkFault>(
  reason: R,
  detail: string,
): { readonly kind: 'unavailable'; readonly reason: R; readonly detail?: string } =>
  detail === '' ? { kind: 'unavailable', reason } : { kind: 'unavailable', reason, detail }

/** A `ForkabilityReading` of a lab run; an attested one says how many containers its start and survey launched. */
export type S0Reading =
  | {
      readonly kind: 'attested'
      readonly value: TargetForkability
      readonly trialContainerSpawns: number
    }
  | UnsettledFinding

type AttestedS0 = Extract<S0Reading, { readonly kind: 'attested' }>

/** A refusal before it is attested as standing: proven by the primary alone, or by containers found beside it. */
export type StandingRefusal =
  | {
      readonly proof: 'primary'
      readonly reason: Exclude<
        StandingUnforkableReason,
        'run_has_no_lab' | 'fork_peers_unreachable'
      >
    }
  /** Each claim is a refusal of its own: the first one the engine attests stands. */
  | { readonly proof: 'peers'; readonly claims: readonly [PeerClaim, ...PeerClaim[]] }

/** One reason to refuse, and every container found that could prove it. */
export interface PeerClaim {
  readonly reason: 'live_mount_shared' | 'fork_peers_unreachable' | 'engine_unforkable'
  readonly found: readonly SurveyedContainer[]
}

const errDetail = (err: unknown): string => (err instanceof Error ? err.message : String(err))

const asRecord = (value: unknown): Record<string, unknown> =>
  value !== null && typeof value === 'object' && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : {}

/** Container `ref`'s document as the engine inspects it now. */
async function inspectContainer(
  exec: Pick<DbPlantExecutor, 'run'>,
  ref: string,
  signal: AbortSignal,
): Promise<Record<string, unknown> & { readonly Id: string }> {
  const argv = ['inspect', '--type', 'container', '--format', '{{json .}}', ref]
  assertSandboxRuleArgv(argv, 'lab')
  const doc = asRecord(JSON.parse((await exec.run(argv, signal)).trim()) as unknown)
  if (typeof doc.Id !== 'string' || doc.Id === '')
    throw new Error(`container engine: inspected container ${ref} has no Id`)
  return { ...doc, Id: doc.Id }
}

/** What a refusal is about: the run, and the primary the caller read. */
interface OnPrimary {
  readonly runId: string
  readonly primary: { readonly name: string; readonly id: string }
  readonly signal: AbortSignal
}

/** The primary's document, or why it is no longer the one the caller read. */
async function attestPrimary(
  exec: Pick<DbPlantExecutor, 'run'>,
  { runId, primary: { name, id }, signal }: OnPrimary,
): Promise<
  { readonly kind: 'attested'; readonly doc: { readonly Id: string } } | UnsettledFinding
> {
  let doc: Awaited<ReturnType<typeof inspectContainer>>
  try {
    doc = await inspectContainer(exec, id, signal)
  } catch (err) {
    signal.throwIfAborted()
    const fault = containerGone(err) ? 'fork_primary_drifted' : 'fork_mounts_unattested'
    return unsettled(fault, `primary ${name} is unattested: ${errDetail(err)}`)
  }
  const named = typeof doc.Name === 'string' ? doc.Name : ''
  if ((named.startsWith('/') ? named.slice(1) : named) !== name)
    return unsettled('fork_primary_drifted', `primary ${name} is being replaced`)
  if (isPaused(doc))
    return unsettled('s0_freeze_refused', `s0_quiesce_broken: primary ${name} is already paused`)
  if (!isUp(doc)) return unsettled('fork_primary_drifted', `primary ${name} is being replaced`)
  if (isTransientPrimary(labelsOfDoc(doc), runId))
    return unsettled('fork_mounts_unattested', `primary ${name} is a one-off container`)
  return { kind: 'attested', doc }
}

/**
 * The compose services among `found` that stand beside the primary: services of its own compose project, each one still
 * the same running service when the engine is asked again. Anything less is `fault`: a cited container that vanished,
 * stopped or was re-labelled since the survey says the stack is moving, whatever the others are.
 */
export async function attestStandingPeers(
  exec: Pick<DbPlantExecutor, 'run'>,
  input: OnPrimary & { readonly found: readonly SurveyedContainer[]; readonly fault: LabForkFault },
): Promise<
  | {
      readonly kind: 'attested'
      readonly primary: AttestedStandingContainer
      readonly peers: readonly [AttestedStandingContainer, ...AttestedStandingContainer[]]
    }
  | UnsettledFinding
> {
  const { fault, signal } = input
  const attested = await attestPrimary(exec, input)
  if (attested.kind === 'unsettled') return attested
  const primary = standingServiceOf(attested.doc)
  const [head, ...rest] = composeServicesAmong(input.found).filter(
    c => c.composeProject === primary?.composeProject,
  )
  if (primary === null || head === undefined)
    return unsettled(fault, `no service of the compose project of ${input.primary.name} proves it`)
  for (const cited of [head, ...rest]) {
    const { composeService, containerId } = cited
    let now: AttestedStandingContainer | null
    try {
      now = standingServiceOf(await inspectContainer(exec, containerId, signal))
    } catch (err) {
      signal.throwIfAborted()
      return unsettled(fault, `service ${composeService} is unattested: ${errDetail(err)}`)
    }
    if (!isDeepStrictEqual(now, cited))
      return unsettled(fault, `service ${composeService} is being replaced`)
  }
  return { kind: 'attested', primary, peers: [head, ...rest] }
}

/** The fault a refusal is while no standing container proves it. */
function unprovenFaultOf(reason: PeerClaim['reason']): LabForkFault {
  switch (reason) {
    case 'live_mount_shared':
    case 'engine_unforkable':
      return 'fork_mounts_unattested'
    case 'fork_peers_unreachable':
      return 'fork_peers_unattested'
    default:
      return assertNever(reason)
  }
}

/** One claim as a standing finding, once a running service of the primary's own compose project proves it. */
async function claimOnPeers(
  exec: Pick<DbPlantExecutor, 'run'>,
  input: OnPrimary,
  { reason, found }: PeerClaim,
): Promise<RefusedFinding> {
  const fault = unprovenFaultOf(reason)
  const attested = await attestStandingPeers(exec, { ...input, found, fault })
  if (attested.kind === 'unsettled') return attested
  const { primary, peers } = attested
  return { kind: 'standing', reason, topology: { kind: 'primary_with_peers', primary, peers } }
}

/**
 * `refusal` as a standing finding, once the engine attests the primary it is about, and every container it cites, as
 * standing too. A primary that is gone, renamed or stopped is being replaced: what was read beside it is no fact of the
 * target.
 */
export async function standingOnPrimary(
  exec: Pick<DbPlantExecutor, 'run'>,
  input: OnPrimary & { readonly refusal: StandingRefusal },
): Promise<RefusedFinding> {
  const { refusal } = input
  switch (refusal.proof) {
    case 'primary': {
      const attested = await attestPrimary(exec, input)
      if (attested.kind === 'unsettled') return attested
      const { Id: containerId } = attested.doc
      const primary = standingServiceOf(attested.doc) ?? { containerId, composeOneOff: false }
      return { kind: 'standing', reason: refusal.reason, topology: { kind: 'primary', primary } }
    }
    case 'peers': {
      const [first, ...others] = refusal.claims
      const claimed = await claimOnPeers(exec, input, first)
      if (claimed.kind === 'standing') return claimed
      for (const claim of others) {
        const next = await claimOnPeers(exec, input, claim)
        if (next.kind === 'standing') return next
      }
      return claimed
    }
    default:
      return assertNever(refusal)
  }
}

/**
 * Several live DBs no fork can tell apart are standing only when every container holding one is: the primary itself, or
 * a running service of its compose project. A holder may be named by id or by name, so they compare as inspected.
 */
export async function ambiguousDbFinding(
  exec: Pick<DbPlantExecutor, 'run'>,
  input: OnPrimary & { readonly holders: readonly string[] },
): Promise<RefusedFinding> {
  const { signal } = input
  const fault = 'db_discovery_incomplete'
  const primary = await attestPrimary(exec, input)
  if (primary.kind === 'unsettled') return primary
  const beside = new Map<string, SurveyedContainer>()
  for (const holder of new Set(input.holders)) {
    let doc: Awaited<ReturnType<typeof inspectContainer>>
    try {
      doc = await inspectContainer(exec, holder, signal)
    } catch (err) {
      signal.throwIfAborted()
      return unsettled(fault, `DB container ${holder} is unattested: ${errDetail(err)}`)
    }
    if (doc.Id !== primary.doc.Id)
      beside.set(doc.Id, { containerId: doc.Id, service: standingServiceOf(doc) })
  }
  const found = [...beside.values()]
  if (found.length > 0) {
    const attested = await attestStandingPeers(exec, { ...input, found, fault })
    if (attested.kind === 'unsettled') return attested
    if (attested.peers.length < found.length)
      return unsettled(fault, 'a DB container is no running service of the compose project')
  }
  const refusal = { proof: 'primary', reason: 'db_connections_ambiguous' } as const
  return standingOnPrimary(exec, { ...input, refusal })
}

const startsContainer = (argv: readonly string[]): boolean => {
  const verb = argv[0] === 'container' ? argv[1] : argv[0]
  return verb === 'run' || verb === 'create'
}

/** Counts every container launched through the engine runners it hands out. */
export class ContainerSpawnMeter {
  #spawns = 0

  get spawns(): number {
    return this.#spawns
  }

  #count(argv: readonly string[]): void {
    if (startsContainer(argv)) this.#spawns += 1
  }

  /** A freeze reads one-shot, whatever `exec` holds. */
  exec(exec: Pick<DbPlantExecutor, 'run'>): DbPlantExecutor {
    return {
      run: (argv, signal) => {
        this.#count(argv)
        return exec.run(argv, signal)
      },
      readSession: { kind: 'startup_one_shot' },
    }
  }

  docker(docker: DockerRunner): DockerRunner {
    return (argv, signal, role) => {
      this.#count(argv)
      return docker(argv, signal, role)
    }
  }
}

/** Freeze `value` and everything it holds: no caller can edit the topology a witness cites. */
function deepFreeze<T>(value: T): T {
  if (value !== null && typeof value === 'object' && !Object.isFrozen(value)) {
    Object.freeze(value)
    for (const nested of Object.values(value)) deepFreeze(nested)
  }
  return value
}

/** Survey the target once and mint its immutable forkability; an unsettled survey mints nothing (an abort rejects). */
export async function attestS0Forkability(input: {
  readonly exec: Pick<DbPlantExecutor, 'run'>
  /** The meter the target's universe was started through (a fresh one when nothing was started). */
  readonly meter: ContainerSpawnMeter
  readonly survey: (exec: DbPlantExecutor) => Promise<S0Finding>
  readonly signal: AbortSignal
}): Promise<S0Reading> {
  const { meter, signal } = input
  const finding = await input.survey(meter.exec(input.exec))
  signal.throwIfAborted()
  const attested = (value: object): AttestedS0 =>
    deepFreeze({
      kind: 'attested',
      value: structuredClone(value) as TargetForkability,
      trialContainerSpawns: meter.spawns,
    })
  switch (finding.kind) {
    case 'forkable':
      return attested({ kind: 'forkable', s0Epoch: randomUUID() })
    case 'standing': {
      const { reason: standingReason, topology } = finding
      return attested({ kind: 'permanently_unforkable', standingReason, topology })
    }
    case 'unsettled':
      return finding
    default:
      return assertNever(finding)
  }
}

/**
 * `origin` as every reading is keyed by: a trailing slash, a default port or letter case names no other target. An
 * opaque origin serializes as `"null"` whatever its URL, so it names no target and throws.
 */
export function canonicalOrigin(origin: string): string {
  const canonical = new URL(origin).origin
  if (canonical === 'null') throw new TypeError('lab target origin is opaque: it names no target')
  return canonical
}

/** Which target a reading is about: a run, and the origin it was attested of. */
export interface S0Target {
  readonly runId: string
  readonly origin: string
}

/**
 * The frozen `S_0` reading of each run's target, shared by every router that serves it. The first attested reading of a
 * run's origin is the only one until the run ends (`run-disposers.ts`) or its lab boots again ({@link S0Ledger.forget}):
 * no disposal of its forks and no second router replaces it. A run that is re-attached to another origin finds nothing
 * here: that is another target.
 */
export class S0Ledger {
  readonly #frozen = new Map<string, Map<string, AttestedS0>>()
  readonly #cleanupKey = `lab-s0-forkability:${randomUUID()}`

  get({ runId, origin }: S0Target): AttestedS0 | undefined {
    return this.#frozen.get(runId)?.get(canonicalOrigin(origin))
  }

  /** Drop every reading of the run: its lab boots again, and a new boot may listen on a port an earlier one had. */
  forget(runId: string): void {
    this.#frozen.delete(runId)
  }

  /** `reading`, frozen for the target, or the one another router froze first. */
  freeze(target: S0Target, reading: AttestedS0): AttestedS0 {
    const first = this.get(target)
    if (first !== undefined) return first
    const { runId, origin } = target
    let ofRun = this.#frozen.get(runId)
    if (ofRun === undefined) {
      ofRun = new Map()
      this.#frozen.set(runId, ofRun)
      deferRunCleanup(runId, this.#cleanupKey, () => void this.#frozen.delete(runId))
    }
    ofRun.set(canonicalOrigin(origin), reading)
    return reading
  }
}

/**
 * The fault a standing reason is for a checkout that may not call its target unforkable: the topology it is about is
 * unattested. None of them says the primary was replaced: only the engine's own answer about the primary does, and that
 * alone retires the started universe (`lab-fork-pool.ts`).
 */
export function checkoutFaultOf(reason: StandingUnforkableReason | LabForkFault): LabForkFault {
  switch (reason) {
    case 'live_mount_shared':
    case 'engine_unforkable':
    case 'db_connections_ambiguous':
    case 'db_env_unrewritable':
    case 'sqlite_tmpfs_unshareable':
    case 'sqlite_root_owned':
      return 'fork_mounts_unattested'
    case 'fork_peers_unreachable':
    case 'attach_network_ambiguous':
      return 'fork_peers_unattested'
    case 'run_has_no_lab':
      return 'template_retargeting'
    default:
      return reason
  }
}
