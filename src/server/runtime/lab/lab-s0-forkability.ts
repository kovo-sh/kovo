/**
 * The frozen `S_0` forkability of a run's target (`layer: runtime`): {@link attestS0Forkability} is the only place a
 * branded `TargetForkability` is minted (`core/ports/target-forkability.ts`), once per run (`lab-fork-run-state.ts`).
 *
 *   - A survey reads the engine and answers an {@link S0Finding}. `standing` carries the topology that proves it: every
 *     container in it is one the engine attested as part of the stack ({@link standingOnPrimary}), never a `compose run`
 *     container. Anything a fault, a one-off container or a moving stack could explain is `unsettled`: nothing is
 *     frozen, and the next caller asks again.
 *   - The survey only reads: it starts no container, and the reading carries how many it did start (measured on the
 *     executor it was handed).
 *   - Once a target is attested `forkable`, no later checkout can call it anything standing ({@link checkoutFaultOf}).
 */
import { randomUUID } from 'node:crypto'
import { assertNever } from '../../../shared/run-status.ts'
import type {
  AttestedStandingContainer,
  StandingTopologyByReason,
  StandingUnforkableReason,
  TargetForkability,
  TransientForkFaultReason,
} from '../../core/ports/target-forkability.ts'
import type { DbPlantExecutor } from './db-plant.ts'
import { isStandingBeside } from './lab-container-lifecycle.ts'
import { containerGone } from './lab-fork-pg-mounts.ts'
import { assertSandboxRuleArgv } from './sandbox-rule.ts'

/** A fault the lab itself answers (`fork_dials_live_target` is the proof host's own check of a served fork). */
export type LabForkFault = Exclude<TransientForkFaultReason, 'fork_dials_live_target'>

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

/** A `ForkabilityReading` of a lab run; an attested one says how many containers its survey started. */
export type S0Reading =
  | {
      readonly kind: 'attested'
      readonly value: TargetForkability
      readonly trialContainerSpawns: number
    }
  | UnsettledFinding

/** A standing refusal before its primary is attested: proven by the primary alone, or by the peers beside it. */
export type StandingRefusal =
  | {
      readonly proof: 'primary'
      readonly reason: Exclude<
        StandingUnforkableReason,
        'run_has_no_lab' | 'attach_target_unresolvable' | 'fork_peers_unreachable'
      >
    }
  | {
      readonly proof: 'peers'
      readonly reason: 'live_mount_shared' | 'fork_peers_unreachable'
      readonly peers: readonly [AttestedStandingContainer, ...AttestedStandingContainer[]]
    }

const errDetail = (err: unknown): string => (err instanceof Error ? err.message : String(err))

const asRecord = (value: unknown): Record<string, unknown> =>
  value !== null && typeof value === 'object' && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : {}

/** Container `ref` as the engine inspects it now; `standing` is null when it is not part of the standing topology. */
async function inspectContainer(
  exec: Pick<DbPlantExecutor, 'run'>,
  ref: string,
  runId: string,
  signal: AbortSignal,
): Promise<{
  readonly name: string
  readonly stopped: boolean
  readonly standing: AttestedStandingContainer | null
}> {
  const argv = ['inspect', '--type', 'container', '--format', '{{json .}}', ref]
  assertSandboxRuleArgv(argv, 'lab')
  const doc = asRecord(JSON.parse((await exec.run(argv, signal)).trim()) as unknown)
  if (typeof doc.Id !== 'string' || doc.Id === '')
    throw new Error(`container engine: inspected container ${ref} has no Id`)
  const name = typeof doc.Name === 'string' ? doc.Name : ''
  return {
    name: name.startsWith('/') ? name.slice(1) : name,
    stopped: asRecord(doc.State).Running === false,
    standing: isStandingBeside(asRecord(asRecord(doc.Config).Labels), runId)
      ? { containerId: doc.Id, composeOneOff: false }
      : null,
  }
}

/**
 * `refusal` as a standing finding, once the engine attests the primary it is about as standing too. A primary that is
 * gone, renamed or stopped is being replaced: what was read beside it is no fact of the target.
 */
export async function standingOnPrimary(
  exec: Pick<DbPlantExecutor, 'run'>,
  input: {
    readonly runId: string
    readonly primary: { readonly name: string; readonly id: string }
    readonly refusal: StandingRefusal
    readonly signal: AbortSignal
  },
): Promise<RefusedFinding> {
  const { refusal, signal } = input
  const { name, id } = input.primary
  let inspected: Awaited<ReturnType<typeof inspectContainer>>
  try {
    inspected = await inspectContainer(exec, id, input.runId, signal)
  } catch (err) {
    signal.throwIfAborted()
    const fault = containerGone(err) ? 'fork_primary_drifted' : 'fork_mounts_unattested'
    return unsettled(fault, `primary ${name} is unattested: ${errDetail(err)}`)
  }
  if (inspected.name !== name || inspected.stopped)
    return unsettled('fork_primary_drifted', `primary ${name} is being replaced`)
  const { standing: primary } = inspected
  if (primary === null)
    return unsettled('fork_mounts_unattested', `primary ${name} is a one-off container`)
  switch (refusal.proof) {
    case 'primary':
      return { kind: 'standing', reason: refusal.reason, topology: { kind: 'primary', primary } }
    case 'peers': {
      const topology = { kind: 'primary_with_peers', primary, peers: refusal.peers } as const
      return { kind: 'standing', reason: refusal.reason, topology }
    }
    default:
      return assertNever(refusal)
  }
}

/**
 * Several live DBs no fork can tell apart are standing only when every container holding one is: a `compose run`
 * container's own DB leaves with it.
 */
export async function ambiguousDbFinding(
  exec: Pick<DbPlantExecutor, 'run'>,
  input: {
    readonly runId: string
    readonly primary: { readonly name: string; readonly id: string }
    readonly holders: readonly string[]
    readonly signal: AbortSignal
  },
): Promise<RefusedFinding> {
  const { runId, holders, signal } = input
  for (const holder of new Set(holders)) {
    let standing: AttestedStandingContainer | null
    try {
      ;({ standing } = await inspectContainer(exec, holder, runId, signal))
    } catch (err) {
      signal.throwIfAborted()
      const detail = `DB container ${holder} is unattested: ${errDetail(err)}`
      return unsettled('db_discovery_incomplete', detail)
    }
    if (standing === null)
      return unsettled('db_discovery_incomplete', `DB container ${holder} is a one-off container`)
  }
  const refusal = { proof: 'primary', reason: 'db_connections_ambiguous' } as const
  return standingOnPrimary(exec, { ...input, refusal })
}

const startsContainer = (argv: readonly string[]): boolean => {
  const verb = argv[0] === 'container' ? argv[1] : argv[0]
  return verb === 'run' || verb === 'create'
}

/** Survey the target once and mint its immutable forkability; an unsettled survey mints nothing (an abort rejects). */
export async function attestS0Forkability(input: {
  readonly exec: Pick<DbPlantExecutor, 'run'>
  readonly survey: (exec: Pick<DbPlantExecutor, 'run'>) => Promise<S0Finding>
  readonly signal: AbortSignal
}): Promise<S0Reading> {
  const { exec, signal } = input
  let trialContainerSpawns = 0
  const counted: Pick<DbPlantExecutor, 'run'> = {
    run: (argv, runSignal) => {
      if (startsContainer(argv)) trialContainerSpawns += 1
      return exec.run(argv, runSignal)
    },
  }
  const finding = await input.survey(counted)
  signal.throwIfAborted()
  switch (finding.kind) {
    case 'forkable': {
      const value = Object.freeze({ kind: 'forkable', s0Epoch: randomUUID() } as TargetForkability)
      return { kind: 'attested', value, trialContainerSpawns }
    }
    case 'standing': {
      const { reason: standingReason, topology } = finding
      const value = Object.freeze({
        kind: 'permanently_unforkable',
        standingReason,
        topology,
      } as TargetForkability)
      return { kind: 'attested', value, trialContainerSpawns }
    }
    case 'unsettled':
      return finding
    default:
      return assertNever(finding)
  }
}

/** Why one checkout of a target attested `forkable` failed: a standing reason that shows up later is the stack moving. */
export function checkoutFaultOf(reason: StandingUnforkableReason | LabForkFault): LabForkFault {
  switch (reason) {
    case 'live_mount_shared':
      return 'fork_mounts_unattested'
    case 'fork_peers_unreachable':
      return 'fork_peers_unattested'
    case 'run_has_no_lab':
    case 'attach_target_unresolvable':
      return 'template_retargeting'
    case 'engine_unforkable':
    case 'no_lab_db':
    case 'db_connections_ambiguous':
    case 'db_env_unrewritable':
    case 'sqlite_tmpfs_unshareable':
    case 'sqlite_root_owned':
    case 'attach_network_ambiguous':
      return 'fork_primary_drifted'
    default:
      return reason
  }
}
