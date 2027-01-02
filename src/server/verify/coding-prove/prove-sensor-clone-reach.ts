/**
 * What a round needs of the fork it checks out (`layer: verify`), from host facts alone: which round it is, and which
 * host-bound sensors its mints rely on. A sensor on the host kernel, or a sentinel the host binds into the fork's mounts,
 * never reaches a process inside a guest VM, so such a round runs on an independent boot.
 *
 * The one sensor bound to the LIVE target, the DB statement journal, is routed before this one is asked
 * (`prove-auto-fork.ts` `liveSensorOf`): its round takes no fork at all.
 */
import type { ForkNeed } from '../../core/ports/fork-entropy.ts'
import type { LabPhysicalSensorKind } from '../../core/ports/kernel-host-ports.ts'
import { assertNever } from '../../../shared/run-status.ts'
import type { RoundState } from './prove-round-state.ts'

/** A sensor a round's witness may come from. */
type RoundSensor = LabPhysicalSensorKind | 'fs_sentinel'

type SensorCloneReach = 'reaches_clone' | 'independent_boot_only'

/**
 * Exhaustive by type, and a sensor it does not declare reaches no clone. One reads `reaches_clone` only once it is shown
 * to observe a process inside a guest VM.
 */
function sensorCloneReachOf(sensor: RoundSensor): SensorCloneReach {
  switch (sensor) {
    case 'fs_sentinel':
    case 'vfs_access':
    case 'host_exec_observer':
    case 'net_sinkhole':
    case 'db_wire_ast':
    case 'smtp_delivery':
    case 'webhook_delivery':
      return 'independent_boot_only'
    default:
      sensor satisfies never
      return 'independent_boot_only'
  }
}

/** Whether `sensor` observes a template clone. */
export const sensorReachesClone = (sensor: RoundSensor): boolean =>
  sensorCloneReachOf(sensor) === 'reaches_clone'

export type RoundMintKind = NonNullable<ReturnType<RoundState['mints']['get']>>['kind']

/** What can see a mint. */
export type MintWitness =
  /** A sensor of the host. */
  | { readonly by: 'sensor'; readonly sensor: RoundSensor }
  /** A callback to the host. {@link forkNeedOf} counts these by `oobMints`. */
  | { readonly by: 'callback' }
  /** What the target answers, now or to a later request. */
  | { readonly by: 'answer' }

/** What can see a mint of `kind`. Every kind is named, so a new one does not compile until it is decided. */
export function mintWitnessOf(kind: RoundMintKind): MintWitness {
  switch (kind) {
    case 'fsSentinel':
    // A listing of the file mint's drop dir: `latestFsSentinel` refuses one without that mint, which already needs the host.
    case 'fsSnapshot':
      return { by: 'sensor', sensor: 'fs_sentinel' }
    case 'blindExecChallenge':
      return { by: 'sensor', sensor: 'host_exec_observer' }
    case 'oobCanary':
      return { by: 'callback' }
    // Also read in a mail or webhook: `relyOn` (`prove-chain-plane-capture.ts`) raises the need when a script does so.
    case 'mutationCanary':
    case 'victimCanary':
    // Also read in the database log: a clone brings its own, and the live one is routed before this is asked.
    case 'booleanPair':
    case 'booleanOperands':
    case 'booleanBase':
    case 'booleanTrue':
    case 'booleanFalse':
    case 'booleanOperandA':
    case 'booleanOperandEqual':
    case 'booleanOperandUnequal':
    // The host's own browser runs it, on a page the target served.
    case 'browserExecNonce':
    // The host times the answer.
    case 'timingDose':
    case 'mathChallenge':
    case 'mathBenign':
    case 'mathTwin':
    case 'corsCanaryOrigin':
    case 'redirectCanary':
    case 'archiveEntryCanary':
    case 'passwordCanary':
    case 'membershipDecoy':
    case 'stepUpFactor':
    case 'webhookKey':
    case 'webauthnKeypair':
      return { by: 'answer' }
    default:
      return assertNever(kind, 'RoundMintKind')
  }
}

/** The round facts a {@link ForkNeed} is derived from. */
export type ForkNeedRound = Pick<RoundState, 'round' | 'mints' | 'oobMints'> & {
  readonly fork: Pick<RoundState['fork'], 'boot'>
}

/**
 * What the round needs of its fork now; a later mint may raise it, nothing lowers it. No clone serves an
 * `oobCanary`: a round that minted one before an explicit `kovo.fork()` boots its own, and so does the next round.
 */
export function forkNeedOf({ round, mints, oobMints, fork }: ForkNeedRound): ForkNeed {
  // Asked first: such a container is an independent boot too, so it serves Round 2.
  if (fork.boot === 'restartable_container') return { kind: 'cold_restart_container' }
  if (round === 2) return { kind: 'independent_boot', why: 'round_two' }
  return fork.boot === 'independent_only' || oobMints.length > 0 || mintsNeedHost(mints)
    ? { kind: 'independent_boot', why: 'host_bound_sensor_or_fs_sentinel' }
    : { kind: 'fresh_state' }
}

function mintsNeedHost(mints: RoundState['mints']): boolean {
  for (const { kind } of mints.values()) if (witnessNeedsHost(mintWitnessOf(kind))) return true
  return false
}

function witnessNeedsHost(witness: MintWitness): boolean {
  switch (witness.by) {
    case 'sensor':
      return !sensorReachesClone(witness.sensor)
    // `oobMints` decides: a canary no broker backs is in `mints` alone, and nothing calls back for it.
    case 'callback':
    case 'answer':
      return false
    default:
      return assertNever(witness, 'MintWitness')
  }
}
