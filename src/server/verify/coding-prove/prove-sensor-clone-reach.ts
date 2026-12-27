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
import type { RoundState } from './prove-round-state.ts'

/** A sensor a round's witness may come from. */
type RoundSensor = LabPhysicalSensorKind | 'fs_sentinel'

type SensorCloneReach = 'reaches_clone' | 'independent_boot_only'

/** Exhaustive by type. A sensor reads `reaches_clone` only once it is shown to observe a process inside a guest VM. */
const SENSOR_CLONE_REACH: Readonly<Record<RoundSensor, SensorCloneReach>> = Object.freeze({
  fs_sentinel: 'independent_boot_only',
  vfs_access: 'independent_boot_only',
  host_exec_observer: 'independent_boot_only',
  net_sinkhole: 'independent_boot_only',
  db_wire_ast: 'independent_boot_only',
  smtp_delivery: 'independent_boot_only',
  webhook_delivery: 'independent_boot_only',
})

/** Whether `sensor` observes a template clone; one the map does not declare never does. */
export const sensorReachesClone = (sensor: string): boolean =>
  Object.hasOwn(SENSOR_CLONE_REACH, sensor) &&
  SENSOR_CLONE_REACH[sensor as RoundSensor] === 'reaches_clone'

type RoundMintKind = NonNullable<ReturnType<RoundState['mints']['get']>>['kind']

/** The sensor that witnesses a mint, for the mints the target's own answer does not. */
const MINT_SENSOR: Readonly<Partial<Record<RoundMintKind, RoundSensor>>> = Object.freeze({
  fsSentinel: 'fs_sentinel',
  blindExecChallenge: 'host_exec_observer',
})

/** The round facts a {@link ForkNeed} is derived from. */
export type ForkNeedRound = Pick<RoundState, 'round' | 'mints'> & {
  readonly fork: Pick<RoundState['fork'], 'boot'>
}

/** What the round needs of its fork now; a later mint may raise it, nothing lowers it. */
export function forkNeedOf({ round, mints, fork }: ForkNeedRound): ForkNeed {
  if (round === 2) return { kind: 'independent_boot', why: 'round_two' }
  return fork.boot === 'independent_only' || mintsNeedHost(mints)
    ? { kind: 'independent_boot', why: 'host_bound_sensor_or_fs_sentinel' }
    : { kind: 'fresh_state' }
}

function mintsNeedHost(mints: RoundState['mints']): boolean {
  for (const { kind } of mints.values()) {
    const sensor = MINT_SENSOR[kind]
    if (sensor !== undefined && !sensorReachesClone(sensor)) return true
  }
  return false
}
