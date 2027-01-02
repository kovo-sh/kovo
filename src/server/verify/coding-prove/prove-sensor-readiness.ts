/**
 * Provisioned sensors that could not be read (`layer: verify`). A sensor outcome of `unavailable` or `not_probed` has two
 * very different causes: the run has no such plane (no lab database, no callback broker) or the round never asked it, which
 * is fine; or the plane is there, the round asked it, and the read failed, which makes its silence worthless. Only the
 * second is a {@link DegradedHostSensor}. Each one is counted as
 * `coding_prove.sensors.degraded.<sensor>.<plane>.<reason>`, and the loopback harness fails the test on any.
 * An observation only: no verdict reads it.
 */
import type { DbSnapshotCapture } from '../../host-db-snapshot-log.ts'
import type { DbBracketPhase } from './prove-db-bracket-ledger.ts'
import type { HostOobCustodyRead, OobTargetScope } from './oob/custody-snapshot.ts'
import type { RoundDbUniverse } from './prove-fork-round-ledger.ts'
import type { ProveHostCore } from './prove-host-core.ts'

type Degraded<Sensor extends string, Plane extends string> = {
  readonly sensor: Sensor
  /** The provisioned plane that should have answered. */
  readonly plane: Plane
  /** Machine code of why it did not. */
  readonly reason: string
}

/** One provisioned sensor a round asked, and why it could not answer. */
export type DegradedHostSensor =
  | Degraded<'db_diff', DbPlaneName>
  | Degraded<'statement_journal', 'db_server_journal'>
  | Degraded<'fs_sentinel', 'fork_sentinel_mount'>
  | Degraded<'oob', 'callback_broker'>

type DbPlaneName = 'live_lab_db' | 'fork_db'

export const dbPlaneNameOf = ({ kind }: Pick<RoundDbUniverse, 'kind'>): DbPlaneName =>
  kind === 'canonical' ? 'live_lab_db' : 'fork_db'

/** What the round's write bracket read of the databases its wire was committed to. */
export type DbPlaneReading =
  | { readonly kind: 'unprovisioned' }
  | {
      readonly kind: 'provisioned'
      readonly plane: DbPlaneName
      /** Empty: the round opened no bracket, so nothing was asked. */
      readonly reads: readonly {
        readonly phase: DbBracketPhase
        readonly capture: DbSnapshotCapture
      }[]
    }

/** What the callback broker holds of the round's live canaries. */
export type OobPlaneReading =
  | { readonly kind: 'unprovisioned' }
  | {
      readonly kind: 'provisioned'
      readonly targetScope: OobTargetScope
      readonly liveMints: readonly HostOobCustodyRead[]
    }

/** The machine code a host reason opens with (`read_failed: <detail>` reads `read_failed`). */
const codeOf = (reason: string): string => reason.split(':', 1).join('').split(';', 1).join('')

/** The database answered this read; the host withholds it because the app moved a grant inside the bracket. */
const APP_MOVED_GRANT = 'undeclared_grant_moved'

/** Why the database left a read unanswered (`null`: it answered). */
const failureOf = (capture: DbSnapshotCapture): string | null => {
  switch (capture.kind) {
    case 'complete':
      return null
    case 'truncated':
      return `truncated_${capture.cause}`
    case 'refused': {
      const code = codeOf(capture.reason)
      return code === APP_MOVED_GRANT ? null : `refused_${code}`
    }
    default:
      return capture satisfies never
  }
}

function degradedDb(db: DbPlaneReading): DegradedHostSensor[] {
  if (db.kind === 'unprovisioned') return []
  return db.reads.flatMap(({ phase, capture }): DegradedHostSensor[] => {
    const failure = failureOf(capture)
    return failure === null
      ? []
      : [{ sensor: 'db_diff', plane: db.plane, reason: `${phase}_${failure}` }]
  })
}

function degradedOob(oob: OobPlaneReading): DegradedHostSensor[] {
  if (oob.kind === 'unprovisioned' || oob.liveMints.length === 0) return []
  const degraded = (reason: string): DegradedHostSensor => ({
    ...{ sensor: 'oob', plane: 'callback_broker', reason },
  })
  // No callback of a lab container can be admitted without the relay that names its sender.
  if (oob.targetScope.kind === 'lab' && oob.targetScope.relay === 'absent')
    return [degraded('lab_relay_absent')]
  // A canary no request carried was simply not used.
  return oob.liveMints.flatMap(read =>
    read.kind === 'absent' && read.reason !== 'never_sent' ? [degraded(read.reason)] : [],
  )
}

/** Every provisioned plane of one round that was asked and could not answer (pure). */
export const degradedProvisionedSensorsOf = (planes: {
  readonly db: DbPlaneReading
  readonly oob: OobPlaneReading
}): readonly DegradedHostSensor[] => [...degradedDb(planes.db), ...degradedOob(planes.oob)]

const DEGRADED_SENSOR_COUNTER = 'coding_prove.sensors.degraded'

/** Count one degraded sensor where the host met it. */
export function countDegradedSensor(
  onCounter: ProveHostCore['onCounter'],
  { sensor, plane, reason }: DegradedHostSensor,
): void {
  onCounter?.(`${DEGRADED_SENSOR_COUNTER}.${sensor}.${plane}.${reason}`)
}
