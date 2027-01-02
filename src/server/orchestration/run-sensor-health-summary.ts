/**
 * Whether the host's proof sensors worked in a run, read from the engine counters its run events already hold. A sensor that
 * broke otherwise looks just like a target without the flaw. Advisory: no verdict reads it.
 */
import {
  HOST_SENSOR_PLANES,
  type HostSensorPlane,
  type HostSensorPlaneHealth,
  type RunSensorHealth,
} from '../../shared/coverage-summary.ts'
import type { HostSensorDigest } from '../core/ports/host-sensor-digest.ts'
import { COUNTERS_CHECKPOINT_EVENT } from '../engine/coding-swarm/seam-counters-checkpoint.ts'
import { runEventsOfKinds } from '../storage/repos/run-coverage-reads.ts'
import { FACT_LOG_UNBOUND } from '../verify/coding-prove/prove-host-ports.ts'
import type { OobSensorOutcome } from '../verify/coding-prove/prove-host-sensor-digest.ts'
import { STATEMENT_PROBE_UNJOURNALED_COUNTER } from '../verify/coding-prove/prove-statement-probe.ts'

/** The `trigger` of the counters a closed session leaves (`run-closing-counters.ts`). */
export const SESSION_CLOSE_TRIGGER = 'session_close'

export type Counters = Readonly<Record<string, number>>

/** What a round counts of each sensor (`countHostSensors`; the statement journal's own read counts itself). */
interface SensorOutcome {
  readonly oob: OobSensorOutcome
  readonly browser_exec: HostSensorDigest['browserExec']['kind']
  readonly fs_sentinel: HostSensorDigest['fsSentinel']['kind']
  readonly db_diff: HostSensorDigest['dbDiff']['kind']
  readonly statement_journal: 'read' | 'unavailable'
}
const sensed = <P extends HostSensorPlane>(plane: P, outcome: SensorOutcome[P]): string =>
  `coding_prove.sensors.${plane}.${outcome}`

/** The counters that speak for one sensor. */
interface PlaneCounters {
  /** The run's port for the sensor was bound. */
  readonly bound: readonly string[]
  /** A proof armed the sensor. */
  readonly exercised: readonly string[]
  /** The sensor gave a reading that shows it works. */
  readonly hits: readonly string[]
  /** A proof needed the sensor and got no reading. */
  readonly unavailable: readonly string[]
}

const OOB_HITS = [sensed('oob', 'landed'), sensed('oob', 'landed_unattributed')]
const BROWSER_HITS = [sensed('browser_exec', 'fired')]
const FS_HITS = [
  sensed('fs_sentinel', 'disclosed'),
  sensed('fs_sentinel', 'landed'),
  sensed('fs_sentinel', 'unexpected_entry'),
]
const JOURNAL_HITS = [sensed('statement_journal', 'read')]
const JOURNAL_UNAVAILABLE = [
  sensed('statement_journal', 'unavailable'),
  STATEMENT_PROBE_UNJOURNALED_COUNTER,
]
/** Every read of a write's row bracket, by when it was taken (`captureRoundDbSnapshot` counts each). */
const DB_READS = [
  's0PreControl',
  's1PreProbe',
  's2PostProbe',
  's3Persist',
  's4PeerPost',
  's5PeerPersist',
  's6PeerRepeat',
] as const

const PLANE_COUNTERS: Readonly<Record<HostSensorPlane, PlaneCounters>> = {
  oob: {
    bound: [],
    exercised: [sensed('oob', 'minted_silent'), ...OOB_HITS],
    hits: OOB_HITS,
    unavailable: ['verify_backend_unavailable', FACT_LOG_UNBOUND].map(
      code => `coding_prove.rejected.${code}`,
    ),
  },
  browser_exec: {
    bound: [],
    exercised: [
      sensed('browser_exec', 'unobserved'),
      sensed('browser_exec', 'minted_silent'),
      ...BROWSER_HITS,
    ],
    hits: BROWSER_HITS,
    unavailable: ['coding_prove.rejected.browser_unavailable'],
  },
  fs_sentinel: {
    bound: ['mounted_lab', 'mounted_lab_read_only', 'host_local_tmp'].map(
      kind => `kernel.fs_sentinel_${kind}`,
    ),
    exercised: [sensed('fs_sentinel', 'planted'), ...FS_HITS],
    hits: FS_HITS,
    unavailable: ['coding_prove.fs_sentinel.unavailable_refused'],
  },
  db_diff: {
    bound: ['kernel.db_snapshot_bound'],
    exercised: ['coding_prove.db_row_bracket.opened'],
    // A whole read that shows no change is a working sensor too.
    hits: [
      sensed('db_diff', 'mutated'),
      sensed('db_diff', 'mutated_unattributed'),
      sensed('db_diff', 'no_mutation'),
      sensed('db_diff', 'bracket_unchanged'),
    ],
    // Not the digest's own `unavailable.<reason>`: these name each failed read itself, one by one.
    unavailable: DB_READS.flatMap(phase =>
      ['truncated', 'refused'].map(kind => `coding_prove.db_row_snapshot.${phase}.${kind}`),
    ),
  },
  statement_journal: {
    bound: ['kernel.statement_journal_bound'],
    exercised: [...JOURNAL_HITS, ...JOURNAL_UNAVAILABLE],
    hits: JOURNAL_HITS,
    unavailable: JOURNAL_UNAVAILABLE,
  },
}

/** The health of every sensor by a run's engine counters (pure). `null`: the run left none. */
export function buildRunSensorHealth(counters: Counters | null): RunSensorHealth {
  if (counters === null) return { kind: 'not_recorded' }
  const total = (names: readonly string[]): number =>
    names.reduce((n, name) => n + (counters[name] ?? 0), 0)
  const healthOf = (plane: HostSensorPlane): HostSensorPlaneHealth => {
    const names = PLANE_COUNTERS[plane]
    const exercised = total(names.exercised)
    const hits = total(names.hits)
    const unavailable = total(names.unavailable)
    const provisioned = total(names.bound) > 0 || exercised > 0
    const isSilent = exercised > 0 && hits === 0
    return {
      provisioned,
      hits,
      unavailable,
      degraded: provisioned && (unavailable > 0 || isSilent),
    }
  }
  const planes = {
    oob: healthOf('oob'),
    browser_exec: healthOf('browser_exec'),
    fs_sentinel: healthOf('fs_sentinel'),
    db_diff: healthOf('db_diff'),
    statement_journal: healthOf('statement_journal'),
  }
  return {
    kind: 'recorded',
    planes,
    degradedPlanes: HOST_SENSOR_PLANES.filter(p => planes[p].degraded),
  }
}

/** Every run event that holds the engine counters of its session so far. */
export const COUNTER_EVENTS = [
  COUNTERS_CHECKPOINT_EVENT,
  'v9.option7.completed',
  'v9.option7.failed',
] as const

/** The numeric counters of one event; `null`: it holds none (an engine that failed before it had any). */
export function countersIn(detail: Readonly<Record<string, unknown>>): Counters | null {
  const raw = detail.engineCounters
  if (typeof raw !== 'object' || raw === null) return null
  const numeric = Object.entries(raw).filter(
    (e): e is [string, number] => typeof e[1] === 'number' && Number.isFinite(e[1]),
  )
  return numeric.length === 0 ? null : Object.fromEntries(numeric)
}

/**
 * The run's engine counters over all its sessions; `null`: no event holds any. Each event holds its session's totals so far,
 * so the last one of a session speaks for it. A terminal event ends a session; a killed one ends where the next begins.
 */
function runEngineCounters(
  db: Parameters<typeof runEventsOfKinds>[0],
  runId: string,
): Counters | null {
  const sessions: Counters[] = []
  let current: Counters | null = null
  const endSession = (): void => {
    if (current !== null) sessions.push(current)
    current = null
  }
  for (const { kind, detail } of runEventsOfKinds(db, runId, COUNTER_EVENTS)) {
    // Totals its session already reported, written again beside the close's own counts (`run-closing-counters.ts`).
    if (detail.trigger === SESSION_CLOSE_TRIGGER) continue
    const isCheckpoint = kind === COUNTERS_CHECKPOINT_EVENT
    if (isCheckpoint && detail.seq === 1) endSession()
    current = countersIn(detail) ?? current
    if (!isCheckpoint) endSession()
  }
  endSession()
  if (sessions.length === 0) return null
  const totals = new Map<string, number>()
  for (const counters of sessions)
    for (const [name, n] of Object.entries(counters)) totals.set(name, (totals.get(name) ?? 0) + n)
  return Object.fromEntries(totals)
}

/** The sensor health of a run, from its stored events. A store that cannot be read throws, and the caller records it. */
export const collectRunSensorHealth = (
  db: Parameters<typeof runEventsOfKinds>[0],
  runId: string,
): RunSensorHealth => buildRunSensorHealth(runEngineCounters(db, runId))

/** One line that names every degraded sensor; `null`: there is none to name. */
export function formatSensorHealth(health: RunSensorHealth): string | null {
  if (health.kind === 'not_recorded' || health.degradedPlanes.length === 0) return null
  const named = health.degradedPlanes.map(plane => {
    const { hits, unavailable } = health.planes[plane]
    return `${plane} (hits=${hits}, unavailable=${unavailable})`
  })
  return `SENSORS DEGRADED: ${named.join(', ')}`
}

/** Say on the run's events and on the log which sensors were degraded; says nothing of a healthy run. */
export function reportDegradedSensors(
  storage: {
    event(runId: string, kind: string, message: string, detail: Record<string, unknown>): unknown
  },
  runId: string,
  health: RunSensorHealth,
): void {
  const line = formatSensorHealth(health)
  if (line === null) return
  console.warn(`[run-session] ${line}`)
  storage.event(runId, 'run.sensor_health.degraded', line, { sensorHealth: health })
}
