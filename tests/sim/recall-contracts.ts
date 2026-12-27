/**
 * The recall contract cells: one scenario, one build, one seed, on one of two lanes.
 *
 *   - Virtual: a whole simulated scan (`sim-scan.ts`) of a fault app under its `scenarios/*.ts` faults, or of the forking
 *     records lab (`swarm`): leads, their provers, forked proofs and a Root that asks to finish too early.
 *   - Loopback: the same `scenarios/*.ts` through the real `Execution` over real sockets.
 * The guards no scan reaches have cells of their own (`recall-contracts-seams.ts`), listed with the virtual lane.
 *
 * Every cell is held to the same rule: the vulnerable build confirms, the hardened one never does, no contract trips.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import type { PlannedSynthReply } from '../../scripts/lib/synth-llm/types.ts'
import { createContractScope, withContractScope } from '../../src/server/core/contracts/index.ts'
import { forkedProofOf } from './dst-chaos-shared.ts'
import { SEAM_CELLS } from './recall-contracts-seams.ts'
import { FaultSchedule, type TwinMode } from './sim-loopback-edge.ts'
import {
  type LoopbackScenario,
  loadScenarios,
  PROFILES,
  runLoopbackScenario,
} from './sim-loopback-scenario.ts'
import {
  assertSound,
  COLLECTIONS,
  faultTripsOf,
  proveTenancy,
  REPORT,
  type SimScan,
  type SimScanOptions,
  type SimWorker,
  simulateScan,
  toolCall,
  workerNumberOf,
} from './sim-scan.ts'
import { netError } from './sim-transport.ts'

/** The fault-app scenarios by name; both lanes run them. */
const APP_SCENARIOS = await loadScenarios()
/** The records lab scenario: only the virtual lane has a lab to fork. */
export const SWARM = 'swarm'

const appScenario = (name: string): LoopbackScenario => {
  const found = APP_SCENARIOS.get(name)
  if (found === undefined) throw new Error(`${name} is no fault-app scenario`)
  return found
}

export type Lane = 'virtual' | 'loopback'

/** The scenarios of each lane. */
export const LANES: Readonly<Record<Lane, readonly string[]>> = {
  virtual: [...APP_SCENARIOS.keys(), SWARM, ...SEAM_CELLS.keys()],
  loopback: [...APP_SCENARIOS.keys()],
}

export interface CellId {
  readonly scenario: string
  readonly twin: TwinMode
  readonly seed: number
}

export interface CellOutcome extends CellId {
  readonly lane: Lane
  /** Confirmed rows without their origin, which differs per lane. */
  readonly confirmed: readonly string[]
  /** The id of every contract that tripped, sorted. */
  readonly trips: readonly string[]
  /** Forks the pool handed out. */
  readonly checkouts: number
  /** Model streams the scripted `/v1/responses` socket served whole. */
  readonly sseStreams: number
  /** Hash of the whole schedule: every pick, request and event with its virtual instant (`null`: real time). */
  readonly trace: string | null
  /** The rule the cell broke (`null`: none). */
  readonly failure: string | null
}

/** The kernel leaves this cell's read open for Tier 2: nobody was refused it. */
const isOpenPolicy = ({ scenario, twin }: CellId): boolean =>
  twin === 'vulnerable' && APP_SCENARIOS.get(scenario)?.app.settles === 'effect_policy_open'

/** What the vulnerable build confirms; two seams judge no finding at all, and an open policy is no confirmation. */
const flawsOf = (at: CellId): number => {
  const { scenario, twin } = at
  if (twin === 'hardened' || scenario === 'kv-head-drift' || scenario === 'attach-no-lab-db')
    return 0
  if (isOpenPolicy(at)) return 0
  return scenario === SWARM ? COLLECTIONS.length : 1
}

const withoutOrigin = (row: string): string => row.slice(row.indexOf(' ') + 1)

/** The area of the lead `workerId` holds, read off the board as the product prints it (`undefined`: it holds none). */
const heldArea = (listing: string, workerId: string): string | undefined => {
  const held = listing.split('\n').find(line => line.includes(`claimed by ${workerId}]`))
  return COLLECTIONS.find(area => held?.includes(`GET ${area}/`))
}

/**
 * Every worker reads the board first. One that holds a lead is the prover the host started on it and proves it on a fork;
 * any other is a finder, and the `n`-th finder posts one lead on the `n`-th area.
 */
function swarmWorker(): SimWorker {
  const finders: string[] = []
  const bash = (command: string) => toolCall('board', 'bash', { command })
  return (turn, _area, view): PlannedSynthReply => {
    if (turn === 0) return bash('kovo-board leads')
    if (turn > 1) return REPORT
    const id = `w${workerNumberOf(view)}`
    const held = heldArea(view.results.at(-1)!.output, id)
    if (held !== undefined) return proveTenancy(forkedProofOf(held))
    if (!finders.includes(id)) finders.push(id)
    const area = COLLECTIONS[finders.indexOf(id)]
    assert.ok(area !== undefined, `${id} is a finder too many: ${finders}`)
    const lead = `kovo-board lead ${area} --route 'GET ${area}/:id' --oracle tenancy_canary`
    return bash(`${lead} no owner check on the read`)
  }
}

const LIMITS = { budgetUsd: 5, maxDurationMs: 3_600_000 } as const

const swarmOptions = (seed: number, twin: TwinMode): SimScanOptions => ({
  ...{ ...LIMITS, seed, twin, worker: swarmWorker(), root: 'hasty', virtualDateNow: true },
  fork: { kind: 'forkable' },
  profiles: [{ id: 'lead', fault: () => undefined }],
})

/** A `scenarios/*.ts` file on the virtual lane: its faults land on the same crossings of the same edges. */
const appOptions = (
  { app }: LoopbackScenario,
  schedule: FaultSchedule,
  seed: number,
  twin: TwinMode,
): SimScanOptions => ({
  ...{ ...LIMITS, seed, twin, app: { app, schedule } },
  profiles: PROFILES.map(id => ({ id, fault: () => schedule.cross('model')?.plan })),
  onTargetRequest: ({ route }) => {
    if (schedule.cross('target', route) !== undefined)
      throw netError('ECONNRESET', 'the target reset the connection')
    return undefined
  },
})

/** One cell's findings, or why it has none; the contracts it tripped either way. */
type Observed = Pick<CellOutcome, 'confirmed' | 'trips' | 'checkouts' | 'sseStreams' | 'trace'>

const NOTHING: Observed = { confirmed: [], trips: [], checkouts: 0, sseStreams: 0, trace: null }

const traceOf = (s: SimScan): string =>
  createHash('sha256')
    .update(
      JSON.stringify([
        ...[s.runtime.trace(), s.targetRequests, s.modelRequests, s.confirmedRows],
        ...[s.events.map(e => `${e.atMs} ${e.kind}`), s.contractTrips],
      ]),
    )
    .digest('hex')

async function virtualScan(
  at: CellId,
  onEvent: NonNullable<SimScanOptions['onEvent']>,
): Promise<SimScan> {
  const { scenario, twin, seed } = at
  if (scenario === SWARM) return simulateScan({ ...swarmOptions(seed, twin), onEvent })
  const planned = appScenario(scenario)
  const schedule = new FaultSchedule(planned.faults)
  const scan = await simulateScan({ ...appOptions(planned, schedule, seed, twin), onEvent })
  assert.deepEqual(schedule.missed(), [], 'every planned fault landed')
  return scan
}

const checkedOut = (s: SimScan): number =>
  s.forks?.events.filter(e => e.kind === 'checked_out').length ?? 0

async function observeVirtual(at: CellId, seen: (partial: Observed) => void): Promise<void> {
  const trips = new Set<string>()
  const scan = await virtualScan(at, ({ kind, detail }) => {
    if (kind !== 'contract.violation') return
    trips.add(String(detail['id']))
    seen({ ...NOTHING, trips: [...trips].sort() })
  })
  seen({
    ...{ ...NOTHING, trips: scan.contractTrips, trace: traceOf(scan) },
    ...{ confirmed: scan.confirmedRows.map(withoutOrigin), checkouts: checkedOut(scan) },
  })
  assertSound(scan)
  if (scan.forks === null) return
  scan.forks.target.assertIsolated()
  assert.deepEqual(scan.forks.target.openForks(), [], 'every fork was reaped')
}

async function observeLoopback(at: CellId, seen: (partial: Observed) => void): Promise<void> {
  const run = await runLoopbackScenario(appScenario(at.scenario), at.twin, at.seed)
  const sseStreams = run.model.reduce((n, m) => n + m.sseStreamsCompleted, 0)
  const confirmed = run.confirmedRows.map(withoutOrigin)
  seen({ ...NOTHING, trips: run.contractTrips, confirmed, sseStreams })
  assert.deepEqual(run.missed, [], 'every planned fault landed')
  const { status, topRejected, elapsedMs, eventKinds } = run.result
  const progress = `${status} after ${elapsedMs} ms: ${JSON.stringify(eventKinds)}`
  assert.equal(status, 'complete', progress)
  const refused = `the host refused ${JSON.stringify(topRejected)}`
  assert.equal(confirmed.length, flawsOf(at), `confirmed ${confirmed}; ${refused}`)
  if (isOpenPolicy(at))
    assert.deepEqual(Object.keys(topRejected), ['effect_policy_open|effect_policy_open'], refused)
  const leaks = run.model.reduce((n, m) => n + m.secretLeaksDetected, 0)
  assert.equal(leaks, 0, 'no credential reached the model')
}

async function observeSeam(
  seam: NonNullable<ReturnType<typeof SEAM_CELLS.get>>,
  twin: TwinMode,
  seen: (partial: Observed) => void,
): Promise<void> {
  const scope = createContractScope({ kind: 'enforce', expectDiagnostics: [] })
  const tripped = () =>
    scope
      .trips()
      .map(({ first }) => String(first.id))
      .sort()
  try {
    const confirmed = await withContractScope(scope, () => seam(twin))
    seen({ ...NOTHING, confirmed, trips: tripped() })
  } catch (err) {
    seen({ ...NOTHING, trips: tripped() })
    throw err
  }
}

/** Run one cell and judge it; a cell that breaks its rule says how in `failure`. */
export async function runCell(lane: Lane, at: CellId): Promise<CellOutcome> {
  let observed = NOTHING
  const seen = (partial: Observed): void => void (observed = partial)
  try {
    const seam = SEAM_CELLS.get(at.scenario)
    if (seam !== undefined) await observeSeam(seam, at.twin, seen)
    else await (lane === 'virtual' ? observeVirtual : observeLoopback)(at, seen)
    assert.deepEqual(faultTripsOf(observed.trips), [], 'no contract tripped')
    assert.equal(observed.confirmed.length, flawsOf(at), `confirmed ${observed.confirmed}`)
    return { ...at, lane, ...observed, failure: null }
  } catch (err) {
    return { ...at, lane, ...observed, failure: err instanceof Error ? err.message : String(err) }
  }
}
