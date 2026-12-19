/**
 * merge-train-e2l: the merge train's enqueue-to-land (e2l) SLO and its measured value (PRESSURE-PARK-PREDICTOR a).
 *
 * SLO (Will 12-19, merge-ops-e2l-slo-15-30): median <= 15 min, slowest tenth (p90) <= 30 min. The monitors
 * (merge-train-critpath.mts) report against both; dispatch backpressure (merge-train-pressure.mts) parks a new run
 * only while the measured p90 is over the 30 min target.
 *
 * Measured p90 = nearest-rank 90th percentile of the enqueue-to-land minutes of the normal-priority tickets of
 * `merge-train-queue.json` that landed in the last 60 min. A ticket's landing is its settle `updatedAt` (state
 * `landed`); its enqueue is the LATEST of `enqueuedAt` and every `requeues[].at` (a re-queued ticket measures from its
 * latest re-queue). A landed ticket in the window with an unparseable or out-of-order stamp is excluded and counted,
 * never guessed.
 *
 * Prediction (one union, `assertNever` over its kinds):
 *   - `measured`: >= 3 samples; over target iff p90 > 30 min.
 *   - fewer samples: the backlog signal decides, and only for a stalled train: `stalled` (live tickets ahead and no
 *     landing for 20 min) is over target; any other state (`sparse`: the train is moving or idle) admits.
 */
import { entryPriority } from './merge-train-priority.mts'

/** Enqueue-to-land median target (Will 12-19 SLO, reported by the monitors). */
export const E2L_MEDIAN_TARGET_MS = 15 * 60_000
/** Enqueue-to-land slowest-10% (p90) target (Will 12-19 SLO): the monitors' p90 line and the backpressure threshold. */
export const E2L_SLOWEST_10PCT_TARGET_MS = 30 * 60_000
/** The measurement window: normal-priority tickets that landed in the last 60 min. */
const E2L_SAMPLE_WINDOW_MS = 60 * 60_000
/** Fewer normal landings in the window than this: no measured p90 (the stall fallback decides). */
const E2L_MIN_SAMPLES = 3
/** A train with live tickets and no landing for this long is stalled. */
const TRAIN_STALL_MS = 20 * 60_000

export type Prediction =
  | { readonly kind: 'measured'; readonly p90Min: number; readonly samples: number }
  /** Too few samples, live tickets ahead, no landing for TRAIN_STALL_MS (null: no landing on record). */
  | {
      readonly kind: 'stalled'
      readonly samples: number
      readonly backlog: number
      readonly lastLandingAgoMin: number | null
    }
  /** Too few samples and the train is moving (a recent landing) or idle (no live ticket ahead). */
  | {
      readonly kind: 'sparse'
      readonly samples: number
      readonly backlog: number
      readonly lastLandingAgoMin: number | null
    }

export interface NormalE2l {
  /** Enqueue-to-land minutes of each normal-priority ticket landed in the window (unsorted). */
  readonly samplesMin: readonly number[]
  /** Landed tickets in the window with an unparseable or out-of-order enqueue / landing stamp. */
  readonly excluded: number
}

const isoMs = (v: unknown): number => (typeof v === 'string' ? Date.parse(v) : Number.NaN)
const round1 = (n: number): number => Math.round(n * 10) / 10

/** The ticket's latest enqueue: max(`enqueuedAt`, every `requeues[].at`); NaN if any stamp is unparseable. */
function latestEnqueueMs(e: Record<string, unknown>): number {
  const rows = Array.isArray(e.requeues) ? (e.requeues as { at?: unknown }[]) : []
  return Math.max(isoMs(e.enqueuedAt), ...rows.map(r => isoMs(r?.at)))
}

/** Enqueue-to-land of the normal-priority tickets landed in (nowMs - window, nowMs]. Throws on an illegal priority. */
export function measureNormalE2l(entries: readonly unknown[], nowMs: number): NormalE2l {
  const samplesMin: number[] = []
  let excluded = 0
  for (const raw of entries) {
    const e = (raw ?? {}) as Record<string, unknown>
    if (e.state !== 'landed' || entryPriority(e) !== 'normal') continue
    const land = isoMs(e.updatedAt)
    if (!(land > nowMs - E2L_SAMPLE_WINDOW_MS && land <= nowMs)) {
      if (Number.isNaN(land)) excluded++ // a landing with no settle time cannot be placed in any window
      continue
    }
    const enq = latestEnqueueMs(e)
    if (!(enq <= land)) excluded++ // NaN or out of order
    else samplesMin.push((land - enq) / 60_000)
  }
  return { samplesMin, excluded }
}

/** Nearest-rank 90th percentile (null: no sample). */
function p90(xs: readonly number[]): number | null {
  if (xs.length === 0) return null
  const s = [...xs].sort((a, b) => a - b)
  return s[Math.ceil(s.length * 0.9) - 1]!
}

export interface PredictionFacts {
  readonly e2l: NormalE2l
  /** Live (queued / in flight) tickets ahead of the asking run. */
  readonly backlog: number
  /** Newest landing on the landing bus (any priority); null = none on record. */
  readonly lastLandingMs: number | null
  readonly nowMs: number
}

export function predict(f: PredictionFacts): Prediction {
  const samples = f.e2l.samplesMin.length
  const measured = samples >= E2L_MIN_SAMPLES ? p90(f.e2l.samplesMin) : null
  if (measured !== null) return { kind: 'measured', p90Min: round1(measured), samples }
  const agoMs = f.lastLandingMs === null ? null : f.nowMs - f.lastLandingMs
  const lastLandingAgoMin = agoMs === null ? null : round1(agoMs / 60_000)
  const stalled = f.backlog > 0 && (agoMs === null || agoMs >= TRAIN_STALL_MS)
  return { kind: stalled ? 'stalled' : 'sparse', samples, backlog: f.backlog, lastLandingAgoMin }
}

/** Over the 30 min p90 target: park a new non-exempt run. */
export function overTarget(p: Prediction): boolean {
  switch (p.kind) {
    case 'measured':
      return p.p90Min > E2L_SLOWEST_10PCT_TARGET_MS / 60_000
    case 'stalled':
      return true
    case 'sparse':
      return false
    default:
      return assertNever(p)
  }
}

/** The predicted wait printed on a park / admission: the measured p90, else null (no measurement). */
export const predictedWaitMin = (p: Prediction): number | null =>
  p.kind === 'measured' ? p.p90Min : null

function assertNever(x: never): never {
  throw new Error(`unexpected e2l prediction ${JSON.stringify(x)}`)
}
