/**
 * merge-train-e2l: the merge train's enqueue-to-land (e2l) SLO and its measured value.
 *
 * SLO (Will 12-19, merge-ops-e2l-slo-15-30): median <= 15 min, slowest tenth (p90) <= 30 min. The monitors
 * (merge-train-critpath.mts) report against both. Dispatch backpressure (merge-train-pressure.mts) does NOT park on
 * this lagging window (PRESSURE-FRESH-STATS a: a flushed jam kept it over target for up to an hour with nothing
 * queued); it parks on the live oldest queued wait (merge-train-queue-wait.mts) and only prints the median here.
 *
 * Measured samples = the enqueue-to-land minutes of the normal-priority tickets of `merge-train-queue.json` that
 * landed in the last 60 min. A ticket's landing is its settle `updatedAt` (state `landed`); its enqueue is the LATEST
 * of `enqueuedAt` and every `requeues[].at` (a re-queued ticket measures from its latest re-queue). A landed ticket in
 * the window with an unparseable or out-of-order stamp is excluded and counted, never guessed.
 */
import { entryPriority } from './merge-train-priority.mts'

/** Enqueue-to-land median target (Will 12-19 SLO, reported by the monitors). */
export const E2L_MEDIAN_TARGET_MS = 15 * 60_000
/** Enqueue-to-land slowest-10% (p90) target (Will 12-19 SLO): the monitors' p90 line. */
export const E2L_SLOWEST_10PCT_TARGET_MS = 30 * 60_000
/** The measurement window: normal-priority tickets that landed in the last 60 min. */
const E2L_SAMPLE_WINDOW_MS = 60 * 60_000

export interface NormalE2l {
  /** Enqueue-to-land minutes of each normal-priority ticket landed in the window (unsorted). */
  readonly samplesMin: readonly number[]
  /** Landed tickets in the window with an unparseable or out-of-order enqueue / landing stamp. */
  readonly excluded: number
}

const isoMs = (v: unknown): number => (typeof v === 'string' ? Date.parse(v) : Number.NaN)
const round1 = (n: number): number => Math.round(n * 10) / 10

/** The ticket's latest enqueue: max(`enqueuedAt`, every `requeues[].at`); NaN if any stamp is unparseable. */
export function latestEnqueueMs(e: Record<string, unknown>): number {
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

/** Nearest-rank median of the measured samples (null: no sample); `status` telemetry, never a parking trigger. */
export function e2lMedianMin(e: NormalE2l): number | null {
  if (e.samplesMin.length === 0) return null
  const s = [...e.samplesMin].sort((a, b) => a - b)
  return round1(s[Math.ceil(s.length * 0.5) - 1]!)
}
