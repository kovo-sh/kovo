/**
 * BH72-CONSERVED-BALANCE-WRITER-WINDOWS: host order, host wall-clock windows and the measurement-window writer veto
 * of a conserved_balance receipt. A balance delta between two readbacks is attributable to the cited writers only when
 * no other state-changing exchange in the host transcript lies inside that window, by host order or by wall clock
 * (host `seq` is completion-ordered, so a concurrent write can straddle the window). The veto is the shared
 * readback-custody primitive `windowMutation` (timed, fail closed).
 */
import {
  type ProtocolExchange,
  spanPrecedes,
  windowMutation,
} from '../oracles/protocol-state-helpers.ts'

interface TimedEntry {
  readonly exchangeId: string
  readonly seq?: number
  readonly startedAt?: number
  readonly endedAt?: number
  readonly durationMs?: number
  readonly step: { readonly durationMs?: number; readonly status: number | null }
}

export function entryHostOrder(
  entry: TimedEntry,
  transcriptOrder: ReadonlyMap<string, number>,
): number {
  if (typeof entry.seq === 'number' && Number.isFinite(entry.seq)) return entry.seq
  return transcriptOrder.get(entry.exchangeId) ?? 0
}

/** Host order, with host `startedAt` breaking ties. */
export const byHostOrder =
  (transcriptOrder: ReadonlyMap<string, number>) =>
  (a: TimedEntry, b: TimedEntry): number =>
    entryHostOrder(a, transcriptOrder) - entryHostOrder(b, transcriptOrder) ||
    (typeof a.startedAt === 'number' ? a.startedAt : 0) -
      (typeof b.startedAt === 'number' ? b.startedAt : 0)

export function entryWindow(entry: TimedEntry): { start: number; end: number } | null {
  if (typeof entry.startedAt !== 'number' || !Number.isFinite(entry.startedAt)) return null
  const start = entry.startedAt
  const end =
    typeof entry.endedAt === 'number' && Number.isFinite(entry.endedAt)
      ? Math.max(start, entry.endedAt)
      : start + Math.max(0, entry.durationMs ?? entry.step.durationMs ?? 0)
  return { start, end }
}

/**
 * recall-64a60a3a8b: cited writers whose effect an earlier measured window already read back before `open` was sent (a
 * `202` serial control that runs before the burst). Only the sole writer of its window qualifies: the receipt rejects
 * unless that window's delta covers the serial debit, and every window is vetoed for uncited writers, so the delta is
 * this writer's own effect. A window with several writers reads back an aggregate, where one may still be queued (two
 * `202` burst debits, one applied), so its unsettled writers stay pending.
 */
function readBackBefore(
  measured: ReadonlyArray<readonly ProtocolExchange[]>,
  open: ProtocolExchange,
): readonly ProtocolExchange[] {
  return measured.flatMap(arms => {
    const [before, writer, after] = arms
    if (arms.length !== 3 || !before || !writer || !after) return []
    const readBack = spanPrecedes(before, writer) && spanPrecedes(writer, after)
    return readBack && spanPrecedes(after, open) ? [writer] : []
  })
}

/**
 * First exchange id that writes inside a measurement window, else `null`. Each window lists its cited arms; the first
 * and last arms are the boundary readbacks. `writes` classifies every transcript entry (anything not a recognized read
 * writes); its recorded wire status tells a settled earlier write from an unsettled one (`202` / unanswered) that may
 * still land in the window. An unsettled cited writer that is the sole writer of an earlier window is no pending writer
 * of a later one once that window closed ({@link readBackBefore}). Returns `'missing_transcript'` when host timing cannot exclude a straddling writer.
 */
export function conservedWindowWriter<E extends TimedEntry>(
  entries: Iterable<E>,
  transcriptOrder: ReadonlyMap<string, number>,
  origin: string,
  writes: (entry: E) => boolean,
  windows: ReadonlyArray<readonly E[]>,
): string | null {
  const ranked = [...entries].sort(byHostOrder(transcriptOrder))
  const projected = new Map<string, ProtocolExchange>(
    ranked.map((entry, seq) => {
      const w = entryWindow(entry)
      const method = writes(entry) ? 'POST' : 'GET'
      const ex = {
        exchangeId: entry.exchangeId,
        seq,
        origin,
        method,
        pathAndQuery: '/',
        status: entry.step.status,
      }
      return [entry.exchangeId, { ...ex, startedAtMs: w?.start ?? null, endedAtMs: w?.end ?? null }]
    }),
  )
  const transcript = [...projected.values()]
  const measured = windows.map(arms => arms.map(entry => projected.get(entry.exchangeId)!))
  for (const arms of measured) {
    const [open, close] = [arms[0]!, arms[arms.length - 1]!]
    const cited = [...arms, ...readBackBefore(measured, open)]
    const hit = windowMutation(transcript, cited, open, close, true)
    if (hit) return hit === 'missing_transcript' ? hit : hit.exchangeId
  }
  return null
}
