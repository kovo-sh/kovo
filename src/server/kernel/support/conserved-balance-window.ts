/**
 * BH72-CONSERVED-BALANCE-WRITER-WINDOWS: host order, host wall-clock windows and the measurement-window writer veto
 * of a conserved_balance receipt. A balance delta between two readbacks is attributable to the cited writers only when
 * no other state-changing exchange in the host transcript lies inside that window, by host order or by wall clock
 * (host `seq` is completion-ordered, so a concurrent write can straddle the window). The veto is the shared
 * readback-custody primitive `windowMutation` (timed, fail closed).
 */
import { type ProtocolExchange, windowMutation } from '../oracles/protocol-state-helpers.ts'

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
 * First exchange id that writes inside a measurement window, else `null`. Each window lists its cited arms; the first
 * and last arms are the boundary readbacks. `writes` classifies every transcript entry (anything not a recognized read
 * writes); its recorded wire status tells a settled earlier write from an unsettled one (`202` / unanswered) that may
 * still land in the window. Returns `'missing_transcript'` when host timing cannot exclude a straddling writer.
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
  for (const arms of windows) {
    const cited = arms.map(entry => projected.get(entry.exchangeId)!)
    const hit = windowMutation(transcript, cited, cited[0]!, cited[cited.length - 1]!, true)
    if (hit) return hit === 'missing_transcript' ? hit : hit.exchangeId
  }
  return null
}
