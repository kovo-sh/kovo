/**
 * The effect half of an inline-key webhook proof. The receiver's own answer proves nothing (c60-d967993090), so a
 * confirming transcript also reads its delivery list twice with one request: before the deliveries it lacks the delivery
 * id, and after them it returns that id beside another field of the delivery. This puts the two reads around a recorded
 * transcript, for a receiver that did store what it accepted.
 */
import type { ImpactStep } from '../../src/server/oracle-invariants.ts'

const BASE_TS = 1_700_000_000_000
const LIST = '/hooks/deliveries'
export const DELIVERY_BASELINE_ID = 'delivery_baseline'
export const DELIVERY_READBACK_ID = 'delivery_readback'

interface RecordedEntry {
  readonly exchangeId: string
  readonly seq?: number | undefined
  readonly origin?: string | null | undefined
  readonly startedAt?: number | undefined
  readonly endedAt?: number | undefined
  readonly step: ImpactStep
}
/** What the receiver holds after the delivery: its id field and one more of its fields. */
export type StoredDelivery = Readonly<Record<string, string>>

/**
 * `entries` between the two reads, in host order. A transcript with no host clock gets one 20 ms span per `seq`; one that
 * records any clock keeps exactly the clocks it has.
 */
export function withDeliveryReadback<E extends RecordedEntry>(
  entries: readonly E[],
  stored: StoredDelivery,
): E[] {
  const seqs = entries.map((e, i) => e.seq ?? i)
  const [first, last] = [Math.min(...seqs), Math.max(...seqs)]
  const unclocked = entries.every(e => e.startedAt === undefined && e.endedAt === undefined)
  const clockAt = (rank: number) => ({
    startedAt: BASE_TS + rank * 100,
    endedAt: BASE_TS + rank * 100 + 20,
  })
  const clocked = entries.map((e, i): E => {
    const clock = unclocked
      ? clockAt(seqs[i]! - first)
      : { startedAt: e.startedAt, endedAt: e.endedAt }
    const step = { ...e.step, ...clock, origin: e.origin ?? e.step.origin }
    return { ...e, ...clock, seq: seqs[i]! - first + 2, step }
  })
  const stamps = clocked.flatMap(e => [e.startedAt ?? BASE_TS, e.endedAt ?? BASE_TS])
  const model = entries.find(e => e.step.arm === 'probe') ?? entries[0]!
  const read = (id: string, seq: number, startedAt: number, rows: readonly StoredDelivery[]): E => {
    const clock = { startedAt, endedAt: startedAt + 20 }
    const json = { deliveries: rows }
    const step: ImpactStep = {
      ...{ id, arm: 'setup', method: 'GET', route: LIST, pathAndQuery: LIST, status: 200 },
      ...{ actor: model.step.actor, requestHeaders: {}, requestBody: '' },
      ...{ json, body: JSON.stringify(json), origin: model.origin ?? model.step.origin },
      responseHeaders: { 'content-type': 'application/json' },
      ...clock,
    }
    return { exchangeId: id, seq, origin: model.origin, ...clock, step } as unknown as E
  }
  return [
    read(DELIVERY_BASELINE_ID, 1, Math.min(...stamps) - 1000, []),
    ...clocked,
    read(DELIVERY_READBACK_ID, last - first + 3, Math.max(...stamps) + 1000, [stored]),
  ]
}

/** `cited` with the two reads of {@link withDeliveryReadback}. */
export const citingReadback = (cited: readonly string[]): string[] => [
  DELIVERY_BASELINE_ID,
  ...cited,
  DELIVERY_READBACK_ID,
]
