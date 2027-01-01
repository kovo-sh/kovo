/**
 * The effect half of an inline-key webhook proof. The receiver's own answer proves nothing (c60-d967993090), so a
 * confirming transcript also reads its delivery list twice with one request: between the refused control and the probe it
 * lacks the delivery id (c60-d506055caf: a log may list the refused control), and after the probe it returns that id
 * beside another field of the delivery. This adds the two reads to a recorded transcript, for a receiver that did store
 * what it accepted.
 */
import type { RecordedStep } from '../../src/server/kernel/causal/adapters/webhook-readback-bound.ts'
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
 * `entries` with the two reads, in host order: the baseline directly after the last control before the accepted probe (the
 * last recorded one), the readback after everything. A transcript with no host clock gets one 20 ms span per `seq`, the
 * baseline 10 ms after the control; one that records any clock keeps exactly the clocks it has.
 */
export function withDeliveryReadback<E extends RecordedEntry>(
  entries: readonly E[],
  stored: StoredDelivery,
): E[] {
  const seqs = entries.map((e, i) => e.seq ?? i)
  const [first, last] = [Math.min(...seqs), Math.max(...seqs)]
  const probeAt = entries.findLastIndex(e => e.step.arm === 'probe')
  const controlAt = entries.findLastIndex((e, i) => i < probeAt && e.step.arm === 'control')
  /** Where the baseline goes: after this entry (`-1`: before every entry, when no control precedes the probe). */
  const afterSeq = controlAt < 0 ? first - 1 : seqs[controlAt]!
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
    const seq = seqs[i]! - first + (seqs[i]! > afterSeq ? 2 : 1)
    return { ...e, ...clock, seq, step }
  })
  const stamps = clocked.flatMap(e => [e.startedAt ?? BASE_TS, e.endedAt ?? BASE_TS])
  const baselineAt =
    controlAt < 0 ? Math.min(...stamps) - 1000 : (clocked[controlAt]!.endedAt ?? BASE_TS) + 10
  const model = entries.find(e => e.step.arm === 'probe') ?? entries[0]!
  const read = (id: string, seq: number, startedAt: number, rows: readonly StoredDelivery[]): E => {
    const clock = { startedAt, endedAt: startedAt + 10 }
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
    ...clocked.slice(0, controlAt + 1),
    read(DELIVERY_BASELINE_ID, afterSeq - first + 2, baselineAt, []),
    ...clocked.slice(controlAt + 1),
    read(DELIVERY_READBACK_ID, last - first + 3, Math.max(...stamps) + 1000, [stored]),
  ]
}

interface RecordedSpan {
  readonly arm: string
  readonly method: string
  readonly startedAtOffsetMs?: number
  readonly endedAtOffsetMs?: number
}

/**
 * A recorded case whose list reads before the control run between the control and the probe instead: the same exchanges
 * on the same host spans, reordered, so what those reads served is the only thing left to judge.
 */
export function withBaselinesAfterControl<E extends RecordedSpan>(exchanges: readonly E[]): E[] {
  const controlAt = exchanges.findIndex(ex => ex.arm === 'control' && ex.method === 'POST')
  const before = exchanges.slice(0, controlAt)
  const reads = before.filter(ex => ex.method === 'GET')
  const moved = [
    ...before.filter(ex => ex.method !== 'GET'),
    exchanges[controlAt]!,
    ...reads,
    ...exchanges.slice(controlAt + 1),
  ]
  return moved.map((ex, i) => {
    const { startedAtOffsetMs, endedAtOffsetMs } = exchanges[i]!
    return { ...ex, startedAtOffsetMs, endedAtOffsetMs }
  })
}

/** `cited` with the two reads of {@link withDeliveryReadback}. */
export const citingReadback = (cited: readonly string[]): string[] => [
  DELIVERY_BASELINE_ID,
  ...cited,
  DELIVERY_READBACK_ID,
]

/** `steps` as one receipt cites them all, with no other delivery to the hook recorded beside them. */
export const citedSteps = (steps: readonly ImpactStep[]): RecordedStep[] =>
  steps.map(step => ({
    ...{ step, cited: true, followsEveryDelivery: true, wireAuthCustody: null },
    isProbeDelivery: step.arm === 'probe',
  }))
