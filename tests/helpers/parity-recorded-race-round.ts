/**
 * A recorded `conserved_balance` race round on the surviving `economic_conservation` oracle (LKD W0f): the ports of the
 * legacy receipt's economic-reader pins (a readback on another wallet, an uncited writer inside the read window).
 *
 * The legacy receipt accepted a burst of N writes beside ONE serial write; the oracle wants two equal workloads from one
 * starting value. So a recorded round, confirming or not, never gets past the oracle's workload gates, and a rejection
 * there proves nothing about an FP. {@link READER_GATES} are the gates ahead of them, which every recorded TP round
 * clears (asserted by `tests/kernel-parity-pin.test.ts`): only a rejection at one of those is the round's own defect.
 */
import {
  evaluateEconomicConservation,
  type ConservationRejectCode,
} from '../../src/server/kernel/oracles/conservation.ts'
import type { WitnessedWireExchange } from '../../src/server/kernel/wire-leaves.ts'
import { brandWitnessed } from './parity-universal-impact-pin.ts'

interface RecordedRaceCase {
  readonly personas: readonly {
    readonly handle: string
    readonly tenant: string
    readonly headerName: string
    readonly headerValue: string
  }[]
  readonly exchanges: readonly {
    readonly id: string
    readonly method: string
    readonly pathAndQuery: string
    readonly persona: string | null
    readonly status: number
    readonly responseHeaders: Readonly<Record<string, string>>
    readonly body: string
    readonly requestJson?: unknown
    readonly requestHeaders?: Readonly<Record<string, string>>
    readonly originOverride?: string
    readonly startedAtOffsetMs?: number
    readonly endedAtOffsetMs?: number
    /** The round role the race runner recorded (`baseline_read`, `burst_mutation_1`, ...). */
    readonly evidenceRole?: string
  }[]
  readonly proofReceipt?: { readonly conservedBalance?: unknown }
}

const READER_GATES: ReadonlySet<string> = new Set<
  ConservationRejectCode | 'burst_mutation_outside_read_window'
>([
  'burst_mutation_outside_read_window',
  'intervening_mutations_not_excluded',
  'read_surface_mismatch',
])
export const isReaderGate = (code: string): boolean => READER_GATES.has(code)

/** The oracle's verdict on the round, or `null` when it records no serial read pair (the oracle requires one). */
export function judgeRecordedRaceRound(c: RecordedRaceCase, origin: string) {
  const personas = new Map(c.personas.map(p => [p.handle, p]))
  const clock = (ms: number | undefined): number => (ms ?? 0) + 1
  const byLanding = c.exchanges.toSorted(
    (a, b) => clock(a.endedAtOffsetMs) - clock(b.endedAtOffsetMs),
  )
  const sealed = c.exchanges.map(e => {
    const p = personas.get(e.persona ?? '')
    const exchange = brandWitnessed({
      witness: e.id,
      seq: byLanding.indexOf(e) + 1,
      sentOrder: clock(e.startedAtOffsetMs),
      doneOrder: clock(e.endedAtOffsetMs),
      origin: e.originOverride ?? origin,
      method: e.method,
      path: e.pathAndQuery,
      principal: p?.handle ?? null,
      tenant: p?.tenant ?? null,
      credentialFingerprint: p ? `fp-${p.handle}` : null,
      status: e.status,
      requestHeaders: {
        ...(p ? { [p.headerName]: p.headerValue } : {}),
        ...(e.requestJson === undefined ? {} : { 'content-type': 'application/json' }),
        ...e.requestHeaders,
      },
      requestBody: e.requestJson === undefined ? '' : JSON.stringify(e.requestJson),
      responseHeaders: e.responseHeaders,
      responseBody: e.body,
    }) as unknown as WitnessedWireExchange
    return { role: e.evidenceRole ?? '', exchange }
  })
  const armsOf = (role: string) => sealed.filter(x => x.role.startsWith(role)).map(x => x.exchange)
  const [burstBefore] = armsOf('baseline_read')
  const [burstAfter] = armsOf('post_burst_read')
  const [serialBefore] = armsOf('serial_pre_read')
  const [serialAfter] = armsOf('serial_post_read')
  if (!burstBefore || !burstAfter || !serialBefore || !serialAfter) return null
  const burst = armsOf('burst_mutation')
  const balance = c.proofReceipt?.conservedBalance as { readonly balanceField?: string } | undefined
  return evaluateEconomicConservation({
    leafPath: `json:$.${balance?.balanceField ?? 'balance'}`,
    // The recorded transcript, not a bare assertion, carries the uncited writers.
    zeroInterveningMutations: true,
    serialTwin: { before: serialBefore, mutations: armsOf('serial_mutation'), after: serialAfter },
    concurrentBurst: {
      before: burstBefore,
      mutations: burst,
      after: burstAfter,
      concurrency: burst.length,
    },
    transcript: sealed.map(x => x.exchange),
  })
}
