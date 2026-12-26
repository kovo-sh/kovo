/**
 * pmr-74ac45c0b4b6: supplemental DAG edge inference (`hydrate-7.ts` `findEm`) orders a capability-emitting exchange
 * against its consumer through `hostBefore`. An exchange `HostPoint` is the host entry itself (its required `step`
 * carries the host clock span), never a synthesized `{ exchangeId, timestampMs }` that drops the span: such a point
 * reads as unstamped and never orders against a stamped consumer, so every exchange-emitted `value_binding` /
 * `derived_crypto_binding` edge was silently lost on spanned (production) transcripts.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  inferSupplementalHostCausalEdges,
  type HydratableEntry,
} from '../src/server/v8-oracle-hydrate.ts'
import { LEGACY_UNSTAMPED } from './helpers/session-custody.ts'

const ORIGIN = 'https://api.example.test'
const CAP = 'cap:hop_1:span_cap'

/** A probe exchange whose host clock span sits on its step, as production probe steps record it. */
function spanned(
  id: string,
  seq: number,
  start: number,
  end: number,
  extra: Partial<HydratableEntry> = {},
): HydratableEntry {
  // The hydratable step type omits the probe step's host clock fields; production steps carry them (ImpactStep).
  const hostClock = { startedAt: start, endedAt: end }
  return {
    exchangeId: id,
    origin: ORIGIN,
    seq,
    timestampMs: start,
    step: {
      arm: 'probe',
      method: 'GET',
      status: 200,
      pathAndQuery: `/api/v1/${id}`,
      actor: { handle: 'member_a' },
      ...hostClock,
    },
    ...extra,
  }
}

const helpers = {
  collectDigests: () => new Set<string>(),
  normRouteFam: (p: string | null | undefined) => (p ?? '').split('?')[0] ?? '',
  sameCredIdentity: () => true,
  probeActorOf: (e: HydratableEntry) => e.step.actor?.handle ?? null,
  isLoginCap: () => false,
  custodyOf: LEGACY_UNSTAMPED,
}

const infer = (emitter: HydratableEntry, consumer: HydratableEntry) =>
  inferSupplementalHostCausalEdges(
    {
      hops: [
        { hopId: 'hop_1', exchangeIds: [emitter.exchangeId], oobEventIds: [], browserTraceIds: [] },
        {
          hopId: 'hop_2',
          exchangeIds: [consumer.exchangeId],
          oobEventIds: [],
          browserTraceIds: [],
        },
      ],
      causalEdges: [],
      terminalImpact: {
        terminalHopId: 'hop_2',
        preChainControlExchangeIds: [],
        postChainReadbackExchangeIds: [],
      },
    },
    { entries: [emitter, consumer] },
    helpers,
  ).extraInferredEdges

test('an exchange emitter that completed before its spanned consumer was sent infers value_binding', () => {
  const emitter = spanned('mint', 1, 1000, 1050, { emittedCapabilities: [CAP] })
  const consumer = spanned('use', 2, 1100, 1200, { consumedCapabilities: [CAP] })
  const edges = infer(emitter, consumer)
  assert.deepEqual(
    edges.map(e => [e.kind, e.fromHopId, e.toHopId, e.sourceExchangeId, e.targetExchangeId]),
    [['value_binding', 'hop_1', 'hop_2', 'mint', 'use']],
  )
})

test('an exchange emitter still in flight when its consumer was sent infers no edge', () => {
  const emitter = spanned('mint', 1, 1000, 1150, { emittedCapabilities: [CAP] })
  const consumer = spanned('use', 2, 1100, 1200, { consumedCapabilities: [CAP] })
  assert.deepEqual(infer(emitter, consumer), [])
})
