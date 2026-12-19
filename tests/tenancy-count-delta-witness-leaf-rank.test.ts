/**
 * @kernel pmr-863adfcef5e3: `evaluateAggregateCountWitness` settles a round in which no candidate integer leaf witnesses
 * the count on the WORST leaf failure, never the first one in JSON key order or reader first-seen order. A refuting
 * leaf reject (`non_unit_step`, `anon_mirrors_count`) is a refutation (retest `fixed`, lead escrow) only when every
 * candidate leaf of every read refutes; one ambiguous candidate (unread, null-step churn, soft delete) keeps the round
 * inconclusive. Corpus twin: `tests/parity/corpus/r305-aggregate-count-key-order-soft-delete-863adfcef5e3-fp.json`.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  evaluateAggregateCountWitness,
  type AggregateCountExchange,
  type AggregateCountPrincipal,
  type AggregateCountStep,
  type AggregateCountWitnessInput,
} from '../src/server/kernel/oracles/tenancy-count-delta-witness.ts'
import { isKernelRefutation } from '../src/server/verify/leads/reject-lattice.ts'

const persona = (id: string): AggregateCountPrincipal => ({
  kind: 'persona',
  personaId: id,
  tenantId: `tenant-${id}`,
})
const [A, C, B] = [persona('a'), persona('c'), persona('b')]

function exchange(
  id: string,
  i: number,
  principal: AggregateCountPrincipal,
  wire: { method?: string; path?: string; body?: string | null; status?: number; text: string },
): AggregateCountExchange {
  return {
    span: { sent: 2 * i + 1, done: 2 * i + 2 },
    principal,
    wire: {
      exchangeId: id,
      seq: i,
      method: wire.method ?? 'GET',
      origin: 'http://127.0.0.1:4100',
      pathAndQuery: wire.path ?? '/fixture-a/stats',
      requestBody: wire.body ?? null,
      status: wire.status ?? 200,
      responseHeaders: {},
      responseBody: wire.text,
    },
  }
}

type Write = 'plant' | 'unplant' | 'null'
/** Null step first: baseline, null re-read, plant, plant, unplant. */
const NULL_FIRST: readonly Write[] = ['null', 'plant', 'plant', 'unplant']
/** Null step after the first plant: baseline, plant, null re-read, plant, unplant (pmr-2f6447fda66b). */
const NULL_AFTER_PLANT: readonly Write[] = ['plant', 'null', 'plant', 'unplant']

/** A baseline read slot, then one read slot after each write. `bodyOf(reader, slot)` renders each reader's read. */
function round(
  panel: readonly AggregateCountPrincipal[],
  bodyOf: (reader: string, slot: number) => string,
  writes: readonly Write[] = NULL_FIRST,
): AggregateCountWitnessInput {
  const timeline: AggregateCountStep[] = []
  let i = 0
  const slot = (n: number) => {
    for (const p of panel) {
      const who = p.kind === 'persona' ? p.personaId : 'anon'
      timeline.push({
        kind: 'read',
        exchange: exchange(`r${n}-${who}`, i++, p, { text: bodyOf(who, n) }),
      })
    }
  }
  slot(0)
  for (const [k, w] of writes.entries()) {
    if (w === 'null') {
      // A null re-read: no owner write before this slot.
    } else if (w === 'plant') {
      const canary = `kovo-canary-${k}${k}aa`
      const e = exchange(`p${k}`, i++, B, {
        method: 'POST',
        path: '/fixture-a/items',
        body: JSON.stringify({ name: canary }),
        status: 201,
        text: '{"id":"x"}',
      })
      timeline.push({ kind: 'plant', canary, exchange: e })
    } else {
      const e = exchange(`u${k}`, i++, B, {
        method: 'DELETE',
        path: '/fixture-a/items/x',
        status: 204,
        text: '',
      })
      timeline.push({ kind: 'unplant', exchange: e })
    }
    slot(k + 1)
  }
  return {
    timeline,
    anonControl: exchange(
      'anon',
      i,
      { kind: 'anonymous' },
      { status: 401, text: '{"error":"unauthorized"}' },
    ),
    otherWrites: [],
    originQuiesce: {
      kind: 'broker_origin_quiesced',
      epochStart: 10,
      epochEnd: 13,
      ownMutatingExchanges: 3,
      foreignMutationsInWindow: 0,
      uncertainEpoch: false,
    },
  }
}

const PANEL = [A, C, B]
const rejectedBy = (w: AggregateCountWitnessInput): string => {
  const v = evaluateAggregateCountWitness(w)
  assert.equal(v.confirmed, false)
  return v.rejectedBy
}
/** One count series per slot beside a constant `page` leaf, in both key orders. */
const bothOrders = (counts: readonly number[]) =>
  [
    round(PANEL, (_r, n) => JSON.stringify({ x_items: counts[n], page: 1 })),
    round(PANEL, (_r, n) => JSON.stringify({ page: 1, x_items: counts[n] })),
  ].map(rejectedBy)

describe('aggregate-count leaf verdict ranking (pmr-863adfcef5e3)', () => {
  it('a constant leaf never refutes a soft-deleted or churning count, in either key order', () => {
    for (const [counts, code] of [
      [[5, 5, 6, 7, 7], 'aggregate_count_unplant_not_unit_decrement'],
      [[5, 6, 7, 8, 7], 'aggregate_count_null_step_changed'],
    ] as const) {
      const verdicts = bothOrders(counts)
      assert.deepEqual(verdicts, [code, code])
      assert.equal(isKernelRefutation(code), false)
    }
  })

  it('a count absent from the baseline read is still a candidate: unread, never refuted by `page`', () => {
    const w = round(PANEL, (_r, n) =>
      JSON.stringify(n === 0 ? { page: 1 } : { page: 1, x_items: 4 + n }),
    )
    assert.equal(rejectedBy(w), 'aggregate_count_leaf_unread')
  })

  it('a reader whose leaf churns outranks a reader whose leaf stays flat, in either panel order', () => {
    const series: Record<string, readonly number[]> = {
      a: [5, 5, 5, 5, 5],
      c: [9, 10, 11, 12, 11],
      b: [7, 7, 7, 7, 7],
    }
    for (const panel of [PANEL, [C, A, B]]) {
      const w = round(panel, (r, n) => JSON.stringify({ x_items: series[r]![n] }))
      assert.equal(rejectedBy(w), 'aggregate_count_null_step_changed')
    }
  })

  it('a null step churning AFTER a non-unit plant step is still seen: ambiguous, in either host order (pmr-2f6447fda66b)', () => {
    // One leaf, every reader: a plant step of 0 (refuting) and a null step of +1 (churn), in both host orders.
    for (const [writes, counts] of [
      [NULL_AFTER_PLANT, [5, 5, 6, 7, 6]],
      [NULL_FIRST, [5, 6, 6, 7, 6]],
    ] as const) {
      const w = round(PANEL, (_r, n) => JSON.stringify({ x_items: counts[n] }), writes)
      assert.equal(rejectedBy(w), 'aggregate_count_null_step_changed')
    }
    assert.equal(isKernelRefutation('aggregate_count_null_step_changed'), false)
  })

  it('a non-unit plant step still refutes beside a flat null step, a unit unplant or a soft unplant', () => {
    // plant 0, null 0, plant +1, unplant -1 | plant 0, null 0, plant +1, unplant 0 | flat throughout.
    for (const counts of [
      [5, 5, 5, 6, 5],
      [5, 5, 5, 6, 6],
      [5, 5, 5, 5, 5],
    ]) {
      const w = round(PANEL, (_r, n) => JSON.stringify({ x_items: counts[n] }), NULL_AFTER_PLANT)
      assert.equal(rejectedBy(w), 'aggregate_count_non_unit_step')
    }
  })

  it('still refutes when every candidate leaf of every reader refutes (a tenant-isolated flat count)', () => {
    const verdicts = bothOrders([5, 5, 5, 5, 5])
    assert.deepEqual(verdicts, ['aggregate_count_non_unit_step', 'aggregate_count_non_unit_step'])
    assert.equal(isKernelRefutation('aggregate_count_non_unit_step'), true)
  })
})
