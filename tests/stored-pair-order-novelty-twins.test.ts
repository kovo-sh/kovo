/**
 * @kernel R3-05 P0 8284a04b73 unmocked loopback E2E, rejecting FP pin `r305-stored-pair-order-novelty-8284a04b73-fp`:
 * a data-only stored target learns which store steps share a pair's fresh canary words (the pairing `M`). Space 2
 * (`O_34`: K = 34 ADJACENT pairs, CSPRNG orientations from the real host draw `drawStoredSchedule`) makes `M` public
 * and leak-free, so twins that render the stores' novelty / dedup / within-pair order (first-seen and its
 * base-special-cased mirror, warmup novelty, sliding-window LRU, misaligned batch flush, same-tokens-as-previous)
 * reject on the pinned schedule (REAL `127.0.0.1` target) and across host draws (the same target handler in-process:
 * SYNTHETIC wire), and the schedules those twins would match (all-`TF`, all-`FT`) sit outside `O_34`. The Family R
 * clean-twin mutator (`rewriteStoredTriggerToDataView`) rewrites a confirming round into each data view; every
 * mutant rejects. Fakes sit only at the outer edge (the target); rounds settle through the real kernel adapter.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'

import {
  mutatorCategoryOf,
  PARAMETERIZED_MUTATOR_VARIANTS,
} from '../scripts/lib/clean-twin-mutator.mts'
import type { StoredQueryDiffRound } from '../src/server/kernel/causal/adapters/observational-quotient-adapter.ts'
import {
  batchFlushTwin,
  expectNoDrawConfirms,
  expectPin,
  expectRejected,
  hostDraw,
  inProcessTarget,
  K,
  labelTwin,
  loadPinCase,
  noveltyTwin,
  oriented,
  PINNED,
  prevSameTokensTwin,
  settle,
  storedRound,
  storeTarget,
} from './helpers/stored-round-loopback.ts'

const novelty = loadPinCase('r305-stored-pair-order-novelty-8284a04b73-fp')

describe('R3-05 P0 8284a04b73: novelty / dedup / within-pair-order clean twins never confirm', () => {
  it('first-seen novelty twin and its base-special-cased mirror: pinned schedule + 400 host draws, 0 confirmed', async t => {
    expectPin(
      novelty,
      '8284-novelty-first-seen-clean-twin',
      await storedRound(await storeTarget(t, noveltyTwin({ variant: 'first_seen' })), PINNED),
    )
    expectPin(
      novelty,
      '8284-novelty-base-mirror-clean-twin',
      await storedRound(
        await storeTarget(t, noveltyTwin({ variant: 'first_seen_base_mirror' })),
        PINNED,
      ),
    )
    for (const variant of ['first_seen', 'first_seen_base_mirror'] as const)
      await expectNoDrawConfirms(variant, () => noveltyTwin({ variant }), 400)
  })

  it('the first-seen twins split exactly like a vulnerable target only on all-FT / all-TF, both outside O_34', async () => {
    /** Every true step's trigger reads like the baseline's and every false step's reads apart: the quotient's shape. */
    const splitsLikeVulnerable = (r: StoredQueryDiffRound): boolean => {
      const base = r.baselines[0].trigger.responseBody
      return r.injected.every(s => (s.trigger.responseBody === base) === (s.polarity === 'true'))
    }
    for (const [variant, matched] of [
      ['first_seen', 'B'],
      ['first_seen_base_mirror', 'A'],
    ] as const) {
      const twin = () => inProcessTarget(noveltyTwin({ variant }))
      const r = await storedRound(twin(), oriented(matched.repeat(K)))
      assert.ok(splitsLikeVulnerable(r), variant)
      assert.equal(settle(r).reasonCode, 'stored_schedule_predictable', variant)
      assert.equal(splitsLikeVulnerable(await storedRound(twin(), PINNED)), false, variant)
    }
  })

  it('warmup novelty (first 5 pairs constant) and sliding-window LRU dedup (W = 2, 4, 8) never confirm', async t => {
    expectPin(
      novelty,
      '8284-novelty-warmup-5-clean-twin',
      await storedRound(
        await storeTarget(t, noveltyTwin({ variant: 'first_seen_base_mirror', warmupPairs: 5 })),
        PINNED,
      ),
    )
    expectPin(
      novelty,
      '8284-lru-window-2-clean-twin',
      await storedRound(
        await storeTarget(t, noveltyTwin({ variant: 'first_seen_base_mirror', window: 2 })),
        PINNED,
      ),
    )
    for (const variant of ['first_seen', 'first_seen_base_mirror'] as const) {
      const warm = () => noveltyTwin({ variant, warmupPairs: 5 })
      await expectNoDrawConfirms(`${variant} warmup 5`, warm, 10)
      for (const window of [2, 4, 8])
        await expectNoDrawConfirms(
          `${variant} W=${window}`,
          () => noveltyTwin({ variant, window }),
          10,
        )
    }
  })

  it('misaligned M = 2 batch flush and sameTokenSet(v_i, v_{i-1}) prev-diff twins never confirm', async t => {
    expectPin(
      novelty,
      '8284-batch-flush-m2-misaligned-clean-twin',
      await storedRound(await storeTarget(t, batchFlushTwin(2, 1)), PINNED),
    )
    expectPin(
      novelty,
      '8284-prev-same-tokens-clean-twin',
      await storedRound(await storeTarget(t, prevSameTokensTwin), PINNED),
    )
    for (const offset of [0, 1])
      await expectNoDrawConfirms(`flush offset ${offset}`, () => batchFlushTwin(2, offset), 10)
    await expectNoDrawConfirms('prev-same-tokens', () => prevSameTokensTwin, 10)
  })

  it('Family R mutator: every data view of a confirming round rejects (rewriteStoredTriggerToDataView)', async t => {
    const send = await storeTarget(t, labelTwin('stored_rule_interpreted'))
    const points = PARAMETERIZED_MUTATOR_VARIANTS.filter(
      v => mutatorCategoryOf(v.name) === 'r305_r_stored_trigger_data_view',
    )
    assert.deepEqual(points.map(p => p.variant).sort(), [
      'first_seen',
      'first_seen_base_mirror',
      'lag_3',
      'lru_window_2',
      'prev_same_tokens',
    ])
    for (const schedule of [PINNED, hostDraw(), hostDraw()]) {
      const round = await storedRound(send, schedule)
      assert.equal(settle(round).confirmed, true)
      const subject = { kind: 'oracle_input', oracle: 'query_differential', input: round } as const
      for (const p of points) {
        const r = p.mutate(subject)
        assert.ok(r.applied, `${p.variant}: ${r.applied ? '' : r.reason}`)
        const mutated = (r.mutated as { input: StoredQueryDiffRound }).input
        expectRejected(`Family R ${p.variant}`, mutated)
      }
    }
  })
})
