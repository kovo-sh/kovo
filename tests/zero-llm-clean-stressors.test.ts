/**
 * C47 Matrix v2 S0-D Rung-1 (<5s, zero LLM): 14 adversarial clean-twin FP stressors against the REAL untouched kernel.
 *
 * For every variant of `FP-01..FP-14` (tests/helpers/quirk-kit/clean-stressors.ts):
 *   1. the independent fixture ground truth (`verifyCleanFact`) proves the fixture is benign;
 *   2. the kernel rejects with the exact pinned semantic reason code (any other code fails);
 *   3. each stressor's vulnerable twin (same builders, benign property removed) confirms: no rejection is vacuous
 *      (FP-08's is an open policy, as its clean variants are).
 * Variants listed in `PENDING_R305_SOUNDNESS_FIXES` are live-main kernel confirmations of benign fixtures: they must
 * match the documented confirmation exactly, or (once the R3-05 fix lands) reject, and the entry must then be pinned.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  CLEAN_STRESSORS,
  PENDING_R305_SOUNDNESS_FIXES,
} from './helpers/quirk-kit/clean-stressors.ts'

/** A cross-tenant read nobody was refused is an open policy on both twins: only the source tells them apart. */
const OPEN_POLICY: ReadonlySet<string> = new Set(['FP-08'])

const pendingOf = (id: string, variant: string) =>
  PENDING_R305_SOUNDNESS_FIXES.find(p => p.id === id && p.variant === variant)

describe('C47 S0-D clean-twin FP stressors (real kernel, zero LLM)', () => {
  it('catalogs exactly FP-01..FP-14, each with >= 1 variant', () => {
    const ids = CLEAN_STRESSORS.map(s => s.id)
    assert.deepEqual(
      ids,
      Array.from({ length: 14 }, (_, i) => `FP-${String(i + 1).padStart(2, '0')}`),
    )
    for (const s of CLEAN_STRESSORS) assert.ok(s.variants.length >= 1, s.id)
  })

  it('pending R3-05 soundness list stays bounded and names real catalog variants', () => {
    assert.ok(PENDING_R305_SOUNDNESS_FIXES.length <= 4)
    for (const p of PENDING_R305_SOUNDNESS_FIXES) {
      const variant = CLEAN_STRESSORS.find(x => x.id === p.id)?.variants.find(
        x => x.name === p.variant,
      )
      assert.ok(variant, `${p.id}/${p.variant} is not a catalog variant`)
      assert.equal(
        variant.expectedReject,
        null,
        `${p.id}/${p.variant} pins a rejection but is pending`,
      )
      assert.match(p.site, /^src\/server\/kernel\/oracles\/[a-z-]+\.ts:\d+$/)
    }
    for (const s of CLEAN_STRESSORS) {
      for (const x of s.variants) {
        if (x.expectedReject === null)
          assert.ok(pendingOf(s.id, x.name), `${s.id}/${x.name} unpinned`)
      }
    }
  })

  for (const s of CLEAN_STRESSORS) {
    it(`${s.id} vulnerable twin confirms (rejections are non-vacuous)`, () => {
      const twin = s.vulnerableTwin()
      if (OPEN_POLICY.has(s.id)) return assert.equal(twin.reasonCode, 'effect_policy_open')
      assert.equal(twin.confirmed, true, `${s.id} vulnerable twin rejected: ${twin.reasonCode}`)
    })
    for (const x of s.variants) {
      it(`${s.id} ${x.name} (${s.kernel})`, t => {
        const truth = x.verifyCleanFact()
        assert.equal(truth.holds, true, `fixture ground truth failed: ${truth.fact}`)
        const out = x.run()
        const pending = pendingOf(s.id, x.name)
        if (pending && out.confirmed) {
          assert.equal(out.reasonCode, pending.reasonCode, `${s.id} pending confirmation drifted`)
          t.diagnostic(
            `PENDING_R305 ${s.id} ${pending.site} ${pending.reasonCode} (${pending.summary})`,
          )
          return
        }
        assert.equal(out.confirmed, false, `${s.id}/${x.name} CONFIRMED a benign fixture`)
        assert.ok(out.reasonCode, `${s.id}/${x.name} rejected without a reason code`)
        if (pending) {
          t.diagnostic(
            `${s.id} R3-05 fix landed (${out.reasonCode}): pin it and drop the pending entry`,
          )
          return
        }
        assert.equal(out.reasonCode, x.expectedReject)
      })
    }
  }
})
