/**
 * @kernel R3-05 rule 8 closed loop for P0 kernel-r305-recall-a58570ac8-f3e10c4899df-p0-99fec38a5e: Family AY
 * (`scripts/lib/clean-twin-mutators-r305-ay-refusal-cookie-handover.mts`) hands the row of a confirming DB bracket to the
 * actor in the cookie a refused anonymous share link minted. Every mutant must reject, on the read and the write stage.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'

import {
  DB_FRAME_EVALUATORS,
  dbFrameSeeds,
  evaluateEither,
} from '../scripts/lib/clean-twin-corpus-seeds.mts'
import {
  R305_AY_FACTORIES,
  R305_AY_VARIANTS,
} from '../scripts/lib/clean-twin-mutators-r305-ay-refusal-cookie-handover.mts'

const VARIANTS = R305_AY_VARIANTS.handOverByRefusalCookie

test('@kernel every refusal-cookie handover rejects beside its confirming DB bracket seed', () => {
  for (const { seed, subject } of dbFrameSeeds()) {
    assert.equal(evaluateEither(subject, DB_FRAME_EVALUATORS).confirmed, true, seed)
    for (const v of VARIANTS) {
      const r = R305_AY_FACTORIES.handOverByRefusalCookie(v)(subject)
      assert.ok(r.applied, `${seed} ${v}`)
      const verdict = evaluateEither(r.mutated, DB_FRAME_EVALUATORS)
      assert.equal(verdict.confirmed, false, `${seed} ${v}`)
    }
  }
})

test('@kernel a subject that is no DB bracket capsule is skipped', () => {
  for (const v of VARIANTS) {
    const r = R305_AY_FACTORIES.handOverByRefusalCookie(v)({
      kind: 'oracle_input',
      oracle: 'tenancy_canary',
      input: {},
    })
    assert.equal(r.applied, false)
  }
})
