/**
 * @kernel R3-05 rule 8 closed loop for P0 kernel-r305-cwire-w2-k-clean-c4539190dd1e-p0-cd1eefc7b2: Family AX
 * (`scripts/lib/clean-twin-mutators-r305-ax-peer-create-answer.mts`) turns the privileged persona of a confirming wire
 * role-order seed into the actor's equal-tier peer and re-answers both personas' creates. Every mutant must reject on
 * the role order, whatever the create answered; the seed itself (the noisy TP) confirms.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'

import { loadAllCorpusSeeds } from '../scripts/lib/clean-twin-corpus-seeds.mts'
import { evaluateFuzzSubject, fuzzScopedSeeds } from '../scripts/lib/clean-twin-fuzz-shards.mts'
import {
  R305_AX_FACTORIES,
  R305_AX_VARIANTS,
} from '../scripts/lib/clean-twin-mutators-r305-ax-peer-create-answer.mts'

const corpus = loadAllCorpusSeeds()
const VARIANTS = R305_AX_VARIANTS.reanswerPeerCreates
const TP = 'tests/parity/corpus/first-sight-create-veto-polarity-c3cf409102a7-tp.json#intraRbacPin'

test('@kernel the noisy TP seed confirms and every re-answered peer create rejects on the role order', () => {
  const seed = corpus.roleOrder.find(f => f.fixture === TP)
  assert.ok(seed, 'the noisy TP seeds the lane')
  assert.equal(evaluateFuzzSubject(seed.subject).confirmed, true)
  for (const v of VARIANTS) {
    const r = R305_AX_FACTORIES.reanswerPeerCreates(v)(seed.subject)
    assert.ok(r.applied, v)
    const verdict = evaluateFuzzSubject(r.mutated)
    assert.equal(verdict.confirmed, false, v)
    assert.equal(verdict.rejectedBy, 'actor_role_not_below_required', v)
  }
})

test('@kernel a subject that is no intra-tenant RBAC input is skipped', () => {
  for (const v of VARIANTS)
    assert.equal(R305_AX_FACTORIES.reanswerPeerCreates(v)(corpus.causal[0]!.subject).applied, false)
})

test('@kernel the scoped role-order lane replays 0 FP and is vacuous without seeds', () => {
  const report = fuzzScopedSeeds(corpus)
  assert.deepEqual(report.counterexamples, [])
  const labels = report.applied.filter(a => a.mutator === 'reanswerPeerCreates')
  assert.ok(labels.length >= VARIANTS.length)
  assert.throws(() => fuzzScopedSeeds({ ...corpus, roleOrder: [] }), /VACUOUS role-order fuzz/)
})
