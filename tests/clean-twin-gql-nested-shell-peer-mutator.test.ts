/**
 * @kernel R3-05 rule 8 closed loop for P0 kernel-r305-recall-f31f-ac-n-07a3aafb2d1d-p0-92b97e6fbf: Family AF
 * (`scripts/lib/clean-twin-mutators-r305-af-gql-nested-shell-peer.mts`) adds a same-tenant peer, refused on a nested
 * GraphQL shell after an owner demotion, to every confirming owner-demotion seed (the scoped `owner-demotion` lane of
 * `scripts/lib/clean-twin-fuzz-shards.mts`). Every mutant must reject on `revocation_not_target_specific`; dropping the
 * peer's refusal from a mutant (its GraphQL clean twin) still confirms, so the veto is the peer refusal's alone.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'

import { loadAllCorpusSeeds } from '../scripts/lib/clean-twin-corpus-seeds.mts'
import { evaluateFuzzSubject, fuzzScopedSeeds } from '../scripts/lib/clean-twin-fuzz-shards.mts'
import {
  R305_AF_FACTORIES,
  R305_AF_PEER,
  R305_AF_VARIANTS,
} from '../scripts/lib/clean-twin-mutators-r305-af-gql-nested-shell-peer.mts'
import { dropExchanges, isRec } from '../scripts/lib/clean-twin-subject.mts'

const corpus = loadAllCorpusSeeds()
const VARIANTS = R305_AF_VARIANTS.refuseNestedShellForPeer
const GOLDEN =
  'tests/parity/corpus/r305-rbac-bh83-readback-straddle-fp.json#lattice-clean-twin-golden-owner-demotion'

test('@kernel the owner-demotion lane seeds include the golden K3 demotion and every seed confirms', () => {
  assert.ok(
    corpus.ownerDemotion.some(f => f.fixture === GOLDEN),
    'golden owner-demotion seed',
  )
  for (const f of corpus.ownerDemotion)
    assert.equal(evaluateFuzzSubject(f.subject).confirmed, true, f.fixture)
})

test('@kernel every nested-shell peer refusal variant rejects as not target-specific; its clean twin confirms', () => {
  const golden = corpus.ownerDemotion.find(f => f.fixture === GOLDEN)!
  for (const v of VARIANTS) {
    const r = R305_AF_FACTORIES.refuseNestedShellForPeer(v)(golden.subject)
    assert.ok(r.applied, v)
    const verdict = evaluateFuzzSubject(r.mutated)
    assert.equal(verdict.confirmed, false, v)
    assert.equal(verdict.rejectedBy, 'revocation_not_target_specific', v)
    assert.ok(r.mutated.kind === 'oracle_input' && isRec(r.mutated.input))
    const twin = {
      ...r.mutated,
      input: dropExchanges(r.mutated.input, new Set([`${R305_AF_PEER}-nested-shell`])),
    }
    assert.equal(evaluateFuzzSubject(twin).confirmed, true, `${v}: the GraphQL clean twin confirms`)
  }
})

test('@kernel a seed with no owner-demotion readback pair is skipped', () => {
  const other = corpus.fieldMask[0] ?? corpus.cswsh[0]
  assert.ok(other, 'a non-demotion seed')
  for (const v of VARIANTS)
    assert.equal(R305_AF_FACTORIES.refuseNestedShellForPeer(v)(other.subject).applied, false)
})

test('@kernel the scoped owner-demotion lane replays every variant with 0 FP and is vacuous without seeds', () => {
  const report = fuzzScopedSeeds(corpus)
  assert.deepEqual(report.counterexamples, [])
  const seeds = new Set(corpus.ownerDemotion.map(f => f.fixture))
  const applied = report.applied.filter(
    a => a.mutator === 'refuseNestedShellForPeer' && seeds.has(a.fixture),
  )
  assert.ok(applied.length >= VARIANTS.length, `every variant applies (${applied.length})`)
  assert.throws(
    () => fuzzScopedSeeds({ ...corpus, ownerDemotion: [] }),
    /VACUOUS owner-demotion fuzz/,
  )
})
