/**
 * @kernel R3-05 rule 8 closed loop for P0 kernel-r305-qa-lane-d2-hydra-a8fed0184d2d-p0-30c087c0cb: a guest who only opened
 * one foreign-owned shared object through a link, then used that object, confirmed as a cross-tenant replay. Family CQ
 * rebuilds that wire from every confirming corpus replay; a forwarded link that does cross objects still confirms.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { judgeCryptoScopeRound } from '../scripts/lib/clean-twin-corpus-crypto-scope-seeds.mts'
import { loadAllCorpusSeeds } from '../scripts/lib/clean-twin-corpus-seeds.mts'
import { evaluateFuzzSubject, fuzzScopedSeeds } from '../scripts/lib/clean-twin-fuzz-shards.mts'
import { CLEAN_TWIN_MUTATORS, mutatorCategoryOf } from '../scripts/lib/clean-twin-mutator.mts'
import {
  R305_CQ_VARIANTS,
  type CryptoScopeRound,
} from '../scripts/lib/clean-twin-mutators-r305-cq-same-resource-forwarded-link-a531203f3fa8.mts'
import { hostAuthzDim } from '../src/server/kernel/support/hydrate-3.ts'

const corpus = loadAllCorpusSeeds()
const FAMILY = CLEAN_TWIN_MUTATORS.filter(
  m => mutatorCategoryOf(m.name) === 'r305_cq_same_resource_link',
)

test('@kernel clean twin: a link used only on the object it was opened for rejects in every variant', () => {
  assert.equal(FAMILY.length, R305_CQ_VARIANTS.openReplayedObjectByHeldLink.length)
  assert.ok(corpus.cryptoScope.length > 0)
  for (const { fixture, subject } of corpus.cryptoScope) {
    assert.equal(evaluateFuzzSubject(subject).confirmed, true, fixture)
    for (const m of FAMILY) {
      const r = m.mutate(subject)
      assert.ok(r.applied, `${fixture} ${m.variant}`)
      const v = evaluateFuzzSubject(r.mutated)
      assert.equal(v.confirmed, false, `${fixture} ${m.variant}`)
      assert.match(String(v.rejectedBy), /^same_(principal|tenant_and_scope)_not_replay$/)
    }
  }
})

test('@kernel TP twin (cryptographic_scope_replay): the same forwarding hop on another object still confirms the replay', () => {
  let crossed = 0
  for (const { fixture, subject } of corpus.cryptoScope) {
    assert.ok(subject.kind === 'oracle_input')
    const round = subject.input as CryptoScopeRound
    const entries = round.entries.map(e => {
      if (e.exchangeId !== round.arms.sourceValidIssuance) return e
      const [path, query] = String(e.step.pathAndQuery).split('?')
      const step = {
        ...e.step,
        status: 303,
        route: `${path}/open`,
        pathAndQuery: `${path}/open?${query}`,
        responseHeaders: { location: `${path}?${query}` },
        body: '',
        json: undefined,
      }
      return { ...e, step }
    })
    // The twin is real only while the hydrator reads two different resources off the two arms.
    const resourceOf = (id: string): string =>
      hostAuthzDim(round.entries.find(e => e.exchangeId === id)).requestSignedResource
    const [opened, replayed] = [
      resourceOf(round.arms.sourceValidIssuance),
      resourceOf(round.arms.replayedAcceptance),
    ]
    assert.ok(opened && replayed)
    // Read off the raw request paths, so a hydrator that merges two resources still fails below.
    const pathOf = (id: string): string =>
      String(round.entries.find(e => e.exchangeId === id)?.step.pathAndQuery).split('?')[0]!
    if (pathOf(round.arms.sourceValidIssuance) === pathOf(round.arms.replayedAcceptance)) {
      // One path for both tenants: only the source's served record shows the crossing, and the bodiless hop removes it.
      assert.equal(opened, replayed, fixture)
      const v = judgeCryptoScopeRound({ ...round, entries })
      assert.equal(v.confirmed, false, fixture)
      assert.match(String(v.rejectedBy), /^same_(principal|tenant_and_scope)_not_replay$/, fixture)
      continue
    }
    crossed += 1
    assert.notEqual(opened, replayed, fixture)
    assert.deepEqual(
      judgeCryptoScopeRound({ ...round, entries }),
      { confirmed: true, rejectedBy: null },
      fixture,
    )
  }
  assert.ok(crossed > 0, 'no seed whose link crosses two resources')
})

test('the scoped lane replays the family, and an empty lane throws', () => {
  const report = fuzzScopedSeeds(corpus)
  const applied = report.applied.filter(a => FAMILY.some(m => m.name === a.mutator))
  assert.equal(applied.length, corpus.cryptoScope.length * FAMILY.length)
  assert.deepEqual(report.counterexamples, [])
  assert.throws(() => fuzzScopedSeeds({ ...corpus, cryptoScope: [] }), /VACUOUS crypto-scope fuzz/)
})
