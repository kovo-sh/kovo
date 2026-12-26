/**
 * @kernel P0 kernel-r305-tsaf-wd3-k-order-33b17c10aa72-p0-b1c992c969: a request header plane custody never recorded
 * may withhold a role-order credit but never silence the `equal_tier_peer` veto. Family BG
 * (`scripts/lib/clean-twin-mutators-r305-bg-unrecorded-peer-plane.mts`) drops the plane of either peer's own reads or
 * third-object denials, or its own reads with their persona unattested too (R3-05 rule 8); an unrecorded plane on a
 * bystander's arms keeps the noisy TP confirming while first sight still decodes every request of it.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'

import { loadAllCorpusSeeds } from '../scripts/lib/clean-twin-corpus-seeds.mts'
import { evaluateFuzzSubject, fuzzScopedSeeds } from '../scripts/lib/clean-twin-fuzz-shards.mts'
import {
  R305_BG_FACTORIES,
  R305_BG_VARIANTS,
} from '../scripts/lib/clean-twin-mutators-r305-bg-unrecorded-peer-plane.mts'
import { isRec, patchExchanges, type FuzzSubject } from '../scripts/lib/clean-twin-subject.mts'
import {
  sealWireDominanceTranscript,
  sealWireRoleOrderDominance,
} from '../src/server/kernel/causal/adapters/rbac-role-order-sealer.ts'
import type { IntraTenantRbacInput } from '../src/server/kernel/oracles/intra-tenant-rbac.ts'
import {
  buildOracleFactGraph,
  oracleFactId,
} from '../src/server/kernel/oracles/tenancy-visibility.ts'

const corpus = loadAllCorpusSeeds()
const VARIANTS = R305_BG_VARIANTS.unrecordPeerPlane
const seedOf = (id: string): FuzzSubject => {
  const seed = corpus.roleOrder.find(
    f => f.fixture === `tests/parity/corpus/${id}.json#intraRbacPin`,
  )
  assert.ok(seed, `${id} seeds the role-order lane`)
  return seed.subject
}
const TP = 'first-sight-create-veto-polarity-c3cf409102a7-tp'

/** `s` with the request header plane of every arm `persona` sent absent from the kernel input. */
function unrecorded(s: FuzzSubject, persona: string): FuzzSubject {
  assert.ok(s.kind === 'oracle_input' && isRec(s.input))
  let dropped = 0
  const input = patchExchanges(s.input, ex => {
    if (ex.actorPersona !== persona) return null
    const { requestHeaders: _unrecorded, ...rest } = ex
    dropped += 1
    return rest
  })
  assert.ok(dropped > 0, persona)
  return { ...s, input }
}

test('@kernel an unrecorded plane on either peer never silences the equal-tier veto', () => {
  for (const v of VARIANTS) {
    const r = R305_BG_FACTORIES.unrecordPeerPlane(v)(seedOf(TP))
    assert.ok(r.applied, v)
    const verdict = evaluateFuzzSubject(r.mutated)
    assert.equal(verdict.confirmed, false, v)
    assert.equal(verdict.rejectedBy, 'uncalibrated_opaque_capability', v)
  }
})

test('@kernel an unrecorded plane on a bystander keeps the noisy TPs confirming', () => {
  assert.equal(evaluateFuzzSubject(unrecorded(seedOf(TP), 'founder_a')).confirmed, true)
  const pinned = seedOf('rbac-peer-veto-unrecorded-plane-b466473b3766-tp')
  assert.equal(evaluateFuzzSubject(pinned).confirmed, true)
})

test('@kernel a bystander create undecodable without its header plane never silences the veto', () => {
  const s = seedOf('rbac-peer-veto-unrecorded-plane-b466473b3766-tp')
  assert.ok(s.kind === 'oracle_input')
  // The seed is the oracle's own JSON-plain input (`roleOrderInputOf`).
  const { probeExchange, transcript = [] } = s.input as IntraTenantRbacInput
  // An unrelated third-persona create sent after the probe: only what first sight can read of it matters.
  const order = (extra: { readonly requestHeaders?: Record<string, string> }) => {
    const create = transcript.find(x => x.exchangeId === 'founder_board')
    assert.ok(create)
    const { requestHeaders: _recorded, ...bare } = create
    const late = {
      ...bare,
      ...extra,
      exchangeId: 'founder_late',
      seq: 99,
      requestBody: 'title=Late',
      responseBody: '{"id":"doc_l1"}',
      responseJson: { id: 'doc_l1' },
    }
    const facts = buildOracleFactGraph([...transcript, probeExchange, late]).exchanges
    const probe = facts.find(f => f.exchangeId === oracleFactId(probeExchange))
    assert.ok(probe)
    return sealWireRoleOrderDominance(facts, probe, ['steward_a'])
  }
  const form = { 'content-type': 'application/x-www-form-urlencoded' }
  assert.equal(
    order({ requestHeaders: { authorization: 'Bearer parity-founder', ...form } }),
    'dominated',
  )
  assert.equal(order({}), 'silent')
})

test('@kernel wire_role_dominance credits no order while a superior arm has no recorded plane', () => {
  const s = seedOf('wru-k2b-rbac-global-dominance-opaque-roles-tp')
  assert.ok(s.kind === 'oracle_input')
  // The seed is the oracle's own JSON-plain input (`roleOrderInputOf`).
  const { probeExchange, transcript = [] } = s.input as IntraTenantRbacInput
  const dominates = (extra: { readonly requestHeaders?: Record<string, string> }): boolean => {
    const served = transcript.find(x => x.exchangeId === 'steward_full')
    const denied = transcript.find(x => x.exchangeId === 'curator_full')
    assert.ok(served && denied)
    const { requestHeaders: _recorded, ...bare } = served
    // An unrelated superior read before every witness arm: only its header custody can matter.
    const other = {
      ...bare,
      ...extra,
      exchangeId: 'steward_other',
      seq: 0,
      path: '/api/other',
      query: {},
    }
    const facts = buildOracleFactGraph([other, ...transcript, probeExchange]).exchanges
    const probe = facts.find(f => f.exchangeId === oracleFactId(probeExchange))
    assert.ok(probe)
    const sealed = sealWireDominanceTranscript(facts, probe)
    assert.ok(sealed)
    return sealed.globalDominance(oracleFactId(served), oracleFactId(denied))
  }
  assert.equal(dominates({ requestHeaders: { authorization: 'Bearer parity-steward' } }), true)
  assert.equal(dominates({}), false)
})

test('@kernel the scoped role-order lane replays the family at 0 FP', () => {
  const report = fuzzScopedSeeds(corpus)
  assert.deepEqual(report.counterexamples, [])
  const labels = report.applied.filter(a => a.mutator === 'unrecordPeerPlane')
  assert.ok(labels.length >= VARIANTS.length)
})

test('@kernel a subject that is no intra-tenant RBAC input is skipped', () => {
  for (const v of VARIANTS)
    assert.equal(R305_BG_FACTORIES.unrecordPeerPlane(v)(corpus.causal[0]!.subject).applied, false)
})
