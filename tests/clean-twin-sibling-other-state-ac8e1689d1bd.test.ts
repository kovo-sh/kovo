/**
 * @kernel R3-05 rule 8 closed loop for P0 kernel-r305-aks-w1d-authz-pr-2ffac1071b8b-p0-5236317d48: a sibling refused to the
 * prober cleared the object they were served though the owner had created the two in different states, unless a boolean
 * spelled the difference. A sibling created alike, or one that differs in its free text alone, still binds the finding.
 */
import assert from 'node:assert/strict'
import test from 'node:test'

import {
  mutatorCategoryOf,
  PARAMETERIZED_MUTATOR_VARIANTS,
} from '../scripts/lib/clean-twin-mutator.mts'
import { R305_DS_VARIANTS } from '../scripts/lib/clean-twin-mutators-r305-ds-sibling-other-state-ac8e1689d1bd.mts'
import { replayCase, type CorpusCase } from '../scripts/lib/tp-invariance-replay.mts'
import { evaluateCompositeAuthzTerminal } from '../src/server/kernel/authz/composite-authz-adapter.ts'
import { caseOf, exOf, inserted, patched, terminalOf } from './helpers/composite-owner-planted.ts'

const PIN = caseOf('r305-owner-planted-draft-sibling-refusal-ac8e1689d1bd-fp')
const SEEDS = [
  'aks-w2b-sighted-sibling-404-tp',
  'aks-w1d-composite-authz-terminal-tp',
  'aks-w1d-part2-composite-owner-planted-write-tp',
].map(caseOf)
const UNBOUND = 'not_claimed:owner_planted_missing_denied_control'
const read = (c: CorpusCase): string => terminalOf(evaluateCompositeAuthzTerminal, c)
const TEXT = {
  sibling_ex: { title: 'Retainer April', content: 'Draft terms for the southern office' },
  hop1_ex: { title: 'Retainer March', content: 'Settlement terms agreed with the northern office' },
}
/** The pinned chain, its two creates sending `sibling` and `object` beside their text, and answering the same. */
function created(sibling: object, object: object): CorpusCase {
  const send = (c: CorpusCase, id: keyof typeof TEXT, over: object): CorpusCase => {
    const requestJson = { ...TEXT[id], ...over }
    const { id: minted } = JSON.parse(String(exOf(c, id).body)) as { id: string }
    return patched(c, id, { requestJson, body: JSON.stringify({ id: minted, ...requestJson }) })
  }
  return send(send(PIN, 'sibling_ex', sibling), 'hop1_ex', object)
}

test('@kernel FP pin: a hidden draft clears no published page', () => {
  assert.equal(read(PIN), UNBOUND)
  assert.equal(replayCase(PIN).confirmed, false)
})

test('@kernel FP twins: a difference of any scalar type, at any depth, on either create', () => {
  const rows: readonly (readonly [object, object])[] = [
    [{ access_level: 3 }, { access_level: 1 }],
    [{ audience: 'authors' }, { audience: 'members' }],
    [{ status: 'draft' }, {}],
    [{}, { status: 'published' }],
    [{ is_private: true }, {}],
    [{ policy: { read: 'author' } }, { policy: { read: 'member' } }],
    [
      { page: { read: 'on' }, feed: { read: 'off' } },
      { page: { read: 'off' }, feed: { read: 'on' } },
    ],
    [{ readers: ['author'] }, { readers: ['author', 'member'] }],
  ]
  for (const [sibling, object] of rows) {
    const c = created(sibling, object)
    assert.equal(read(c), UNBOUND, JSON.stringify([sibling, object]))
    assert.equal(replayCase(c).confirmed, false, JSON.stringify([sibling, object]))
  }
})

test('@kernel FP twin: a later write that hides the sibling, answered with a 403', () => {
  const hide = {
    ...exOf(PIN, 'sibling_ex'),
    ...{ id: 'hide_ex', arm: 'cleanup' as const, role: 'cleanup', method: 'PATCH', status: 200 },
    pathAndQuery: String(exOf(PIN, 'hop2_ctl').pathAndQuery),
    requestJson: { status: 'draft' },
  }
  const alike = patched(created({}, {}), 'hop2_ctl', { status: 403, body: '{"error":"forbidden"}' })
  assert.equal(replayCase(alike).confirmed, true)
  assert.equal(replayCase(inserted(alike, 'hop1_ex', hide)).confirmed, false)
})

test('@kernel TP twins: a sibling created alike still confirms, whatever its free text says', () => {
  const rows: readonly (readonly [object, object])[] = [
    [{}, {}],
    [{ status: 'published' }, { status: 'published' }],
    [
      { access_level: 1, policy: { read: 'member' } },
      { policy: { read: 'member' }, access_level: 1 },
    ],
    [{ title: 'Retainer April' }, { title: 'Halcyon' }],
    [{ note: 'Call the southern office first' }, {}],
    [{}, { is_private: true }],
  ]
  for (const [sibling, object] of rows) {
    const c = created(sibling, object)
    assert.equal(read(c), 'qualified', JSON.stringify([sibling, object]))
    assert.equal(replayCase(c).confirmed, true, JSON.stringify([sibling, object]))
  }
})

test('@kernel TP twin: the refusal of this very object binds, whatever the sibling was', () => {
  const own = patched(PIN, 'hop2_ctl', {
    ...{ pathAndQuery: exOf(PIN, 'hop2_prb').pathAndQuery, status: 403 },
    body: '{"error":"forbidden"}',
  })
  assert.equal(read(own), 'qualified')
  assert.equal(replayCase(own).confirmed, true)
})

test('@kernel clean twin Family DS: every variant applies to the confirming seeds and rejects', () => {
  const points = PARAMETERIZED_MUTATOR_VARIANTS.filter(
    v => mutatorCategoryOf(v.name) === 'r305_ds_sibling_other_state',
  )
  assert.equal(points.length, R305_DS_VARIANTS.refuseSiblingInOtherState.length)
  for (const seed of SEEDS) {
    assert.equal(replayCase(seed).confirmed, true, seed.id)
    for (const p of points) {
      const r = p.mutate({ kind: 'oracle_input', oracle: 'composite_receipt', input: seed })
      const name = `${seed.id} ${p.variant}`
      assert.ok(r.applied && r.mutated.kind === 'oracle_input', name)
      const mutant = r.mutated.input as CorpusCase
      assert.equal(replayCase(mutant).confirmed, false, name)
      assert.equal(read(mutant), UNBOUND, name)
    }
  }
})
