// @kernel @fixes kernel-r305-qa-w2-gap2-recal-39541a615f50-p0-a83ed5101a
/**
 * R3-05 closed loop: a lifecycle state past the JSON walk ceiling is unseen, never absent, also when the kernel does not
 * list its word. Family `r305_cz_clipped_unlisted_state` hides one; each boundary has a confirming twin beside it.
 */
import assert from 'node:assert/strict'
import { resolve } from 'node:path'
import { test } from 'node:test'

import {
  mutatorCategoryOf,
  PARAMETERIZED_MUTATOR_VARIANTS,
} from '../scripts/lib/clean-twin-mutator.mts'
import { R305_CZ_VARIANTS } from '../scripts/lib/clean-twin-mutators-r305-cz-clipped-unlisted-state-005bdb9bd194.mts'
import {
  loadCorpus,
  replayCase,
  replayRoute,
  type CorpusCase,
} from '../scripts/lib/tp-invariance-replay.mts'
import { intermediateLifecycleState } from '../src/server/kernel/oracles/family-2.ts'
import { KERNEL_JSON_WALK_MAX_NODES } from '../src/server/kernel/support/bounded-json-walk.ts'

const corpus = loadCorpus(resolve(import.meta.dirname, '..'))
const found = corpus.find(c => c.id === 'r305-clipped-unlisted-state-005bdb9bd194-fp')
assert.ok(found)
const CREATE: CorpusCase = found
const CONFIRMED = { confirmed: true, reason: 'confirmed' }
const LONG = Array.from({ length: KERNEL_JSON_WALK_MAX_NODES + 1 }, () => 'k')

type Json = Record<string, unknown>
const edit = (c: CorpusCase, id: string, f: (body: Json) => Json): CorpusCase => ({
  ...c,
  exchanges: c.exchanges.map(x =>
    x.id === id ? { ...x, body: JSON.stringify(f(JSON.parse(x.body!) as Json)) } : x,
  ),
})
/** The pinned create: what its clipped answer says of the state, and what the owning tenant's own list says. */
const transfer = (answered: unknown, listed: string): CorpusCase =>
  edit(
    edit(CREATE, 'prb', b => ({ ...b, status: answered })),
    'after',
    b => ({ transfers: (b.transfers as Json[]).map(t => ({ ...t, status: listed })) }),
  )

const points = PARAMETERIZED_MUTATOR_VARIANTS.filter(
  p => mutatorCategoryOf(p.name) === 'r305_cz_clipped_unlisted_state',
)
const twinOf = (p: (typeof points)[number], input: CorpusCase): CorpusCase | null => {
  const oracle = replayRoute(input) === 'composite' ? 'composite_receipt' : 'proof_receipt'
  const r = p.mutate({ kind: 'oracle_input', oracle, input })
  return r.applied && r.mutated.kind === 'oracle_input' ? (r.mutated.input as CorpusCase) : null
}

test('FP: a clipped create the owning tenant still lists as pending rejects, however its answer spells the state', () => {
  assert.equal(replayCase(CREATE).confirmed, false)
  for (const answered of ['on_hold', 'needs countersign', 'x7', 3, false])
    assert.equal(replayCase(transfer(answered, 'pending')).confirmed, false, String(answered))
})

test('TP twin: the same clipped create confirms once the owning tenant lists it as in effect', () => {
  for (const answered of ['on_hold', 'approved', 'x7'])
    for (const listed of ['approved', 'open'])
      assert.deepEqual(replayCase(transfer(answered, listed)), CONFIRMED, `${answered} ${listed}`)
})

test('only a state value the bounded reading judged, a finalized one or the HTTP status is not unread', () => {
  const state = (json: unknown): string | null => intermediateLifecycleState(json, 200).state
  const related = [{ status: 'open' }]
  assert.equal(state({ related, ids: LONG, status: 'on_hold' }), 'unread')
  assert.equal(state({ related, ids: LONG, phase: 'open' }), 'unread', 'judged under another name')
  assert.equal(state({ ids: LONG, status: 202 }), 'unread', 'not the status that was served')
  assert.equal(state({ related, ids: LONG, status: 'Open' }), null)
  assert.equal(state({ ids: LONG, status: 'approved' }), null)
  assert.equal(state({ ids: LONG, status: 200 }), null)
})

test('every variant is registered, and turns a confirming round into one that rejects', () => {
  assert.deepEqual(
    points.map(p => p.variant),
    [...R305_CZ_VARIANTS.hideUnlistedState],
  )
  const seed = edit(transfer('approved', 'approved'), 'prb', b => ({ ...b, accountIds: ['k'] }))
  assert.deepEqual(replayCase(seed), CONFIRMED)
  for (const p of points) {
    const twin = twinOf(p, seed)
    assert.ok(twin, `${p.variant} applies`)
    assert.equal(replayCase(twin).confirmed, false, p.variant)
    assert.equal(twinOf(p, twin), null, `${p.variant} never mutates twice`)
  }
})

test('FP: no mutant of any confirming corpus round confirms', () => {
  let applied = 0
  for (const c of corpus.filter(x => x.side === 'tp'))
    for (const p of points) {
      const twin = twinOf(p, c)
      if (!twin) continue
      applied += 1
      assert.equal(replayCase(twin).confirmed, false, `${p.variant} ${c.id}`)
    }
  assert.ok(applied > 0, 'the mutator applies to the corpus')
})
