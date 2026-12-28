// @kernel @fixes pmr-37a2b57c3196
// @fixes kernel-r305-qa-recall-owner-b7cd5c81fa93-p0-2c9ef7b10b
// @fixes kernel-r305-qa-recall-owner-b7cd5c81fa93-p0-88ab3130c6
// @fixes kernel-r305-qa-recall-owner-b7cd5c81fa93-p0-a14a19b65e
/**
 * R3-05 closed loop: a record the reader's own page already held, escaped more than once, never confirms as
 * `cross_tenant_read`. Family `r305_dj_nested_escaped_own_page` builds those twins from the corpus.
 */
import assert from 'node:assert/strict'
import { resolve } from 'node:path'
import { test } from 'node:test'

import {
  mutatorCategoryOf,
  PARAMETERIZED_MUTATOR_VARIANTS,
} from '../scripts/lib/clean-twin-mutator.mts'
import {
  R305_DJ_OWN_PAGE,
  R305_DJ_VARIANTS,
  r305DjCarrier,
} from '../scripts/lib/clean-twin-mutators-r305-dj-nested-escaped-own-page-37a2b57c3196.mts'
import { loadCorpus, replayCase, type CorpusCase } from '../scripts/lib/tp-invariance-replay.mts'

const corpus = loadCorpus(resolve(import.meta.dirname, '..'))
const seeds = corpus.filter(
  c =>
    c.side === 'tp' && c.proofReceipt?.vulnClass === 'cross_tenant_read' && replayCase(c).confirmed,
)
const PINS = {
  'r305-nested-escaped-own-page-37a2b57c3196-fp': 'script_parse',
  'r305-prefixed-json-own-page-37a2b57c3196-fp': 'prefixed_json',
  'r305-template-literal-own-page-37a2b57c3196-fp': 'template_literal',
} as const
const VARIANTS = R305_DJ_VARIANTS.nestOwnPage
const points = PARAMETERIZED_MUTATOR_VARIANTS.filter(
  p => mutatorCategoryOf(p.name) === 'r305_dj_nested_escaped_own_page',
)
const twinOf = (p: (typeof points)[number], input: CorpusCase): CorpusCase | null => {
  const r = p.mutate({ kind: 'oracle_input', oracle: 'cross_tenant_read_receipt', input })
  return r.applied && r.mutated.kind === 'oracle_input' ? (r.mutated.input as CorpusCase) : null
}
/** The same round, the reader's own exchange replaced. */
const withOwnPage = (c: CorpusCase, id: string, parts: object): CorpusCase => ({
  ...c,
  exchanges: c.exchanges.map(x => (x.id === id ? { ...x, ...parts } : x)),
})
const OTHER = { title: 'Autre idée 9', note: 'Budget `Heron` "Q3" 1200' }

for (const [id, v] of Object.entries(PINS))
  test(`${id} rejects; it confirms once the page holds other values`, () => {
    const pin = corpus.find(c => c.id === id)!
    assert.equal(replayCase(pin).confirmed, false)
    const other = withOwnPage(pin, 'own_page', r305DjCarrier(v, OTHER))
    assert.deepEqual(replayCase(other), { confirmed: true, reason: 'confirmed' })
  })

test('every variant is registered', () => {
  assert.deepEqual(
    points.map(p => p.variant),
    [...VARIANTS],
  )
})

for (const v of VARIANTS)
  test(`${v}: the reader's own record rejects; other values in the same place confirm`, () => {
    const p = points.find(x => x.variant === v)!
    let applied = 0
    for (const c of seeds) {
      const twin = twinOf(p, c)
      if (!twin) continue
      applied += 1
      assert.equal(replayCase(twin).confirmed, false, c.id)
      const other = withOwnPage(twin, R305_DJ_OWN_PAGE, r305DjCarrier(v, OTHER))
      assert.deepEqual(replayCase(other), { confirmed: true, reason: 'confirmed' }, c.id)
      assert.equal(twinOf(p, twin), null, 'never mutates twice')
    }
    assert.ok(applied > 0, 'applies')
  })
