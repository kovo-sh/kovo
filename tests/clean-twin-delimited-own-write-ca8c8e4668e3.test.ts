// @kernel @fixes kernel-r305-qa-c60-f0b644b16-ec7ea1c321fc-p0-13a10ae8da
/**
 * R3-05 closed loop: a record the reader saved itself inside a longer form, query or multipart field never confirms as
 * `cross_tenant_read`. Family `r305_dg_delimited_own_write` builds those twins from the corpus.
 */
import assert from 'node:assert/strict'
import { resolve } from 'node:path'
import { test } from 'node:test'

import {
  mutatorCategoryOf,
  PARAMETERIZED_MUTATOR_VARIANTS,
} from '../scripts/lib/clean-twin-mutator.mts'
import {
  R305_DG_OWN_WRITE,
  R305_DG_VARIANTS,
  r305DgCarrier,
} from '../scripts/lib/clean-twin-mutators-r305-dg-delimited-own-write-ca8c8e4668e3.mts'
import { loadCorpus, replayCase, type CorpusCase } from '../scripts/lib/tp-invariance-replay.mts'

const corpus = loadCorpus(resolve(import.meta.dirname, '..'))
const seeds = corpus.filter(
  c =>
    c.side === 'tp' && c.proofReceipt?.vulnClass === 'cross_tenant_read' && replayCase(c).confirmed,
)
const PIN = corpus.find(c => c.id === 'r305-multipart-delimited-own-write-ca8c8e4668e3-fp')!
const VARIANTS = R305_DG_VARIANTS.delimitOwnWrite
const points = PARAMETERIZED_MUTATOR_VARIANTS.filter(
  p => mutatorCategoryOf(p.name) === 'r305_dg_delimited_own_write',
)
const twinOf = (p: (typeof points)[number], input: CorpusCase): CorpusCase | null => {
  const r = p.mutate({ kind: 'oracle_input', oracle: 'cross_tenant_read_receipt', input })
  return r.applied && r.mutated.kind === 'oracle_input' ? (r.mutated.input as CorpusCase) : null
}
/** The same round, its reader's own write replaced. */
const withOwnWrite = (c: CorpusCase, id: string, request: object): CorpusCase => ({
  ...c,
  exchanges: c.exchanges.map(x => (x.id === id ? { ...x, ...request } : x)),
})
const OTHER = { title: 'Other plan 9', note: 'Heron budget 1200' }

test('the pinned round rejects; it confirms once the reader saved other values', () => {
  assert.equal(replayCase(PIN).confirmed, false)
  const other = withOwnWrite(PIN, 'own_write', r305DgCarrier('multipart_url', OTHER))
  assert.deepEqual(replayCase(other), { confirmed: true, reason: 'confirmed' })
})

test('every variant is registered', () => {
  assert.deepEqual(
    points.map(p => p.variant),
    [...VARIANTS],
  )
})

for (const v of VARIANTS)
  test(`${v}: the reader's own record rejects; other values in the same field confirm`, () => {
    const p = points.find(x => x.variant === v)!
    let applied = 0
    for (const c of seeds) {
      const twin = twinOf(p, c)
      if (!twin) continue
      applied += 1
      assert.equal(replayCase(twin).confirmed, false, c.id)
      const other = withOwnWrite(twin, R305_DG_OWN_WRITE, r305DgCarrier(v, OTHER))
      assert.deepEqual(replayCase(other), { confirmed: true, reason: 'confirmed' }, c.id)
      assert.equal(twinOf(p, twin), null, 'never mutates twice')
    }
    assert.ok(applied > 0, 'applies')
  })
