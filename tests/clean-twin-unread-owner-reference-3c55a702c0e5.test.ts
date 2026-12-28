// @kernel @fixes kernel-r305-qa-recall-04d9dc-024531b6f357-p0-3758d49cd7
/**
 * R3-05 closed loop: a broadcast every tenant is served never confirms as `cross_tenant_read` because the owner's own read
 * of the route has no single reading. Family `r305_cv_unread_owner_reference` builds those twins from the corpus.
 */
import assert from 'node:assert/strict'
import { resolve } from 'node:path'
import { test } from 'node:test'

import {
  mutatorCategoryOf,
  PARAMETERIZED_MUTATOR_VARIANTS,
} from '../scripts/lib/clean-twin-mutator.mts'
import {
  R305_CV_RECORD,
  R305_CV_ROUTE,
  R305_CV_VARIANTS,
} from '../scripts/lib/clean-twin-mutators-r305-cv-unread-owner-reference-3c55a702c0e5.mts'
import { loadCorpus, replayCase, type CorpusCase } from '../scripts/lib/tp-invariance-replay.mts'

const seeds = loadCorpus(resolve(import.meta.dirname, '..')).filter(
  c =>
    c.side === 'tp' &&
    c.proofReceipt?.vulnClass === 'cross_tenant_read' &&
    replayCase(c).confirmed,
)
const points = PARAMETERIZED_MUTATOR_VARIANTS.filter(
  p => mutatorCategoryOf(p.name) === 'r305_cv_unread_owner_reference',
)
const twinOf = (p: (typeof points)[number], input: CorpusCase): CorpusCase | null => {
  const r = p.mutate({ kind: 'oracle_input', oracle: 'cross_tenant_read_receipt', input })
  return r.applied && r.mutated.kind === 'oracle_input' ? (r.mutated.input as CorpusCase) : null
}
/** The same round with an owner read the veto can compare, and which differs: the record is the owner's alone. */
const readableTwin = (twin: CorpusCase): CorpusCase => ({
  ...twin,
  exchanges: twin.exchanges.map(x =>
    x.arm === 'control' && x.status === 200 && x.pathAndQuery === R305_CV_ROUTE
      ? {
          ...x,
          body: JSON.stringify({ ...R305_CV_RECORD, tenant_id: 'tenant-a' }),
          responseHeaders: { 'content-type': 'application/json' },
        }
      : x,
  ),
})

test('every variant is registered', () => {
  assert.deepEqual(
    points.map(p => p.variant).sort(),
    [...R305_CV_VARIANTS.unreadOwnerReference].sort(),
  )
})

for (const p of points) {
  test(`FP: ${p.variant} rejects, and the round with a readable private owner read confirms`, () => {
    let applied = 0
    for (const c of seeds) {
      const twin = twinOf(p, c)
      if (!twin) continue
      applied += 1
      assert.equal(replayCase(twin).confirmed, false, c.id)
      assert.deepEqual(replayCase(readableTwin(twin)), { confirmed: true, reason: 'confirmed' })
      assert.equal(twinOf(p, twin), null, 'never mutates twice')
    }
    assert.ok(applied > 0, 'applies')
  })
}
